from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, delete
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_jwt_auth_manager, get_settings, BaseAppSettings
from database import (
    get_db,
    UserModel,
    UserGroupModel,
    UserGroupEnum,
    ActivationTokenModel,
    PasswordResetTokenModel,
    RefreshTokenModel
)
from exceptions import BaseSecurityError
from schemas.accounts import (
    MessageResponseSchema,
    PasswordResetCompleteRequestSchema,
    PasswordResetRequestSchema,
    TokenRefreshRequestSchema,
    TokenRefreshResponseSchema,
    UserActivationRequestSchema,
    UserLoginRequestSchema,
    UserLoginResponseSchema,
    UserRegistrationRequestSchema,
    UserRegistrationResponseSchema,
)
from security.interfaces import JWTAuthManagerInterface

router = APIRouter()


def _is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)


@router.post("/register/", response_model=UserRegistrationResponseSchema, status_code=201)
async def register_user(
    data: UserRegistrationRequestSchema,
    db: AsyncSession = Depends(get_db),
) -> UserRegistrationResponseSchema:
    existing_user = select(UserModel.id).where(UserModel.email == data.email)
    conflict = f"A user with this email {data.email} already exists."
    try:
        if await db.scalar(existing_user) is not None:
            raise HTTPException(409, conflict)

        group_id = await db.scalar(
            select(UserGroupModel.id).where(UserGroupModel.name == UserGroupEnum.USER)
        )
        if group_id is None:
            raise HTTPException(500, "An error occurred during user creation.")

        user = UserModel.create(data.email, data.password, group_id)
        db.add(ActivationTokenModel(user=user))
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            if await db.scalar(existing_user) is not None:
                raise HTTPException(409, conflict)
            raise
    except HTTPException:
        raise
    except Exception:
        await db.rollback()
        raise HTTPException(500, "An error occurred during user creation.") from None

    return UserRegistrationResponseSchema(id=user.id, email=user.email)


@router.post("/activate/", response_model=MessageResponseSchema)
async def activate_account(
    data: UserActivationRequestSchema,
    db: AsyncSession = Depends(get_db),
) -> MessageResponseSchema:
    invalid_token = "Invalid or expired activation token."
    try:
        user = await db.scalar(
            select(UserModel).where(UserModel.email == data.email).with_for_update()
        )
        if user is None:
            raise HTTPException(400, invalid_token)
        if user.is_active:
            raise HTTPException(400, "User account is already active.")

        token = await db.scalar(
            select(ActivationTokenModel).where(
                ActivationTokenModel.user_id == user.id,
                ActivationTokenModel.token == data.token,
            )
        )
        if token is None or _is_expired(token.expires_at):
            raise HTTPException(400, invalid_token)

        user.is_active = True
        await db.delete(token)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(500, "An error occurred during account activation.") from None

    return MessageResponseSchema(message="User account activated successfully.")


@router.post("/password-reset/request/", response_model=MessageResponseSchema)
async def request_password_reset(
    data: PasswordResetRequestSchema,
    db: AsyncSession = Depends(get_db),
) -> MessageResponseSchema:
    try:
        user_id = await db.scalar(
            select(UserModel.id)
            .where(UserModel.email == data.email, UserModel.is_active.is_(True))
            .with_for_update()
        )
        if user_id is not None:
            await db.execute(
                delete(PasswordResetTokenModel).where(PasswordResetTokenModel.user_id == user_id)
            )
            db.add(PasswordResetTokenModel(user_id=user_id))
            await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(500, "An error occurred while requesting a password reset.") from None

    return MessageResponseSchema(
        message="If you are registered, you will receive an email with instructions."
    )


@router.post("/reset-password/complete/", response_model=MessageResponseSchema)
async def reset_password(
    data: PasswordResetCompleteRequestSchema,
    db: AsyncSession = Depends(get_db),
) -> MessageResponseSchema:
    invalid_token = "Invalid email or token."
    try:
        user = await db.scalar(
            select(UserModel)
            .where(UserModel.email == data.email, UserModel.is_active.is_(True))
            .with_for_update()
        )
        if user is None:
            raise HTTPException(400, invalid_token)

        token = await db.scalar(
            select(PasswordResetTokenModel).where(PasswordResetTokenModel.user_id == user.id)
        )
        if token is None:
            raise HTTPException(400, invalid_token)
        if token.token != data.token or _is_expired(token.expires_at):
            await db.delete(token)
            await db.commit()
            raise HTTPException(400, invalid_token)

        try:
            user.password = data.password
        except ValueError as error:
            raise HTTPException(400, str(error)) from error
        await db.delete(token)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(500, "An error occurred while resetting the password.") from None

    return MessageResponseSchema(message="Password reset successfully.")


@router.post("/login/", response_model=UserLoginResponseSchema, status_code=201)
async def login_user(
    data: UserLoginRequestSchema,
    db: AsyncSession = Depends(get_db),
    jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
    settings: BaseAppSettings = Depends(get_settings),
) -> UserLoginResponseSchema:
    try:
        user = await db.scalar(select(UserModel).where(UserModel.email == data.email))
        if user is None or not user.verify_password(data.password):
            raise HTTPException(401, "Invalid email or password.")
        if not user.is_active:
            raise HTTPException(403, "User account is not activated.")

        access_token = jwt_manager.create_access_token({"user_id": user.id})
        refresh_token = jwt_manager.create_refresh_token(
            {"user_id": user.id, "jti": uuid4().hex},
            expires_delta=timedelta(days=settings.LOGIN_TIME_DAYS),
        )
        db.add(RefreshTokenModel.create(user.id, settings.LOGIN_TIME_DAYS, refresh_token))
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(500, "An error occurred while processing the request.") from None

    return UserLoginResponseSchema(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh/", response_model=TokenRefreshResponseSchema)
async def refresh_access_token(
    data: TokenRefreshRequestSchema,
    db: AsyncSession = Depends(get_db),
    jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
) -> TokenRefreshResponseSchema:
    try:
        claims = jwt_manager.decode_refresh_token(data.refresh_token)
    except BaseSecurityError as error:
        raise HTTPException(400, str(error)) from error

    user_id = claims.get("user_id")
    if type(user_id) is not int:
        raise HTTPException(400, "Invalid token.")

    token = await db.scalar(
        select(RefreshTokenModel).where(RefreshTokenModel.token == data.refresh_token)
    )
    if token is None or token.user_id != user_id:
        raise HTTPException(401, "Refresh token not found.")
    if _is_expired(token.expires_at):
        raise HTTPException(400, "Token has expired.")
    user = await db.get(UserModel, user_id)
    if user is None:
        raise HTTPException(404, "User not found.")

    return TokenRefreshResponseSchema(
        access_token=jwt_manager.create_access_token({"user_id": user.id})
    )
