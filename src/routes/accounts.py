from datetime import datetime, timezone
from typing import cast

from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy import select, delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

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
from schemas import (
    UserRegistrationRequestSchema,
    UserRegistrationResponseSchema,
    UserActivationRequestSchema,
    MessageResponseSchema,
    PasswordResetRequestSchema,
    PasswordResetCompleteRequestSchema,
    UserLoginRequestSchema,
    UserLoginResponseSchema,
    TokenRefreshRequestSchema,
    TokenRefreshResponseSchema
)
from security.interfaces import JWTAuthManagerInterface

router = APIRouter()


def _is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)


@router.post(
    "/register/",
    response_model=UserRegistrationResponseSchema,
    status_code=status.HTTP_201_CREATED
)
async def register_user(
        user_data: UserRegistrationRequestSchema,
        db: AsyncSession = Depends(get_db)
) -> UserRegistrationResponseSchema:
    try:
        email = str(user_data.email).lower()
        existing_user = await db.execute(select(UserModel).where(UserModel.email == email))
        if existing_user.scalar_one_or_none() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"A user with this email {user_data.email} already exists."
            )

        group_result = await db.execute(
            select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
        )
        user_group = group_result.scalar_one_or_none()
        if user_group is None:
            raise SQLAlchemyError("Default user group does not exist.")

        user = UserModel.create(
            email=email,
            raw_password=user_data.password,
            group_id=cast(int, user_group.id)
        )
        db.add(user)
        await db.flush()
        activation_token = ActivationTokenModel(user_id=cast(int, user.id))
        db.add(activation_token)
        await db.commit()
        await db.refresh(user)
        return UserRegistrationResponseSchema(id=cast(int, user.id), email=user.email)
    except HTTPException:
        raise
    except Exception as error:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during user creation."
        ) from error


@router.post("/activate/", response_model=MessageResponseSchema)
async def activate_user(
        activation_data: UserActivationRequestSchema,
        db: AsyncSession = Depends(get_db)
) -> MessageResponseSchema:
    result = await db.execute(
        select(ActivationTokenModel)
        .options(joinedload(ActivationTokenModel.user))
        .where(ActivationTokenModel.token == activation_data.token)
    )
    activation_token = result.scalar_one_or_none()
    if activation_token is None or activation_token.user.email != str(activation_data.email).lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired activation token."
        )

    user = activation_token.user
    if user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User account is already active."
        )
    if _is_expired(cast(datetime, activation_token.expires_at)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired activation token."
        )

    user.is_active = True
    await db.delete(activation_token)
    await db.commit()
    return MessageResponseSchema(message="User account activated successfully.")


@router.post("/password-reset/request/", response_model=MessageResponseSchema)
async def request_password_reset(
        reset_data: PasswordResetRequestSchema,
        db: AsyncSession = Depends(get_db)
) -> MessageResponseSchema:
    user_result = await db.execute(
        select(UserModel).where(UserModel.email == str(reset_data.email).lower())
    )
    user = user_result.scalar_one_or_none()
    if user is not None and user.is_active:
        try:
            await db.execute(
                delete(PasswordResetTokenModel).where(
                    PasswordResetTokenModel.user_id == cast(int, user.id)
                )
            )
            reset_token = PasswordResetTokenModel(user_id=cast(int, user.id))
            db.add(reset_token)
            await db.commit()
        except SQLAlchemyError as error:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An error occurred while processing the request."
            ) from error
    return MessageResponseSchema(
        message="If you are registered, you will receive an email with instructions."
    )


@router.post("/reset-password/complete/", response_model=MessageResponseSchema)
async def complete_password_reset(
        reset_data: PasswordResetCompleteRequestSchema,
        db: AsyncSession = Depends(get_db)
) -> MessageResponseSchema:
    try:
        user_result = await db.execute(
            select(UserModel).where(UserModel.email == str(reset_data.email).lower())
        )
        user = user_result.scalar_one_or_none()
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid email or token."
            )

        token_result = await db.execute(
            select(PasswordResetTokenModel).where(
                PasswordResetTokenModel.user_id == cast(int, user.id)
            )
        )
        reset_token = token_result.scalar_one_or_none()
        if reset_token is None or reset_token.token != reset_data.token:
            if reset_token is not None:
                await db.delete(reset_token)
                await db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid email or token."
            )
        if _is_expired(cast(datetime, reset_token.expires_at)):
            await db.delete(reset_token)
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid email or token."
            )

        user.password = reset_data.password
        await db.delete(reset_token)
        await db.commit()
        return MessageResponseSchema(message="Password reset successfully.")
    except HTTPException:
        raise
    except (SQLAlchemyError, ValueError) as error:
        await db.rollback()
        detail = (
            "Invalid email or token."
            if isinstance(error, ValueError)
            else "An error occurred while resetting the password."
        )
        raise HTTPException(
            status_code=(status.HTTP_400_BAD_REQUEST if isinstance(error, ValueError)
                         else status.HTTP_500_INTERNAL_SERVER_ERROR),
            detail=detail
        ) from error


@router.post(
    "/login/",
    response_model=UserLoginResponseSchema,
    status_code=status.HTTP_201_CREATED
)
async def login_user(
        login_data: UserLoginRequestSchema,
        db: AsyncSession = Depends(get_db),
        jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
        settings: BaseAppSettings = Depends(get_settings)
) -> UserLoginResponseSchema:
    result = await db.execute(
        select(UserModel).where(UserModel.email == str(login_data.email).lower())
    )
    user = result.scalar_one_or_none()
    if user is None or not user.verify_password(login_data.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password."
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated."
        )

    token_data = {"user_id": cast(int, user.id)}
    access_token = jwt_manager.create_access_token(token_data)
    refresh_token = jwt_manager.create_refresh_token(token_data)
    refresh_token_record = RefreshTokenModel.create(
        user_id=cast(int, user.id),
        days_valid=settings.LOGIN_TIME_DAYS,
        token=refresh_token
    )
    db.add(refresh_token_record)
    try:
        await db.commit()
    except SQLAlchemyError as error:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the request."
        ) from error
    return UserLoginResponseSchema(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh/", response_model=TokenRefreshResponseSchema)
async def refresh_access_token(
        refresh_data: TokenRefreshRequestSchema,
        db: AsyncSession = Depends(get_db),
        jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager)
) -> TokenRefreshResponseSchema:
    try:
        token_data = jwt_manager.decode_refresh_token(refresh_data.refresh_token)
        user_id = int(token_data["user_id"])
    except (BaseSecurityError, KeyError, TypeError, ValueError) as error:
        detail = str(error) if isinstance(error, BaseSecurityError) else "Invalid token."
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail) from error

    token_result = await db.execute(
        select(RefreshTokenModel).where(RefreshTokenModel.token == refresh_data.refresh_token)
    )
    refresh_token = token_result.scalar_one_or_none()
    if refresh_token is None or cast(int, refresh_token.user_id) != user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token not found."
        )

    user_result = await db.execute(select(UserModel).where(UserModel.id == user_id))
    user = user_result.scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )
    return TokenRefreshResponseSchema(
        access_token=jwt_manager.create_access_token({"user_id": user_id})
    )
