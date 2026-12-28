from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from config import BaseAppSettings, get_jwt_auth_manager, get_settings
from database import (
    ActivationTokenModel,
    PasswordResetTokenModel,
    RefreshTokenModel,
    UserGroupEnum,
    UserGroupModel,
    UserModel,
    get_db,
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

DBSession = Annotated[AsyncSession, Depends(get_db)]
JWTManager = Annotated[
    JWTAuthManagerInterface,
    Depends(get_jwt_auth_manager),
]
Settings = Annotated[BaseAppSettings, Depends(get_settings)]


def is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    return expires_at <= datetime.now(timezone.utc)


@router.post(
    "/register/",
    response_model=UserRegistrationResponseSchema,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    payload: UserRegistrationRequestSchema,
    db: DBSession,
):
    try:
        existing_user = await db.scalar(
            select(UserModel).where(UserModel.email == payload.email.lower())
        )

        if existing_user is not None:
            raise HTTPException(
                status_code=409,
                detail=f"A user with this email {payload.email} already exists.",
            )

        group = await db.scalar(
            select(UserGroupModel).where(
                UserGroupModel.name == UserGroupEnum.USER
            )
        )

        if group is None:
            raise HTTPException(
                status_code=500,
                detail="An error occurred during user creation.",
            )

        user = UserModel.create(
            email=payload.email,
            raw_password=payload.password,
            group_id=group.id,
        )
        db.add(user)

        await db.flush()

        activation_token = ActivationTokenModel(user_id=user.id)
        db.add(activation_token)

        await db.commit()
        await db.refresh(user)

        return user

    except SQLAlchemyError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=500,
            detail="An error occurred during user creation.",
        ) from exc


@router.post(
    "/activate/",
    response_model=MessageResponseSchema,
)
async def activate_account(
    payload: UserActivationRequestSchema,
    db: DBSession,
):
    user = await db.scalar(
        select(UserModel).where(UserModel.email == payload.email.lower())
    )

    if user is None:
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired activation token.",
        )

    if user.is_active:
        raise HTTPException(
            status_code=400,
            detail="User account is already active.",
        )

    token = await db.scalar(
        select(ActivationTokenModel).where(
            ActivationTokenModel.user_id == user.id,
            ActivationTokenModel.token == payload.token,
        )
    )

    if token is None or is_expired(token.expires_at):
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired activation token.",
        )

    user.is_active = True
    await db.delete(token)
    await db.commit()

    return {"message": "User account activated successfully."}


@router.post(
    "/password-reset/request/",
    response_model=MessageResponseSchema,
)
async def request_password_reset(
    payload: PasswordResetRequestSchema,
    db: DBSession,
):
    message = (
        "If you are registered, you will receive an email with instructions."
    )

    user = await db.scalar(
        select(UserModel).where(UserModel.email == payload.email.lower())
    )

    if user is None or not user.is_active:
        return {"message": message}

    await db.execute(
        delete(PasswordResetTokenModel).where(
            PasswordResetTokenModel.user_id == user.id
        )
    )

    token = PasswordResetTokenModel(user_id=user.id)
    db.add(token)
    await db.commit()

    return {"message": message}


@router.post(
    "/reset-password/complete/",
    response_model=MessageResponseSchema,
)
async def complete_password_reset(
    payload: PasswordResetCompleteRequestSchema,
    db: DBSession,
):
    try:
        user = await db.scalar(
            select(UserModel).where(UserModel.email == payload.email.lower())
        )

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=400,
                detail="Invalid email or token.",
            )

        token = await db.scalar(
            select(PasswordResetTokenModel).where(
                PasswordResetTokenModel.user_id == user.id
            )
        )

        if token is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid email or token.",
            )

        if token.token != payload.token:
            await db.delete(token)
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="Invalid email or token.",
            )

        if is_expired(token.expires_at):
            await db.delete(token)
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="Invalid email or token.",
            )

        user.password = payload.password
        await db.delete(token)
        await db.commit()

        return {"message": "Password reset successfully."}

    except SQLAlchemyError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=500,
            detail="An error occurred while resetting the password.",
        ) from exc


@router.post(
    "/login/",
    response_model=UserLoginResponseSchema,
    status_code=status.HTTP_201_CREATED,
)
async def login(
    payload: UserLoginRequestSchema,
    db: DBSession,
    jwt_manager: JWTManager,
    settings: Settings,
):
    user = await db.scalar(
        select(UserModel).where(UserModel.email == payload.email.lower())
    )

    if user is None or not user.verify_password(payload.password):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="User account is not activated.",
        )

    token_data = {"user_id": user.id}

    access_token = jwt_manager.create_access_token(token_data)
    refresh_token = jwt_manager.create_refresh_token(
        token_data,
        expires_delta=timedelta(days=settings.LOGIN_TIME_DAYS),
    )

    token_record = RefreshTokenModel.create(
        user_id=user.id,
        days_valid=settings.LOGIN_TIME_DAYS,
        token=refresh_token,
    )

    try:
        db.add(token_record)
        await db.commit()
    except SQLAlchemyError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=500,
            detail="An error occurred while processing the request.",
        ) from exc

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post(
    "/refresh/",
    response_model=TokenRefreshResponseSchema,
)
async def refresh_access_token(
    payload: TokenRefreshRequestSchema,
    db: DBSession,
    jwt_manager: JWTManager,
):
    try:
        token_data = jwt_manager.decode_refresh_token(payload.refresh_token)
    except BaseSecurityError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token_record = await db.scalar(
        select(RefreshTokenModel).where(
            RefreshTokenModel.token == payload.refresh_token
        )
    )

    if token_record is None:
        raise HTTPException(
            status_code=401,
            detail="Refresh token not found.",
        )

    if is_expired(token_record.expires_at):
        raise HTTPException(
            status_code=400,
            detail="Token has expired.",
        )

    user_id = token_data.get("user_id")

    if not isinstance(user_id, int):
        raise HTTPException(
            status_code=400,
            detail="Invalid token.",
        )

    user = await db.get(UserModel, user_id)

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found.",
        )

    if token_record.user_id != user.id or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="Invalid token.",
        )

    access_token = jwt_manager.create_access_token({"user_id": user.id})

    return {"access_token": access_token}
