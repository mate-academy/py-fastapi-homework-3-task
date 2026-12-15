from datetime import datetime, timezone

from fastapi import APIRouter, status, HTTPException
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession  # noqa: F401

from config.dependencies import JWTManager, SettingsDep
from crud.accounts import (
    find_user_by_email,
    create_user,
    activate_user,
    change_user_password,
    find_user_by_id,
)
from crud.activate_tokens import (
    find_activate_token_by_user_email,
    delete_activate_token,
)
from crud.refresh_tokens import create_refresh_token, get_token_by_name
from crud.reset_tokens import (
    create_reset_token,
    get_reset_token_by_user,
    delete_reset_token,
)
from database import (
    SessionDep,
)
from database.validators.accounts import validate_password_strength
from exceptions import BaseSecurityError
from schemas.accounts import (
    UserRegistrationResponseSchema,
    UserRegistrationRequestSchema,
    UserActivationRequestSchema,
    MessageResponseSchema,
    PasswordResetCompleteRequestSchema,
    UserLoginRequestSchema,
    UserLoginResponseSchema,
    TokenRefreshResponseSchema,
    TokenRefreshRequestSchema,
    PasswordResetRequestSchema,
)

router = APIRouter()


@router.post(
    "/register/",
    response_model=UserRegistrationResponseSchema,
    status_code=status.HTTP_201_CREATED,
    responses={  # type: ignore[arg-type]
        409: {
            "description": "A user with this email already exists.",
        },
        500: {"description": "An error occurred during user creation."},
    },
)
async def register(db: SessionDep, user_data: UserRegistrationRequestSchema):
    if await find_user_by_email(db=db, email=user_data.email) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A user with this email {user_data.email} already exists.",
        )

    try:
        return await create_user(db=db, user_data_dict=user_data)
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during user creation.",
        )


@router.post(
    "/activate/",
    response_model=MessageResponseSchema,
    responses={  # type: ignore[arg-type]
        400: {
            "description": "Bad Request - Invalid email, account already active, or invalid/expired token."
        }
    },
)
async def activate(db: SessionDep, user_data: UserActivationRequestSchema):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email does not exist.",
        )

    if user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User account is already active.",
        )

    token = await find_activate_token_by_user_email(
        db=db, user_email=user_data.email, token=user_data.token
    )

    if token is None or token.expires_at.replace(tzinfo=timezone.utc) < datetime.now(
        timezone.utc
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired activation token.",
        )

    try:
        activate_user(user=user)
        await delete_activate_token(db=db, token=token)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during account activation.",
        )

    return {"message": "User account activated successfully."}


@router.post("/password-reset/request/", response_model=MessageResponseSchema)
async def password_reset_request(db: SessionDep, user_data: PasswordResetRequestSchema):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is not None and user.is_active:
        await create_reset_token(db=db, user=user)

    return {
        "message": "If you are registered, you will receive an email with instructions."
    }


@router.post(
    "/reset-password/complete/",
    response_model=MessageResponseSchema,
    responses={  # type: ignore[arg-type]
        400: {"description": "Invalid email or token."},
        500: {"description": "An error occurred while resetting the password."},
    },
)
async def password_reset_complete(
    db: SessionDep, user_data: PasswordResetCompleteRequestSchema
):
    user = await find_user_by_email(db=db, email=user_data.email)

    token_or_email_exc = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Invalid email or token.",
    )

    if user is None or not user.is_active:
        raise token_or_email_exc

    token = await get_reset_token_by_user(db=db, user=user)

    if (
        token is None
        or token.token != user_data.token
        or token.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
    ):
        if token is not None:
            await delete_reset_token(db=db, user=user)
            await db.commit()

        raise token_or_email_exc

    try:
        validate_password_strength(user_data.password)
        change_user_password(new_password=user_data.password, user=user)
        await delete_reset_token(db=db, user=user)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while resetting the password.",
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    return {"message": "Password reset successfully."}


@router.post(
    "/login/",
    response_model=UserLoginResponseSchema,
    responses={  # type: ignore[arg-type]
        401: {"description": "Invalid email or password."},
        403: {"description": "User account is not activated."},
        500: {"description": "An error occurred while processing the request."},
    },
    status_code=201,
)
async def login(
    db: SessionDep,
    user_data: UserLoginRequestSchema,
    jwt_manager: JWTManager,
    settings: SettingsDep,
):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is None or not user.verify_password(user_data.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated.",
        )

    access_token = jwt_manager.create_access_token({"user_id": user.id})
    refresh_token = jwt_manager.create_refresh_token({"user_id": user.id})

    try:
        await create_refresh_token(
            db=db, user=user, token=refresh_token, settings=settings
        )
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the request.",
        )

    return UserLoginResponseSchema(
        access_token=access_token, refresh_token=refresh_token
    )


@router.post(
    "/refresh/",
    response_model=TokenRefreshResponseSchema,
    responses={  # type: ignore[arg-type]
        400: {"description": "Token has expired or was tramped with"},
        401: {"description": "Refresh token not found."},
        404: {"description": "User not found."},
    },
)
async def refresh_access_token(
    db: SessionDep, token_data: TokenRefreshRequestSchema, jwt_manager: JWTManager
):
    try:
        data = jwt_manager.decode_refresh_token(token_data.refresh_token)
    except BaseSecurityError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    token = await get_token_by_name(db=db, token=token_data.refresh_token)

    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token not found."
        )
    elif (
        data["user_id"] != token.user_id
        or await find_user_by_id(db=db, user_id=data["user_id"]) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    return {
        "access_token": jwt_manager.create_access_token({"user_id": data["user_id"]})
    }
