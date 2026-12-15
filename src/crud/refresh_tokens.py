from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings as base_settings
from database import UserModel, RefreshTokenModel


async def create_refresh_token(
    db: AsyncSession,
    user: UserModel,
    token: str,
    settings: base_settings.BaseAppSettings,
) -> RefreshTokenModel:
    token = RefreshTokenModel.create(
        token=token, user_id=user.id, days_valid=settings.LOGIN_TIME_DAYS
    )

    db.add(token)
    await db.commit()
    await db.refresh(token)

    return token


async def get_token_by_name(db: AsyncSession, token: str) -> RefreshTokenModel | None:
    return await db.scalar(
        select(RefreshTokenModel).where(RefreshTokenModel.token == token)
    )
