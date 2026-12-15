from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import ActivationTokenModel, UserModel


async def find_activate_token_by_user_email(
    db: AsyncSession, user_email: str, token: str
) -> ActivationTokenModel | None:
    return await db.scalar(
        select(ActivationTokenModel)
        .join(ActivationTokenModel.user)
        .where(UserModel.email == user_email, ActivationTokenModel.token == token)
    )


def create_activate_token(user: UserModel) -> ActivationTokenModel:
    return ActivationTokenModel(user=user)


async def delete_activate_token(db: AsyncSession, token: ActivationTokenModel):
    await db.delete(token)
