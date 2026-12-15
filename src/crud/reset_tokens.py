from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from database import PasswordResetTokenModel, UserModel


async def delete_reset_token(db: AsyncSession, user: UserModel):
    await db.execute(
        delete(PasswordResetTokenModel).where(
            PasswordResetTokenModel.user_id == user.id
        )
    )


async def create_reset_token(
    db: AsyncSession, user: UserModel
) -> PasswordResetTokenModel:
    await delete_reset_token(db=db, user=user)

    token = PasswordResetTokenModel(user=user)
    db.add(token)
    await db.commit()
    await db.refresh(token)

    return token


async def get_reset_token_by_user(
    db: AsyncSession, user: UserModel
) -> PasswordResetTokenModel | None:
    return await db.scalar(
        select(PasswordResetTokenModel).where(
            PasswordResetTokenModel.user_id == user.id
        )
    )
