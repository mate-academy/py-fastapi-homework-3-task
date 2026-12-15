from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import UserGroupModel


async def get_role_by_name(db: AsyncSession, role_name: str) -> UserGroupModel | None:
    return await db.scalar(
        select(UserGroupModel).where(UserGroupModel.name == role_name)
    )
