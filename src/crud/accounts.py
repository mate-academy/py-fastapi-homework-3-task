from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from crud.activate_tokens import create_activate_token
from crud.roles import get_role_by_name
from database import UserModel, UserGroupEnum, ActivationTokenModel
from schemas.accounts import UserRegistrationRequestSchema


async def find_user_by_email(db: AsyncSession, email: str) -> UserModel | None:
    return await db.scalar(select(UserModel).where(UserModel.email == email))


async def find_user_by_id(db: AsyncSession, user_id: int) -> UserModel | None:
    return await db.get(UserModel, user_id)


async def create_user(db: AsyncSession, user_data_dict: UserRegistrationRequestSchema):
    user_data_dict = user_data_dict.model_dump()
    user = UserModel(
        email=user_data_dict["email"],
        password=user_data_dict["password"],
        group=await get_role_by_name(db=db, role_name=UserGroupEnum.USER),
    )

    token = create_activate_token(user=user)

    db.add_all([user, token])
    await db.commit()
    await db.refresh(user)
    return user


def activate_user(user: UserModel) -> UserModel:
    user.is_active = True

    return user


def change_user_password(new_password: str, user: UserModel):
    user.password = new_password
    return user
