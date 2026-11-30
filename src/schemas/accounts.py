from pydantic import BaseModel, EmailStr, field_validator, ConfigDict

from database.validators import accounts as accounts_validators


class ValidatePasswordMixin:

    @field_validator("password", mode="after")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return accounts_validators.validate_password_strength(value)


class UserBase(BaseModel):
    email: EmailStr

    @field_validator("email", mode="after")
    @classmethod
    def validate_email(cls, value: EmailStr) -> EmailStr:
        return accounts_validators.validate_email(value)


class PasswordResetRequestSchema(UserBase):
    pass


class UserRegistrationRequestSchema(ValidatePasswordMixin, UserBase):
    password: str


class UserLoginRequestSchema(UserBase):
    password: str


class UserLoginResponseSchema(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class TokenRefreshRequestSchema(BaseModel):
    refresh_token: str


class TokenRefreshResponseSchema(BaseModel):
    access_token: str


class UserActivationRequestSchema(UserBase):
    token: str


class UserRegistrationResponseSchema(UserBase):
    id: int

    model_config = ConfigDict(from_attributes=True)


class MessageResponseSchema(BaseModel):
    message: str


class PasswordResetCompleteRequestSchema(UserBase):
    password: str
    token: str
