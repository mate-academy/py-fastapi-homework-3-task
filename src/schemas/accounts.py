from pydantic import BaseModel, EmailStr, field_validator

from database import accounts_validators


class EmailRequestSchema(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).lower()


class StrongPasswordSchema(BaseModel):
    password: str

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return accounts_validators.validate_password_strength(value)


class UserRegistrationRequestSchema(
    EmailRequestSchema,
    StrongPasswordSchema,
):
    pass


class UserRegistrationResponseSchema(BaseModel):
    id: int
    email: EmailStr


class UserActivationRequestSchema(EmailRequestSchema):
    token: str


class PasswordResetRequestSchema(EmailRequestSchema):
    pass


class PasswordResetCompleteRequestSchema(
    EmailRequestSchema,
    StrongPasswordSchema,
):
    token: str


class UserLoginRequestSchema(EmailRequestSchema):
    password: str


class UserLoginResponseSchema(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class TokenRefreshRequestSchema(BaseModel):
    refresh_token: str


class TokenRefreshResponseSchema(BaseModel):
    access_token: str


class MessageResponseSchema(BaseModel):
    message: str
