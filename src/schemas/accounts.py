import re
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

SPECIAL_CHARS_PATTERN = r"[@$!%*?&#]"


def _validate_strong_password(value: str) -> str:
    if not value or value.strip() != value:
        raise ValueError("Password cannot be empty or contain leading/trailing spaces.")
    if len(value) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    if not re.search(r"[a-z]", value):
        raise ValueError("Password must contain at least one lower letter.")
    if not re.search(r"[A-Z]", value):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not re.search(r"\d", value):
        raise ValueError("Password must contain at least one digit.")
    if not re.search(SPECIAL_CHARS_PATTERN, value):
        raise ValueError(
            "Password must contain at least one special character: "
            "@, $, !, %, *, ?, #, &."
        )
    if not re.fullmatch(r"[A-Za-z\d@$!%*?&#]+", value):
        raise ValueError("Password contains unsupported characters.")
    return value


class MessageResponseSchema(BaseModel):
    message: str


class UserRegistrationRequestSchema(BaseModel):
    email: EmailStr
    password: str = Field(...)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class UserRegistrationResponseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr


class UserActivationRequestSchema(BaseModel):
    email: EmailStr
    token: str = Field(..., min_length=1)


class PasswordResetRequestSchema(BaseModel):
    email: EmailStr


class PasswordResetCompleteRequestSchema(BaseModel):
    email: EmailStr
    token: str = Field(..., min_length=1)
    password: str = Field(...)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class UserLoginRequestSchema(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1)


class UserLoginResponseSchema(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class TokenRefreshRequestSchema(BaseModel):
    refresh_token: str = Field(..., min_length=1)


class TokenRefreshResponseSchema(BaseModel):
    access_token: str
    token_type: str = "bearer"
