"""Схемы ввода и вывода.

Pydantic здесь отвечает только за границу HTTP: разобрать тело запроса и
собрать ответ. Никаких решений о доступе тут нет, они в `permissions.py`.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)

from rbac.identity import MAX_PASSWORD_BYTES


def fits_bcrypt(value: str) -> str:
    """Проверить длину пароля в байтах, а не в символах.

    `max_length` у pydantic считает символы, а bcrypt считает байты и на 73-м
    байте бросает ValueError. Парольная фраза из сорока кириллических букв
    проходит проверку по символам и роняет регистрацию пятисоткой.
    """
    if len(value.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Пароль длиннее {MAX_PASSWORD_BYTES} байт в UTF-8")
    return value


class RegisterIn(BaseModel):
    last_name: str = Field(min_length=1, max_length=64)
    first_name: str = Field(min_length=1, max_length=64)
    middle_name: str = Field(default="", max_length=64)
    email: EmailStr
    password: str = Field(min_length=8, max_length=MAX_PASSWORD_BYTES)
    password_repeat: str

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        return fits_bcrypt(value)

    @model_validator(mode="after")
    def passwords_match(self) -> RegisterIn:
        if self.password != self.password_repeat:
            raise ValueError("Пароли не совпадают")
        return self


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    last_name: str
    first_name: str
    middle_name: str
    email: EmailStr
    role_id: int
    is_active: bool


class ProfileIn(BaseModel):
    """Частичное обновление профиля: присланы только меняемые поля."""

    last_name: str | None = Field(default=None, min_length=1, max_length=64)
    first_name: str | None = Field(default=None, min_length=1, max_length=64)
    middle_name: str | None = Field(default=None, max_length=64)
    email: EmailStr | None = None
    password: str | None = Field(
        default=None, min_length=8, max_length=MAX_PASSWORD_BYTES
    )

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        return fits_bcrypt(value)


class RoleIn(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    description: str = Field(default="", max_length=255)


class ElementIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=255)


class NamedOut(BaseModel):
    """Ответ для ролей и элементов: у них одинаковый набор полей."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str


class RuleIn(BaseModel):
    role_id: int
    element_id: int
    read_permission: bool = False
    read_all_permission: bool = False
    create_permission: bool = False
    update_permission: bool = False
    update_all_permission: bool = False
    delete_permission: bool = False
    delete_all_permission: bool = False


class RulePatch(BaseModel):
    read_permission: bool | None = None
    read_all_permission: bool | None = None
    create_permission: bool | None = None
    update_permission: bool | None = None
    update_all_permission: bool | None = None
    delete_permission: bool | None = None
    delete_all_permission: bool | None = None


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    role_id: int
    element_id: int
    read_permission: bool
    read_all_permission: bool
    create_permission: bool
    update_permission: bool
    update_all_permission: bool
    delete_permission: bool
    delete_all_permission: bool


class ObjectIn(BaseModel):
    """Тело для мок-объектов каталога."""

    name: str = Field(min_length=1, max_length=128)


class ObjectOut(BaseModel):
    id: int
    name: str
    owner_id: int
