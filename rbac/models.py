"""Таблицы.

Четыре таблицы авторизации (`roles`, `business_elements`, `access_roles_rules`,
`users`) плюс `sessions`. Бизнес-объекты таблиц не имеют и живут в памяти:
хранить их незачем, они нужны только как мишень для проверки прав, см.
`catalog.py`.

Про время: везде хранится наивный UTC, а не timezone-aware. SQLite таймзону не
хранит и возвращает наивные datetime, поэтому сравнение `expires_at <= now()`
с aware-значением падало бы с TypeError ровно в проверке сессии. Один формат
на обе базы дешевле, чем нормализация на каждом чтении.
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from rbac.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Role(Base):
    """Роль: admin, manager, user, guest."""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    description: Mapped[str] = mapped_column(String(255), default="")


class BusinessElement(Base):
    """Объект приложения, к которому разграничивается доступ.

    Сами правила доступа тоже объявлены элементом (`access_rules`). Благодаря
    этому админское API управления правилами проходит через общий движок
    проверки, а не через захардкоженное сравнение роли со строкой "admin".
    """

    __tablename__ = "business_elements"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    description: Mapped[str] = mapped_column(String(255), default="")


class AccessRule(Base):
    """Права одной роли на один элемент.

    Пара флагов на действие: `*_permission` разрешает работать со своими
    объектами, `*_all_permission` со всеми. У создания второго флага нет:
    объекта, которым можно владеть, в этот момент ещё не существует.
    """

    __tablename__ = "access_roles_rules"
    __table_args__ = (UniqueConstraint("role_id", "element_id", name="uq_role_element"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    role_id: Mapped[int] = mapped_column(
        ForeignKey("roles.id", ondelete="CASCADE"), index=True
    )
    element_id: Mapped[int] = mapped_column(
        ForeignKey("business_elements.id", ondelete="CASCADE"), index=True
    )

    read_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    read_all_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    create_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    update_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    update_all_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    delete_permission: Mapped[bool] = mapped_column(Boolean, default=False)
    delete_all_permission: Mapped[bool] = mapped_column(Boolean, default=False)


class User(Base):
    """Учётная запись.

    Удаление мягкое: `is_active=False`, строка остаётся. Логин после этого
    запрещён, а все выданные сессии отзываются, иначе удалённый пользователь
    продолжал бы ходить с валидным токеном до истечения его срока.
    """

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    last_name: Mapped[str] = mapped_column(String(64))
    first_name: Mapped[str] = mapped_column(String(64))
    middle_name: Mapped[str] = mapped_column(String(64), default="")
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow
    )


class UserSession(Base):
    """Выданная сессия.

    Подпись токена отозвать нельзя, а строку в этой таблице можно. Поэтому
    именно она, а не `exp` внутри JWT, определяет, жив ли токен.
    """

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    issued_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True, default=None
    )
