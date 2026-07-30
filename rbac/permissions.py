"""Движок правил доступа.

Правило это строка (роль, элемент) с семью флагами. Отсутствие строки читается
как запрет: при обратном умолчании любая забытая роль автоматически получала бы
доступ ко всякому новому элементу, который появится в системе.

Проверка возвращает не «да/нет», а область видимости. Различие
`read_permission` и `read_all_permission` осмысленно только если роут знает,
фильтровать ли выдачу по владельцу, поэтому область доезжает до роута.
"""

from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from rbac.database import get_db
from rbac.models import AccessRule, BusinessElement, User

Action = Literal["read", "create", "update", "delete"]
Scope = Literal["all", "own", "none"]

# действие -> (флаг «свои объекты», флаг «все объекты»)
FLAGS: dict[str, tuple[str, str | None]] = {
    "read": ("read_permission", "read_all_permission"),
    "create": ("create_permission", None),
    "update": ("update_permission", "update_all_permission"),
    "delete": ("delete_permission", "delete_all_permission"),
}


@dataclass(frozen=True)
class Access:
    """Разрешение, выданное конкретному пользователю на конкретное действие."""

    user: User
    element: str
    action: str
    scope: Scope

    @property
    def sees_everything(self) -> bool:
        return self.scope == "all"

    def owns(self, owner_id: int | None) -> bool:
        """Доступен ли пользователю объект с таким владельцем."""
        if self.scope == "all":
            return True
        return owner_id is not None and owner_id == self.user.id


def unauthenticated() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Не удалось определить пользователя",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def resolve(db: AsyncSession, role_id: int, element: str, action: str) -> Scope:
    own_flag, all_flag = FLAGS[action]
    rule = (
        await db.execute(
            select(AccessRule)
            .join(BusinessElement, AccessRule.element_id == BusinessElement.id)
            .where(AccessRule.role_id == role_id, BusinessElement.name == element)
        )
    ).scalar_one_or_none()

    if rule is None:
        return "none"
    if all_flag is not None and getattr(rule, all_flag):
        return "all"
    if getattr(rule, own_flag):
        # У создания области нет: разрешено значит разрешено.
        return "own" if all_flag is not None else "all"
    return "none"


def require(element: str, action: Action):
    """Зависимость: пользователь опознан и роль допущена к действию.

    401 и 403 разведены намеренно. Отсутствие пользователя это провал
    аутентификации, отсутствие права при опознанном пользователе это провал
    авторизации, и путать их в ответе нельзя.
    """

    async def dependency(
        request: Request, db: AsyncSession = Depends(get_db)
    ) -> Access:
        user: User | None = getattr(request.state, "user", None)
        if user is None:
            raise unauthenticated()

        scope = await resolve(db, user.role_id, element, action)
        if scope == "none":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Роли не разрешено действие '{action}' над объектом '{element}'",
            )
        return Access(user=user, element=element, action=action, scope=scope)

    return dependency


def current_user(request: Request) -> User:
    """Опознанный пользователь без проверки прав, для личного кабинета."""
    user: User | None = getattr(request.state, "user", None)
    if user is None:
        raise unauthenticated()
    return user
