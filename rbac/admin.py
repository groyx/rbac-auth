"""Управление правилами доступа.

Роутер не проверяет роль напрямую. Он требует прав на элемент `access_rules`,
то есть управление правилами подчиняется тем же правилам, что и всё остальное.
Отобрал у роли admin строку на `access_rules` — и админ перестал править
правила, не трогая ни строчки кода.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete as sql_delete
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from rbac.database import get_db
from rbac.models import AccessRule, BusinessElement, Role, User
from rbac.permissions import Access, Action, require
from rbac.schemas import ElementIn, NamedOut, RoleIn, RuleIn, RuleOut, RulePatch

router = APIRouter(prefix="/admin", tags=["Правила доступа"])

ELEMENT = "access_rules"


def require_all(action: Action):
    """То же, что require, но область «только свои» здесь считается отказом.

    У ролей, элементов и правил нет владельца, сравнивать `owner_id` не с чем,
    поэтому «свои объекты» для них это пустое множество. Пропусти такой грант
    дальше — и роль, которой права намеренно сузили, получила бы полный доступ
    ко всей матрице: более узкая настройка дала бы больше прав, чем называет.
    """
    base = require(ELEMENT, action)

    async def dependency(access: Access = Depends(base)) -> Access:
        if not access.sees_everything:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Для действия '{action}' над '{ELEMENT}' нужен флаг "
                    "*_all_permission: у правил доступа нет владельца"
                ),
            )
        return access

    return dependency


async def _fetch(db: AsyncSession, model, obj_id: int):
    obj = await db.get(model, obj_id)
    if obj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Не найдено")
    return obj


@router.get("/roles", response_model=list[NamedOut])
async def list_roles(
    access: Access = Depends(require_all("read")),
    db: AsyncSession = Depends(get_db),
) -> list[Role]:
    return list((await db.execute(select(Role).order_by(Role.id))).scalars().all())


@router.post("/roles", response_model=NamedOut, status_code=status.HTTP_201_CREATED)
async def create_role(
    body: RoleIn,
    access: Access = Depends(require_all("create")),
    db: AsyncSession = Depends(get_db),
) -> Role:
    role = Role(name=body.name, description=body.description)
    db.add(role)
    await db.commit()
    await db.refresh(role)
    return role


@router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_role(
    role_id: int,
    access: Access = Depends(require_all("delete")),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Удалить роль, за которой не закреплены учётки.

    Занятую роль удалять нельзя: на Postgres внешний ключ `users.role_id`
    отдаст пятисотку, а на SQLite, где ключи не форсируются, запрос пройдёт и
    оставит учётку с несуществующей ролью. Оба исхода хуже внятного отказа.
    """
    role = await _fetch(db, Role, role_id)

    in_use = (
        await db.execute(select(User.id).where(User.role_id == role_id).limit(1))
    ).first()
    if in_use is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Роль закреплена за учётными записями, сначала переведите их",
        )

    # Правила сносим явно, а не полагаясь на ON DELETE CASCADE: SQLite внешние
    # ключи по умолчанию не форсирует, и строки повисли бы с мёртвым role_id,
    # причём resolve() продолжал бы их находить.
    await db.execute(sql_delete(AccessRule).where(AccessRule.role_id == role_id))
    await db.delete(role)
    await db.commit()


@router.get("/elements", response_model=list[NamedOut])
async def list_elements(
    access: Access = Depends(require_all("read")),
    db: AsyncSession = Depends(get_db),
) -> list[BusinessElement]:
    query = select(BusinessElement).order_by(BusinessElement.id)
    return list((await db.execute(query)).scalars().all())


@router.post(
    "/elements", response_model=NamedOut, status_code=status.HTTP_201_CREATED
)
async def create_element(
    body: ElementIn,
    access: Access = Depends(require_all("create")),
    db: AsyncSession = Depends(get_db),
) -> BusinessElement:
    element = BusinessElement(name=body.name, description=body.description)
    db.add(element)
    await db.commit()
    await db.refresh(element)
    return element


@router.delete("/elements/{element_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_element(
    element_id: int,
    access: Access = Depends(require_all("delete")),
    db: AsyncSession = Depends(get_db),
) -> None:
    element = await _fetch(db, BusinessElement, element_id)
    await db.execute(sql_delete(AccessRule).where(AccessRule.element_id == element_id))
    await db.delete(element)
    await db.commit()


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(
    access: Access = Depends(require_all("read")),
    db: AsyncSession = Depends(get_db),
) -> list[AccessRule]:
    query = select(AccessRule).order_by(AccessRule.id)
    return list((await db.execute(query)).scalars().all())


@router.post("/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(
    body: RuleIn,
    access: Access = Depends(require_all("create")),
    db: AsyncSession = Depends(get_db),
) -> AccessRule:
    await _fetch(db, Role, body.role_id)
    await _fetch(db, BusinessElement, body.element_id)

    exists = (
        await db.execute(
            select(AccessRule).where(
                AccessRule.role_id == body.role_id,
                AccessRule.element_id == body.element_id,
            )
        )
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Правило для этой пары роли и элемента уже есть, правьте его",
        )

    rule = AccessRule(**body.model_dump())
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return rule


@router.patch("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: int,
    body: RulePatch,
    access: Access = Depends(require_all("update")),
    db: AsyncSession = Depends(get_db),
) -> AccessRule:
    rule = await _fetch(db, AccessRule, rule_id)
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(rule, field, value)
    await db.commit()
    await db.refresh(rule)
    return rule


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: int,
    access: Access = Depends(require_all("delete")),
    db: AsyncSession = Depends(get_db),
) -> None:
    await db.delete(await _fetch(db, AccessRule, rule_id))
    await db.commit()
