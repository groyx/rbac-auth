"""Личный кабинет и список пользователей."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from rbac import sessions
from rbac.database import get_db
from rbac.identity import hash_password
from rbac.models import User
from rbac.permissions import Access, current_user, require
from rbac.schemas import ProfileIn, UserOut

router = APIRouter(tags=["Пользователи"])


@router.get("/users/me", response_model=UserOut)
async def read_me(request: Request) -> User:
    return current_user(request)


@router.patch("/users/me", response_model=UserOut)
async def update_me(
    body: ProfileIn, request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    me = current_user(request)
    user = await db.get(User, me.id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Не найдено")

    if body.email is not None and body.email != user.email:
        taken = (
            await db.execute(select(User).where(User.email == body.email))
        ).scalar_one_or_none()
        if taken is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Этот email уже занят",
            )
        user.email = body.email

    for field in ("last_name", "first_name", "middle_name"):
        value = getattr(body, field)
        if value is not None:
            setattr(user, field, value)

    if body.password is not None:
        user.password_hash = hash_password(body.password)
        # Смена пароля должна выкидывать чужие устройства, иначе украденный
        # токен переживает смену пароля. Текущий сеанс сохраняем.
        await sessions.revoke_all_for_user(db, user.id, keep=request.state.session_id)

    await db.commit()
    await db.refresh(user)
    return user


@router.delete("/users/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_me(request: Request, db: AsyncSession = Depends(get_db)) -> None:
    """Мягкое удаление: запись остаётся, вход закрывается, сессии гасятся."""
    me = current_user(request)
    user = await db.get(User, me.id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Не найдено")

    user.is_active = False
    await sessions.revoke_all_for_user(db, user.id)
    await db.commit()


@router.get("/users", response_model=list[UserOut])
async def list_users(
    access: Access = Depends(require("users", "read")),
    db: AsyncSession = Depends(get_db),
) -> list[User]:
    query = select(User).order_by(User.id)
    if not access.sees_everything:
        # Право только на свои объекты: для учёток «свой объект» это ты сам.
        query = query.where(User.id == access.user.id)
    return list((await db.execute(query)).scalars().all())
