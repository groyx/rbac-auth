"""Регистрация, вход, выход."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from rbac import sessions
from rbac.database import get_db
from rbac.identity import (
    burn_password_time,
    hash_password,
    issue_token,
    verify_password,
)
from rbac.models import Role, User
from rbac.permissions import current_user
from rbac.schemas import LoginIn, RegisterIn, TokenOut, UserOut

router = APIRouter(prefix="/auth", tags=["Аутентификация"])

DEFAULT_ROLE = "user"

# Один текст на «нет такого email» и на «неверный пароль». Разные ответы
# превращают форму входа в проверку, зарегистрирован ли адрес.
INVALID_CREDENTIALS = "Неверный email или пароль"


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, db: AsyncSession = Depends(get_db)) -> User:
    taken = (
        await db.execute(select(User).where(User.email == body.email))
    ).scalar_one_or_none()
    if taken is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Пользователь с таким email уже зарегистрирован",
        )

    role = (
        await db.execute(select(Role).where(Role.name == DEFAULT_ROLE))
    ).scalar_one_or_none()
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"В базе нет роли по умолчанию '{DEFAULT_ROLE}'",
        )

    user = User(
        last_name=body.last_name,
        first_name=body.first_name,
        middle_name=body.middle_name,
        email=body.email,
        password_hash=hash_password(body.password),
        role_id=role.id,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@router.post("/login", response_model=TokenOut)
async def login(body: LoginIn, db: AsyncSession = Depends(get_db)) -> TokenOut:
    user = (
        await db.execute(select(User).where(User.email == body.email))
    ).scalar_one_or_none()

    if user is None or not user.is_active:
        # Мягко удалённый и несуществующий отвечают одинаково и за то же время.
        burn_password_time(body.password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS
        )

    if not verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS
        )

    session = await sessions.create(db, user.id)
    token = issue_token(user.id, session.id, session.expires_at)
    await db.commit()
    return TokenOut(access_token=token, expires_at=session.expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, db: AsyncSession = Depends(get_db)) -> None:
    current_user(request)
    await sessions.revoke(db, request.state.session_id)
    await db.commit()
