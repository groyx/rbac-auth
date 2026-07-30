"""Жизненный цикл сессии.

Токен подписан, но подпись нельзя отозвать: пока не истечёт `exp`, он
действителен, даже если пользователь нажал «выйти». Строка в таблице сессий и
есть право токена на существование, поэтому logout, мягкое удаление и смена
пароля срабатывают мгновенно.
"""

import uuid

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from rbac.identity import token_ttl
from rbac.models import UserSession, utcnow


async def create(db: AsyncSession, user_id: int) -> UserSession:
    now = utcnow()
    session = UserSession(
        id=str(uuid.uuid4()),
        user_id=user_id,
        issued_at=now,
        expires_at=now + token_ttl(),
    )
    db.add(session)
    await db.flush()
    return session


async def load_valid(db: AsyncSession, session_id: str) -> UserSession | None:
    if not session_id:
        return None
    session = await db.get(UserSession, session_id)
    if session is None or session.revoked_at is not None:
        return None
    if session.expires_at <= utcnow():
        return None
    return session


async def revoke(db: AsyncSession, session_id: str) -> None:
    await db.execute(
        update(UserSession)
        .where(UserSession.id == session_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


async def revoke_all_for_user(
    db: AsyncSession, user_id: int, keep: str | None = None
) -> None:
    """Отозвать все живые сессии пользователя, кроме `keep`.

    `keep` нужен при смене пароля: текущий сеанс разлогинивать незачем, а вот
    остальные устройства обязаны отвалиться.
    """
    stmt = update(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
    )
    if keep is not None:
        stmt = stmt.where(UserSession.id != keep)
    await db.execute(stmt.values(revoked_at=utcnow()))
