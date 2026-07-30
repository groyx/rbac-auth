"""Подключение к базе.

Фабрика сессий лежит в `app.state`, а не в модуле. Причина практическая:
пользователя опознаёт middleware, а он ходит в базу мимо `Depends`. Держи
фабрику модульной переменной, и тесты подменили бы только зависимость, а
middleware остался бы на боевом Postgres и уронил весь офлайн-прогон.
"""

import os
from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import DeclarativeBase

DEFAULT_URL = "postgresql+asyncpg://rbac:rbac@db:5432/rbac"


class Base(DeclarativeBase):
    pass


def make_engine() -> AsyncEngine:
    return create_async_engine(os.environ.get("DATABASE_URL", DEFAULT_URL))


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.session_factory() as session:
        yield session
