"""Обвязка для тестов.

База это SQLite в памяти, поэтому прогон не требует ни Docker, ни Postgres, ни
переменных окружения. Фикстур нет намеренно: обычная функция-фабрика читается
без знания того, как pytest подставляет аргументы, и её видно в месте вызова.
"""

from dataclasses import dataclass

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from rbac.app import create_app
from rbac.database import Base
from rbac.seed import seed

ADMIN = ("admin@example.com", "Admin123!")
MANAGER = ("manager@example.com", "Manager123!")
USER = ("user@example.com", "User123!")
GUEST = ("guest@example.com", "Guest123!")

# Пётр из seed.DEMO_USERS: третий по порядку заливки, значит id = 3.
USER_ID = 3


@dataclass
class Harness:
    client: httpx.AsyncClient
    factory: async_sessionmaker[AsyncSession]

    async def aclose(self) -> None:
        await self.client.aclose()


async def make_harness() -> Harness:
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        # StaticPool держит одно соединение: у каждого нового соединения к
        # ":memory:" своя пустая база, и созданные таблицы до теста не доедут.
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as db:
        await seed(db)
        await db.commit()

    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(factory)),
        base_url="http://test",
    )
    return Harness(client=client, factory=factory)


async def login(client: httpx.AsyncClient, credentials: tuple[str, str]) -> str:
    email, password = credentials
    response = await client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def registration(email: str = "new@example.com", password: str = "Passw0rd!") -> dict:
    return {
        "last_name": "Новиков",
        "first_name": "Никита",
        "middle_name": "Олегович",
        "email": email,
        "password": password,
        "password_repeat": password,
    }
