"""Сборка приложения.

`create_app` принимает готовую фабрику сессий: так тесты подсовывают SQLite
вместо Postgres одним аргументом. Когда фабрика не передана, её создаёт
lifespan, там же поднимаются таблицы и заливаются демо-данные.
"""

from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from rbac import admin, auth, catalog, users
from rbac.database import Base, make_engine
from rbac.identity import decode_token
from rbac.models import User
from rbac.seed import seed
from rbac.sessions import load_valid


def create_app(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if getattr(application.state, "session_factory", None) is None:
            engine = make_engine()
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            application.state.session_factory = async_sessionmaker(
                engine, expire_on_commit=False
            )
            async with application.state.session_factory() as db:
                await seed(db)
                await db.commit()
        yield

    app = FastAPI(
        title="Собственная аутентификация и ролевой доступ",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.session_factory = session_factory

    @app.middleware("http")
    async def attach_user(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Опознать пользователя до обработки запроса.

        Middleware только опознаёт и никогда не отказывает: решение об отказе
        принимает зависимость роута. Откажи здесь — и публичные адреса (вход,
        регистрация, Swagger) закрылись бы заодно со всеми остальными.
        """
        request.state.user = None
        request.state.session_id = None

        header = request.headers.get("authorization", "")
        if header[:7].lower() == "bearer ":
            payload = decode_token(header[7:].strip())
            if payload is not None:
                async with request.app.state.session_factory() as db:
                    session = await load_valid(db, str(payload.get("sid", "")))
                    if session is not None:
                        user = await db.get(User, session.user_id)
                        # Мягко удалённый теряет доступ сразу, не дожидаясь,
                        # пока протухнет уже выданный токен.
                        if user is not None and user.is_active:
                            request.state.user = user
                            request.state.session_id = session.id

        return await call_next(request)

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(admin.router)
    for element, rows in catalog.DATASETS.items():
        app.include_router(catalog.build_router(element, rows))

    return app


app = create_app()
