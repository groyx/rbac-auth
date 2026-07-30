"""Регистрация, вход, выход, мягкое удаление."""

from sqlalchemy import select

from rbac.models import User, UserSession
from tests.helpers import (
    ADMIN,
    USER,
    bearer,
    login,
    make_harness,
    registration,
)


async def test_registration_creates_active_user():
    h = await make_harness()
    try:
        response = await h.client.post("/auth/register", json=registration())
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["email"] == "new@example.com"
        assert body["is_active"] is True
        assert "password" not in body and "password_hash" not in body
    finally:
        await h.aclose()


async def test_password_repeat_must_match():
    h = await make_harness()
    try:
        payload = registration()
        payload["password_repeat"] = "SomethingElse1!"
        response = await h.client.post("/auth/register", json=payload)
        assert response.status_code == 422
    finally:
        await h.aclose()


async def test_duplicate_email_is_rejected():
    h = await make_harness()
    try:
        payload = registration(email="admin@example.com")
        response = await h.client.post("/auth/register", json=payload)
        assert response.status_code == 409
    finally:
        await h.aclose()


async def test_wrong_password_and_unknown_email_look_identical():
    """Разные ответы превратили бы форму входа в проверку наличия адреса."""
    h = await make_harness()
    try:
        wrong = await h.client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "nope12345"}
        )
        missing = await h.client.post(
            "/auth/login", json={"email": "ghost@example.com", "password": "nope12345"}
        )
        assert wrong.status_code == missing.status_code == 401
        assert wrong.json()["detail"] == missing.json()["detail"]
    finally:
        await h.aclose()


async def test_logout_kills_the_token_immediately():
    h = await make_harness()
    try:
        token = await login(h.client, ADMIN)
        assert (await h.client.get("/users/me", headers=bearer(token))).status_code == 200

        assert (await h.client.post("/auth/logout", headers=bearer(token))).status_code == 204

        after = await h.client.get("/users/me", headers=bearer(token))
        assert after.status_code == 401, "подпись ещё валидна, но сессия отозвана"
    finally:
        await h.aclose()


async def test_soft_deleted_user_cannot_login_and_loses_live_token():
    h = await make_harness()
    try:
        token = await login(h.client, USER)
        assert (await h.client.delete("/users/me", headers=bearer(token))).status_code == 204

        # Запись осталась, но неактивной.
        async with h.factory() as db:
            user = (
                await db.execute(select(User).where(User.email == USER[0]))
            ).scalar_one()
            assert user.is_active is False

        again = await h.client.post(
            "/auth/login", json={"email": USER[0], "password": USER[1]}
        )
        assert again.status_code == 401

        stale = await h.client.get("/users/me", headers=bearer(token))
        assert stale.status_code == 401, "старый токен обязан умереть вместе с учёткой"
    finally:
        await h.aclose()


async def test_password_change_drops_other_devices_but_keeps_current():
    h = await make_harness()
    try:
        first = await login(h.client, USER)
        second = await login(h.client, USER)

        changed = await h.client.patch(
            "/users/me",
            json={"password": "BrandNew1!"},
            headers=bearer(second),
        )
        assert changed.status_code == 200, changed.text

        assert (await h.client.get("/users/me", headers=bearer(second))).status_code == 200
        assert (await h.client.get("/users/me", headers=bearer(first))).status_code == 401

        async with h.factory() as db:
            revoked = (
                await db.execute(
                    select(UserSession).where(UserSession.revoked_at.is_not(None))
                )
            ).scalars().all()
            assert len(revoked) == 1
    finally:
        await h.aclose()


async def test_email_change_rejects_taken_address():
    h = await make_harness()
    try:
        token = await login(h.client, USER)
        response = await h.client.patch(
            "/users/me",
            json={"email": "admin@example.com"},
            headers=bearer(token),
        )
        assert response.status_code == 409
    finally:
        await h.aclose()


async def test_multibyte_password_over_72_bytes_is_refused_not_crashed():
    """bcrypt считает байты, pydantic считает символы.

    Сорок кириллических символов это 76 байт: проверка по длине строки их
    пропускает, а хеширование падает с ValueError и отдаёт пятисотку.
    """
    h = await make_harness()
    try:
        too_long = "Dd1!" + "Пароль" * 6  # 40 символов, 76 байт

        registered = await h.client.post(
            "/auth/register", json=registration(password=too_long)
        )
        assert registered.status_code == 422, registered.text

        token = await login(h.client, USER)
        changed = await h.client.patch(
            "/users/me", json={"password": too_long}, headers=bearer(token)
        )
        assert changed.status_code == 422, changed.text

        fits = "Пароль" * 5 + "Dd1!"  # 34 символа, 64 байта
        ok = await h.client.post(
            "/auth/register", json=registration("ru@example.com", fits)
        )
        assert ok.status_code == 201, ok.text

        entered = await h.client.post(
            "/auth/login", json={"email": "ru@example.com", "password": fits}
        )
        assert entered.status_code == 200
    finally:
        await h.aclose()


async def test_logout_without_token_is_unauthenticated():
    h = await make_harness()
    try:
        assert (await h.client.post("/auth/logout")).status_code == 401
    finally:
        await h.aclose()
