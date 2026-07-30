"""Что именно делает токен недействительным."""

from datetime import timedelta

import jwt
import pytest
from sqlalchemy import select

from rbac.identity import (
    ALGORITHM,
    DEV_SECRET,
    MIN_SECRET_BYTES,
    decode_token,
    hash_password,
    secret,
    verify_password,
)
from rbac.models import UserSession, utcnow
from tests.helpers import ADMIN, bearer, login, make_harness


async def test_token_signed_with_foreign_key_is_rejected():
    h = await make_harness()
    try:
        forged = jwt.encode(
            {"sub": "1", "sid": "any", "exp": utcnow() + timedelta(hours=1)},
            "someone-elses-secret-also-32-bytes-ok",
            algorithm=ALGORITHM,
        )
        response = await h.client.get("/users/me", headers=bearer(forged))
        assert response.status_code == 401
    finally:
        await h.aclose()


async def test_expired_signature_is_rejected():
    h = await make_harness()
    try:
        stale = jwt.encode(
            {"sub": "1", "sid": "any", "exp": utcnow() - timedelta(minutes=1)},
            DEV_SECRET,
            algorithm=ALGORITHM,
        )
        response = await h.client.get("/users/me", headers=bearer(stale))
        assert response.status_code == 401
    finally:
        await h.aclose()


async def test_valid_signature_over_expired_session_is_rejected():
    """Подпись живая, а строка сессии протухла. Ответ обязан совпасть с 401."""
    h = await make_harness()
    try:
        token = await login(h.client, ADMIN)

        async with h.factory() as db:
            session = (await db.execute(select(UserSession))).scalars().one()
            session.expires_at = utcnow() - timedelta(seconds=1)
            await db.commit()

        response = await h.client.get("/users/me", headers=bearer(token))
        assert response.status_code == 401
    finally:
        await h.aclose()


async def test_garbage_in_authorization_header_is_not_a_crash():
    h = await make_harness()
    try:
        for value in ("Bearer", "Bearer ", "Bearer ...", "Basic abc", "nonsense"):
            response = await h.client.get("/users/me", headers={"Authorization": value})
            assert response.status_code == 401, value
    finally:
        await h.aclose()


def test_decode_rejects_tampered_payload():
    good = jwt.encode({"sub": "1", "sid": "s"}, DEV_SECRET, algorithm=ALGORITHM)
    head, payload, signature = good.split(".")
    tampered = f"{head}.{payload[:-2]}xx.{signature}"
    assert decode_token(tampered) is None


def test_short_secret_is_refused_outright(monkeypatch):
    """Слабый ключ должен ронять запуск, а не оставаться строчкой в логах."""
    monkeypatch.setenv("JWT_SECRET", "too-short")
    with pytest.raises(RuntimeError):
        secret()

    long_enough = "x" * MIN_SECRET_BYTES
    monkeypatch.setenv("JWT_SECRET", long_enough)
    assert secret() == long_enough


def test_password_hash_is_salted():
    """Два одинаковых пароля дают разные хеши, иначе база выдаёт совпадения."""
    first = hash_password("Passw0rd!")
    second = hash_password("Passw0rd!")
    assert first != second
    assert verify_password("Passw0rd!", first)
    assert verify_password("Passw0rd!", second)
    assert not verify_password("Passw0rd", first)


def test_broken_hash_is_a_refusal_not_a_crash():
    assert verify_password("whatever", "не-хеш-вовсе") is False
