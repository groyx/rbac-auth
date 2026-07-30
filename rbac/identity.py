"""Пароли и токены.

Здесь нет ничего от фреймворка: bcrypt хеширует пароль, PyJWT подписывает
идентификатор сессии. Ради этого модуля проект и затевался — понять, из чего
складывается вход в систему, когда его не выдаёт одна строчка в настройках.
"""

import os
from datetime import datetime, timedelta

import bcrypt
import jwt

ALGORITHM = "HS256"
DEFAULT_TTL_MINUTES = 60

# bcrypt отказывается хешировать пароль длиннее 72 байт и бросает ValueError.
# Ограничение продублировано в схемах ввода, причём именно в БАЙТАХ: max_length
# у pydantic считает символы, и парольная фраза из кириллицы прошла бы проверку
# по символам, а потом уронила хеширование.
MAX_PASSWORD_BYTES = 72

# RFC 7518 требует для HS256 ключ не короче размера выхода хеша. Ключ короче
# уменьшает стоимость перебора подписи, поэтому короткий отвергается сразу, а
# не превращается в предупреждение в логах.
MIN_SECRET_BYTES = 32

DEV_SECRET = "dev-secret-change-me-in-production-32+"


def secret() -> str:
    value = os.environ.get("JWT_SECRET", DEV_SECRET)
    if len(value.encode("utf-8")) < MIN_SECRET_BYTES:
        raise RuntimeError(
            f"JWT_SECRET короче {MIN_SECRET_BYTES} байт: подпись HS256 с таким "
            "ключом ослаблена, задайте длиннее"
        )
    return value


def token_ttl() -> timedelta:
    return timedelta(minutes=int(os.environ.get("JWT_TTL_MINUTES", DEFAULT_TTL_MINUTES)))


def hash_password(raw: str) -> str:
    return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(raw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(raw.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # Хеш в базе битый или не bcrypt. Это отказ, а не пятисотка.
        return False


_dummy_hash: str | None = None


def burn_password_time(raw: str) -> None:
    """Потратить столько же времени, сколько заняла бы реальная проверка.

    Без этого ответ на несуществующий email приходит заметно быстрее, чем на
    существующий с неверным паролем, и база пользователей выгружается простым
    замером времени ответа.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("timing-equalizer")
    verify_password(raw, _dummy_hash)


def issue_token(user_id: int, session_id: str, expires_at: datetime) -> str:
    return jwt.encode(
        {"sub": str(user_id), "sid": session_id, "exp": expires_at},
        secret(),
        algorithm=ALGORITHM,
    )


def decode_token(token: str) -> dict | None:
    """Разобрать токен. None означает «не наш», без подробностей почему.

    Причина отказа наружу не выносится намеренно: истёкший, подделанный и
    испорченный токен для клиента одинаковы.
    """
    try:
        return jwt.decode(token, secret(), algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None
