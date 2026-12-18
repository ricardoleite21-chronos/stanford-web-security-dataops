"""Primitivas de autenticação e sessão; dados de demonstração somente."""

import hashlib
import hmac
import secrets
import time
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
# A dummy hash costs the same as real user verification and never matches by design.
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(32))


def now():
    return int(time.time())


def token():
    return secrets.token_urlsafe(32)


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def password_hash(value):
    if not 12 <= len(value) <= 128:
        raise ValueError("Senha deve ter 12 a 128 caracteres.")
    return HASHER.hash(value)


def password_ok(encoded, value):
    if not isinstance(value, str) or len(value) > 128:
        return False
    try:
        return HASHER.verify(encoded, value)
    except (VerificationError, InvalidHashError):
        return False


def constant_equal(a, b):
    return (
        isinstance(a, str)
        and isinstance(b, str)
        and bool(a)
        and bool(b)
        and hmac.compare_digest(a.encode(), b.encode())
    )


def totp_step(secret, code, at=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdecimal():
        return None
    current = (now() if at is None else at) // 30
    totp = pyotp.TOTP(secret, interval=30)
    # Small clock tolerance; replay is prevented atomically in DB.
    for step in (current, current - 1, current + 1):
        if constant_equal(totp.at(step * 30), code):
            return step
    return None
