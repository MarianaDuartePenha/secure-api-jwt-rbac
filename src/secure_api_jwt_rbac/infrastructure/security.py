"""Primitivas de segurança: senha com scrypt e JWT com algoritmo fixo."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import Any

import jwt

from ..config import Settings
from ..domain.errors import UnauthorizedError
from ..domain.models import Account

_ALGORITHM = "HS256"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Formato ``scrypt$salt_hex$hash_hex``; salt aleatório por conta."""
    if not password or len(password) > 256:
        raise ValueError("senha inválida")
    used_salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=used_salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${used_salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Comparação em tempo constante; nunca levanta por formato inválido."""
    try:
        scheme, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(hash_hex)
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


def create_access_token(
    account: Account,
    settings: Settings,
    now: datetime,
    *,
    jti: str | None = None,
) -> str:
    """Emite JWT com ``exp``, ``iat``, ``iss``, ``aud``, ``sub`` e escopos."""
    payload: dict[str, Any] = {
        "sub": account.email,
        "scopes": sorted(account.scopes),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=settings.jwt_ttl_seconds)).timestamp()),
        "jti": jti or secrets.token_urlsafe(16),
    }
    return jwt.encode(payload, settings.jwt_secret.get_secret_value(), algorithm=_ALGORITHM)


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    """Valida assinatura, algoritmo, exp, iss, aud e claims obrigatórias."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[_ALGORITHM],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise UnauthorizedError("token inválido ou expirado") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("sub"), str):
        raise UnauthorizedError("claims inválidas")
    return payload
