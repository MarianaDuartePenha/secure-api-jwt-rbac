"""Testes unitários das primitivas de segurança e da configuração."""

from __future__ import annotations

from datetime import timedelta

import pytest

from secure_api_jwt_rbac.config import Settings
from secure_api_jwt_rbac.domain.errors import UnauthorizedError
from secure_api_jwt_rbac.domain.models import Account, Product
from secure_api_jwt_rbac.infrastructure.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

from ..conftest import NOW, build_settings


def test_hash_is_salted_and_verifiable() -> None:
    first = hash_password("senha-forte-123")
    second = hash_password("senha-forte-123")
    assert first != second
    assert first.startswith("scrypt$")
    assert verify_password("senha-forte-123", first)
    assert not verify_password("outra-senha", first)


def test_hash_rejects_empty_or_huge_password() -> None:
    with pytest.raises(ValueError):
        hash_password("")
    with pytest.raises(ValueError):
        hash_password("x" * 257)


def test_verify_handles_malformed_hash() -> None:
    assert not verify_password("x", "formato-errado")
    assert not verify_password("x", "outro$aa$bb")


def test_token_roundtrip() -> None:
    settings = build_settings()
    account = Account("alice@loja01.example", hash_password("senha-forte-123"), frozenset({"a"}))
    token = create_access_token(account, settings, NOW)
    payload = decode_access_token(token, settings)
    assert payload["sub"] == "alice@loja01.example"
    assert payload["scopes"] == ["a"]


def test_token_with_wrong_secret_is_rejected() -> None:
    account = Account("alice@loja01.example", "x", frozenset())
    token = create_access_token(account, build_settings(), NOW)
    other = build_settings(jwt_secret="outro-segredo-0000000000000000000000000")
    with pytest.raises(UnauthorizedError):
        decode_access_token(token, other)


def test_expired_token_is_rejected() -> None:
    settings = build_settings()
    account = Account("alice@loja01.example", "x", frozenset())
    token = create_access_token(account, settings, NOW - timedelta(hours=2))
    with pytest.raises(UnauthorizedError):
        decode_access_token(token, settings)


def test_short_secret_is_rejected() -> None:
    with pytest.raises(ValueError):
        Settings(jwt_secret="curto")


def test_production_rejects_debug_and_example_secret() -> None:
    with pytest.raises(ValueError):
        Settings(environment="production", debug=True)
    with pytest.raises(ValueError):
        Settings(environment="production", jwt_secret="dev-only-change-me-000000000000000000000000")


def test_production_accepts_strong_secret() -> None:
    settings = Settings(
        environment="production",
        jwt_secret="a" * 40,
    )
    assert settings.is_production is True


def test_account_has_scope_and_admin_bypass() -> None:
    account = Account("x@loja01.example", "h", frozenset({"products:read"}))
    assert account.has_scope("products:read")
    assert not account.has_scope("products:write")
    admin = Account("a@loja01.example", "h", frozenset({"admin"}))
    assert admin.has_scope("qualquer:coisa")


@pytest.mark.parametrize(
    "factory",
    [
        lambda: Product("", "o@loja01.example", "n", 1, 1),
        lambda: Product("p", "o@loja01.example", "", 1, 1),
        lambda: Product("p", "o@loja01.example", "n", -1, 1),
        lambda: Product("p", "o@loja01.example", "n", 1, -1),
        lambda: Product("p" * 61, "o@loja01.example", "n", 1, 1),
    ],
)
def test_invalid_product_is_rejected(factory: object) -> None:
    with pytest.raises(ValueError):
        factory()  # type: ignore[operator]
