"""Fixtures do laboratório de segurança: app, contas, relógio e cliente HTTP."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from secure_api_jwt_rbac.application.ports import Fetcher
from secure_api_jwt_rbac.config import Settings
from secure_api_jwt_rbac.domain.models import Account, Product
from secure_api_jwt_rbac.infrastructure.repositories import (
    InMemoryAccountRepository,
    InMemoryProductRepository,
)
from secure_api_jwt_rbac.infrastructure.security import hash_password
from secure_api_jwt_rbac.interfaces.http.app import create_app

# Relógio congelado perto do "agora" real: o PyJWT valida `exp` com o relógio
# do sistema, então um NOW no passado faria os tokens nascerem expirados.
NOW = datetime.now(UTC)

PASSWORDS = {
    "alice@loja01.example": "senha-forte-alice",
    "bob@loja01.example": "senha-forte-bob",
    "admin@loja01.example": "senha-forte-admin",
}


class FakeClock:
    def __init__(self, now: datetime = NOW) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now

    def set(self, value: datetime) -> None:
        self._now = value


class FakeFetcher(Fetcher):
    def __init__(self, response: str = '{"ok": true}') -> None:
        self.response = response
        self.calls: list[str] = []

    def fetch(self, url: str) -> str:
        self.calls.append(url)
        return self.response


def build_accounts() -> InMemoryAccountRepository:
    profiles = {
        "alice@loja01.example": frozenset({"products:read", "products:write", "proxy:read"}),
        "bob@loja01.example": frozenset({"products:read"}),
        "admin@loja01.example": frozenset({"admin"}),
    }
    accounts = [
        Account(
            email=email,
            password_hash=hash_password(password),
            scopes=profiles[email],
        )
        for email, password in PASSWORDS.items()
    ]
    return InMemoryAccountRepository(accounts)


def build_products() -> InMemoryProductRepository:
    return InMemoryProductRepository(
        [
            Product("prd_alice_001", "alice@loja01.example", "Caneca", 3_990, 1_200),
            Product("prd_bob_001", "bob@loja01.example", "Adesivo", 990, 150),
        ]
    )


def build_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "environment": "test",
        "jwt_secret": "test-secret-0000000000000000000000000000",
        "allowed_proxy_hosts": ["api.loja01.example"],
        "auth_rate_limit_capacity": 100,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture
def settings() -> Settings:
    return build_settings()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def fetcher() -> FakeFetcher:
    return FakeFetcher()


@pytest.fixture
def client(
    settings: Settings, clock: FakeClock, fetcher: FakeFetcher
) -> Iterator[TestClient]:
    app = create_app(settings, build_accounts(), build_products(), clock, fetcher=fetcher)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def login(client: TestClient, email: str, password: str | None = None) -> str:
    response = client.post(
        "/v1/auth/token",
        json={"email": email, "password": password or PASSWORDS[email]},
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
