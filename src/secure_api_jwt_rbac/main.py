"""Composition root do laboratório de segurança da loja_01.

Monta contas de demonstração, produtos e as implementações reais das portas.
Nenhuma senha real: os usuários existem só para exercitar os controles.
"""

from __future__ import annotations

from .application.ports import Fetcher
from .config import Settings
from .domain.models import Account, Product
from .infrastructure.guard import SystemClock, validate_outbound_url
from .infrastructure.repositories import (
    InMemoryAccountRepository,
    InMemoryProductRepository,
)
from .infrastructure.security import hash_password
from .interfaces.http.app import create_app

_DEMO_PASSWORDS = {
    "alice@loja01.example": "senha-forte-alice",
    "bob@loja01.example": "senha-forte-bob",
    "admin@loja01.example": "senha-forte-admin",
}


class DemoFetcher:
    """Cliente externo de demonstração: só responde ao host da allowlist."""

    def __init__(self, allowed_hosts: list[str]) -> None:
        self._allowed_hosts = allowed_hosts
        self.calls: list[str] = []

    def fetch(self, url: str) -> str:
        validate_outbound_url(url, self._allowed_hosts)
        self.calls.append(url)
        return '{"status": "ok", "source": "fake-upstream"}'


def _demo_accounts() -> list[Account]:
    profiles = {
        "alice@loja01.example": frozenset({"products:read", "products:write", "proxy:read"}),
        "bob@loja01.example": frozenset({"products:read"}),
        "admin@loja01.example": frozenset({"admin"}),
    }
    return [
        Account(
            email=email,
            password_hash=hash_password(password),
            scopes=profiles[email],
        )
        for email, password in _DEMO_PASSWORDS.items()
    ]


def _demo_products() -> list[Product]:
    return [
        Product(
            product_id="prd_alice_001",
            owner_email="alice@loja01.example",
            name="Caneca loja_01",
            price_cents=3_990,
            internal_cost_cents=1_200,
        ),
        Product(
            product_id="prd_alice_002",
            owner_email="alice@loja01.example",
            name="Camiseta loja_01",
            price_cents=7_990,
            internal_cost_cents=2_800,
        ),
        Product(
            product_id="prd_bob_001",
            owner_email="bob@loja01.example",
            name="Adesivo loja_01",
            price_cents=990,
            internal_cost_cents=150,
        ),
    ]


def build_app(
    settings: Settings | None = None,
    *,
    fetcher: Fetcher | None = None,
) -> object:
    resolved = settings or Settings()
    accounts = InMemoryAccountRepository(_demo_accounts())
    products = InMemoryProductRepository(_demo_products())
    return create_app(
        resolved,
        accounts,
        products,
        SystemClock(),
        fetcher=fetcher or DemoFetcher(resolved.allowed_proxy_hosts),
    )


app = build_app()
