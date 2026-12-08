"""Portas da aplicação."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from ..domain.models import Account, Product


class AccountRepository(Protocol):
    def find_by_email(self, email: str) -> Account | None: ...


class ProductRepository(Protocol):
    def list_by_owner(self, owner_email: str) -> list[Product]: ...

    def get_for_owner(self, product_id: str, owner_email: str) -> Product | None: ...

    def add(self, product: Product) -> None: ...


class Fetcher(Protocol):
    """Cliente HTTP externo (fake nos testes; allowlist obrigatória)."""

    def fetch(self, url: str) -> str: ...


class Clock(Protocol):
    def now(self) -> datetime: ...
