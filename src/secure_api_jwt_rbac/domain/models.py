"""Entidades do laboratório: conta e produto com dono."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Account:
    email: str
    password_hash: str
    scopes: frozenset[str] = field(default_factory=frozenset)
    active: bool = True

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "admin" in self.scopes


@dataclass(frozen=True, slots=True)
class Product:
    product_id: str
    owner_email: str
    name: str
    price_cents: int
    internal_cost_cents: int

    def __post_init__(self) -> None:
        if not self.product_id or len(self.product_id) > 60:
            raise ValueError("product_id inválido")
        if not self.name or len(self.name) > 120:
            raise ValueError("nome inválido")
        if self.price_cents < 0 or self.internal_cost_cents < 0:
            raise ValueError("valores não podem ser negativos")
