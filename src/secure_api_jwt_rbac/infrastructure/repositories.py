"""Repositórios: memória e SQLite (SQL sempre parametrizado)."""

from __future__ import annotations

import sqlite3

from ..domain.models import Account, Product


class InMemoryAccountRepository:
    def __init__(self, accounts: list[Account] | None = None) -> None:
        self._items = {
            account.email.strip().lower(): account for account in accounts or []
        }

    def find_by_email(self, email: str) -> Account | None:
        return self._items.get(email.strip().lower())

    def list_all(self) -> list[Account]:
        return list(self._items.values())


class SQLiteAccountRepository:
    """Usado no login; a query parametrizada impede injeção."""

    def __init__(self, accounts: list[Account] | None = None) -> None:
        self._connection = sqlite3.connect(":memory:", check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            """
            CREATE TABLE accounts (
                email TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                scopes TEXT NOT NULL,
                active INTEGER NOT NULL
            )
            """
        )
        for account in accounts or []:
            self.add(account)

    def add(self, account: Account) -> None:
        self._connection.execute(
            "INSERT OR REPLACE INTO accounts "
            "(email, password_hash, scopes, active) VALUES (?, ?, ?, ?)",
            (
                account.email.lower(),
                account.password_hash,
                ",".join(sorted(account.scopes)),
                int(account.active),
            ),
        )
        self._connection.commit()

    def find_by_email(self, email: str) -> Account | None:
        row = self._connection.execute(
            "SELECT * FROM accounts WHERE email = ?", (email.strip().lower(),)
        ).fetchone()
        if row is None:
            return None
        scopes = frozenset(filter(None, str(row["scopes"]).split(",")))
        return Account(
            email=str(row["email"]),
            password_hash=str(row["password_hash"]),
            scopes=scopes,
            active=bool(row["active"]),
        )

    def list_all(self) -> list[Account]:
        rows = self._connection.execute("SELECT * FROM accounts ORDER BY email").fetchall()
        return [self.find_by_email(str(row["email"])) for row in rows]  # type: ignore[misc]


class InMemoryProductRepository:
    def __init__(self, products: list[Product] | None = None) -> None:
        self._items = {product.product_id: product for product in products or []}

    def list_by_owner(self, owner_email: str) -> list[Product]:
        return [item for item in self._items.values() if item.owner_email == owner_email]

    def get_for_owner(self, product_id: str, owner_email: str) -> Product | None:
        item = self._items.get(product_id)
        if item is None or item.owner_email != owner_email:
            return None
        return item

    def add(self, product: Product) -> None:
        self._items[product.product_id] = product
