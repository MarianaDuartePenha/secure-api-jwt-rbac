"""Testes dos repositórios (memória e SQLite) e do guard anti-SSRF."""

from __future__ import annotations

import pytest

from secure_api_jwt_rbac.domain.errors import BlockedRequestError
from secure_api_jwt_rbac.domain.models import Account, Product
from secure_api_jwt_rbac.infrastructure.guard import validate_outbound_url
from secure_api_jwt_rbac.infrastructure.repositories import (
    InMemoryAccountRepository,
    InMemoryProductRepository,
    SQLiteAccountRepository,
)

pytestmark = pytest.mark.unit


def test_in_memory_account_repository_normalizes_email() -> None:
    repo = InMemoryAccountRepository([Account("A@Loja01.example", "h", frozenset())])
    assert repo.find_by_email(" a@loja01.example ") is not None
    assert repo.find_by_email("nao@loja01.example") is None
    assert len(repo.list_all()) == 1


def test_sqlite_account_repository_roundtrip() -> None:
    repo = SQLiteAccountRepository([Account("a@loja01.example", "h", frozenset({"x", "y"}))])
    found = repo.find_by_email("A@loja01.example")
    assert found is not None
    assert found.scopes == frozenset({"x", "y"})
    assert repo.find_by_email("b@loja01.example") is None
    assert [item.email for item in repo.list_all()] == ["a@loja01.example"]


def test_sqlite_account_repository_is_injection_safe() -> None:
    repo = SQLiteAccountRepository([Account("a@loja01.example", "h", frozenset())])
    assert repo.find_by_email("' OR 1=1 --") is None


def test_product_repository_ownership() -> None:
    repo = InMemoryProductRepository(
        [Product("p1", "a@loja01.example", "n", 100, 10)]
    )
    assert repo.get_for_owner("p1", "a@loja01.example") is not None
    assert repo.get_for_owner("p1", "b@loja01.example") is None
    assert repo.get_for_owner("nope", "a@loja01.example") is None
    assert repo.list_by_owner("b@loja01.example") == []


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/",
        "http://localhost/",
        "file:///etc/passwd",
        "ftp://api.loja01.example/",
        "http://user:pass@api.loja01.example/",
        "http://api.loja01.example:8080/",
        "",
    ],
)
def test_guard_blocks_unsafe_urls(url: str) -> None:
    with pytest.raises(BlockedRequestError):
        validate_outbound_url(url, ["api.loja01.example"])


def test_guard_rejects_too_long_url() -> None:
    with pytest.raises(BlockedRequestError):
        validate_outbound_url("https://api.loja01.example/" + "a" * 3000, ["api.loja01.example"])


def test_guard_allows_allowlisted_host() -> None:
    url = "https://api.loja01.example/status"
    assert validate_outbound_url(url, ["api.loja01.example"]) == url
