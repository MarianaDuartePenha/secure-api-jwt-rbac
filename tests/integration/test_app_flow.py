"""Integração: composition root e fluxo HTTP completo."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secure_api_jwt_rbac.interfaces.http.app import create_app
from secure_api_jwt_rbac.main import build_app

from ..conftest import (
    FakeClock,
    FakeFetcher,
    auth,
    build_accounts,
    build_products,
    build_settings,
    login,
)

pytestmark = pytest.mark.integration


def test_build_app_from_composition_root() -> None:
    app = build_app(build_settings())
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/health").json() == {"status": "ok"}


def test_health_is_public(client: TestClient) -> None:
    assert client.get("/health").status_code == 200


def test_login_and_me(client: TestClient) -> None:
    token = login(client, "alice@loja01.example")
    body = client.get("/v1/accounts/me", headers=auth(token)).json()
    assert body["email"] == "alice@loja01.example"
    assert "products:write" in body["scopes"]


def test_proxy_sem_fetcher_retorna_502() -> None:
    app = create_app(
        build_settings(),
        build_accounts(),
        build_products(),
        FakeClock(),
        fetcher=None,
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        token = login(client, "alice@loja01.example")
        response = client.get(
            "/v1/proxy",
            headers=auth(token),
            params={"url": "https://api.loja01.example/status"},
        )
        assert response.status_code == 502


def test_proxy_resposta_grande_retorna_502(client: TestClient, fetcher: FakeFetcher) -> None:
    fetcher.response = "x" * 10_001
    token = login(client, "alice@loja01.example")
    response = client.get(
        "/v1/proxy",
        headers=auth(token),
        params={"url": "https://api.loja01.example/status"},
    )
    assert response.status_code == 502


def test_rota_inexistente_responde_404(client: TestClient) -> None:
    assert client.get("/v1/nao-existe").status_code == 404
