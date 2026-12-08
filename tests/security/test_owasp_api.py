"""Provas de ataque bloqueado, um teste por controle do OWASP API Top 10."""

from __future__ import annotations

from datetime import timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from secure_api_jwt_rbac.config import Settings
from secure_api_jwt_rbac.interfaces.http.app import create_app

from ..conftest import (
    NOW,
    FakeClock,
    FakeFetcher,
    auth,
    build_accounts,
    build_products,
    build_settings,
    login,
)

pytestmark = pytest.mark.security


# --- API1: Broken Object Level Authorization (BOLA/IDOR) -------------------


def test_bola_alice_ve_proprio_produto(client: TestClient) -> None:
    token = login(client, "alice@loja01.example")
    response = client.get("/v1/products/prd_alice_001", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["product_id"] == "prd_alice_001"


def test_bola_bob_nao_ve_produto_da_alice(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    response = client.get("/v1/products/prd_alice_001", headers=auth(token))
    # 404 e não 403: não confirma a existência do recurso alheio.
    assert response.status_code == 404


def test_lista_so_traz_produtos_do_dono(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    body = client.get("/v1/products", headers=auth(token)).json()
    assert [item["product_id"] for item in body] == ["prd_bob_001"]


# --- API2: Broken Authentication -------------------------------------------


def test_sem_token_e_401(client: TestClient) -> None:
    assert client.get("/v1/products").status_code == 401


def test_alg_none_e_rejeitado(client: TestClient, settings: Settings) -> None:
    forged = jwt.encode(
        {
            "sub": "bob@loja01.example",
            "scopes": ["admin"],
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(NOW.timestamp()),
            "exp": int((NOW + timedelta(minutes=5)).timestamp()),
            "jti": "x",
        },
        key="",
        algorithm="none",
    )
    response = client.get("/v1/accounts/me", headers=auth(forged))
    assert response.status_code == 401


def test_token_expirado_e_401(client: TestClient, settings: Settings) -> None:
    expired = jwt.encode(
        {
            "sub": "bob@loja01.example",
            "scopes": [],
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int((NOW - timedelta(hours=1)).timestamp()),
            "exp": int((NOW - timedelta(minutes=30)).timestamp()),
            "jti": "x",
        },
        key=settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    assert client.get("/v1/accounts/me", headers=auth(expired)).status_code == 401


def test_audiencia_errada_e_401(client: TestClient, settings: Settings) -> None:
    wrong_aud = jwt.encode(
        {
            "sub": "bob@loja01.example",
            "scopes": [],
            "iss": settings.jwt_issuer,
            "aud": "outra-api",
            "iat": int(NOW.timestamp()),
            "exp": int((NOW + timedelta(minutes=5)).timestamp()),
            "jti": "x",
        },
        key=settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    assert client.get("/v1/accounts/me", headers=auth(wrong_aud)).status_code == 401


def test_emissor_errado_e_401(client: TestClient, settings: Settings) -> None:
    wrong_iss = jwt.encode(
        {
            "sub": "bob@loja01.example",
            "scopes": [],
            "iss": "https://evil.example",
            "aud": settings.jwt_audience,
            "iat": int(NOW.timestamp()),
            "exp": int((NOW + timedelta(minutes=5)).timestamp()),
            "jti": "x",
        },
        key=settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    assert client.get("/v1/accounts/me", headers=auth(wrong_iss)).status_code == 401


def test_token_adulterado_e_401(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
    assert client.get("/v1/accounts/me", headers=auth(tampered)).status_code == 401


def test_login_com_senha_errada_e_401(client: TestClient) -> None:
    response = client.post(
        "/v1/auth/token",
        json={"email": "alice@loja01.example", "password": "senha-errada-123"},
    )
    assert response.status_code == 401


# --- API3: Excessive Data Exposure / Mass Assignment ------------------------


def test_resposta_nao_expoe_custo_interno(client: TestClient) -> None:
    token = login(client, "alice@loja01.example")
    body = client.get("/v1/products/prd_alice_001", headers=auth(token)).json()
    assert set(body) == {"product_id", "name", "price_cents"}
    assert "internal_cost_cents" not in body


def test_mass_assignment_no_create_e_422(client: TestClient) -> None:
    token = login(client, "alice@loja01.example")
    response = client.post(
        "/v1/products",
        headers=auth(token),
        json={"name": "Novo", "price_cents": 1000, "internal_cost_cents": 1},
    )
    assert response.status_code == 422


def test_create_valido_retorna_201(client: TestClient) -> None:
    token = login(client, "alice@loja01.example")
    response = client.post(
        "/v1/products", headers=auth(token), json={"name": "Novo", "price_cents": 1000}
    )
    assert response.status_code == 201
    assert set(response.json()) == {"product_id", "name", "price_cents"}


# --- API5: Broken Function Level Authorization (RBAC) ----------------------


def test_bob_nao_pode_criar_produto(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    response = client.post(
        "/v1/products", headers=auth(token), json={"name": "X", "price_cents": 100}
    )
    assert response.status_code == 403


def test_bob_nao_acessa_admin(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    assert client.get("/v1/admin/accounts", headers=auth(token)).status_code == 403


def test_admin_acessa_admin(client: TestClient) -> None:
    token = login(client, "admin@loja01.example")
    response = client.get("/v1/admin/accounts", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["count"] == 3


# --- API7: SSRF -------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8000/health",
        "http://127.0.0.1/",
        "file:///etc/passwd",
        "http://user:pass@api.loja01.example/",
        "http://api.loja01.example:22/",
    ],
)
def test_ssrf_bloqueado(client: TestClient, url: str) -> None:
    token = login(client, "alice@loja01.example")
    response = client.get("/v1/proxy", headers=auth(token), params={"url": url})
    assert response.status_code == 400


def test_proxy_host_allowlist_funciona(client: TestClient, fetcher: FakeFetcher) -> None:
    token = login(client, "alice@loja01.example")
    response = client.get(
        "/v1/proxy",
        headers=auth(token),
        params={"url": "https://api.loja01.example/status"},
    )
    assert response.status_code == 200
    assert response.json()["content"] == '{"ok": true}'
    assert fetcher.calls == ["https://api.loja01.example/status"]


# --- API8: Security Misconfiguration ---------------------------------------


def test_rota_nao_versionada_responde_404(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    assert client.get("/products", headers=auth(token)).status_code == 404


def test_headers_de_seguranca_presentes(client: TestClient) -> None:
    response = client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]


def test_request_id_preservado(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "abc12345"})
    assert response.headers["X-Request-ID"] == "abc12345"


# --- Rate limiting ----------------------------------------------------------


def test_rate_limit_no_login_retorna_429() -> None:
    settings = build_settings(auth_rate_limit_capacity=2)
    app = create_app(
        settings,
        build_accounts(),
        build_products(),
        FakeClock(),
        fetcher=FakeFetcher(),
    )
    with TestClient(app, raise_server_exceptions=False) as limited:
        payload = {"email": "alice@loja01.example", "password": "senha-forte-alice"}
        assert limited.post("/v1/auth/token", json=payload).status_code == 200
        assert limited.post("/v1/auth/token", json=payload).status_code == 200
        assert limited.post("/v1/auth/token", json=payload).status_code == 429


# --- API10 / injeção -------------------------------------------------------


def test_sql_injection_no_login_nao_autentica(client: TestClient) -> None:
    response = client.post(
        "/v1/auth/token",
        json={"email": "alice@loja01.example'OR'1'='1", "password": "qualquer-senha-123"},
    )
    assert response.status_code == 401


def test_erro_nao_vaza_detalhe_interno(client: TestClient) -> None:
    token = login(client, "bob@loja01.example")
    response = client.get("/v1/products/inexistente", headers=auth(token))
    assert response.status_code == 404
    body = response.text.lower()
    assert "traceback" not in body
    assert "select" not in body
    assert response.headers["content-type"].startswith("application/problem+json")
