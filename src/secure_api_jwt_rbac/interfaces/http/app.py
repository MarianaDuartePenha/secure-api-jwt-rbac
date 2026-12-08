"""Aplicação HTTP: laboratório de segurança da loja_01.

Cada controle tem um teste em ``tests/security`` que prova o ataque bloqueado.
"""

import uuid
from collections import defaultdict
from typing import Annotated

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ...application.ports import AccountRepository, Clock, Fetcher, ProductRepository
from ...config import Settings
from ...domain.errors import (
    BlockedRequestError,
    ForbiddenError,
    NotFoundError,
    RateLimitedError,
    SecurityError,
    UnauthorizedError,
    UpstreamError,
)
from ...domain.models import Account, Product
from ...infrastructure.guard import validate_outbound_url
from ...infrastructure.security import (
    create_access_token,
    decode_access_token,
    verify_password,
)

_SCOPES = "scopes"
_PROXY_RESPONSE_LIMIT = 10_000


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=256)

    @field_validator("email")
    @classmethod
    def _email_shape(cls, value: str) -> str:
        normalized = value.strip().lower()
        local, separator, domain = normalized.partition("@")
        if not separator or not local or "." not in domain or " " in normalized:
            raise ValueError("e-mail inválido")
        return normalized


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - tipo do token, não uma senha
    expires_in: int


class MeResponse(BaseModel):
    email: str
    scopes: list[str]


class ProductCreate(BaseModel):
    """``extra='forbid'`` bloqueia mass assignment (ex.: enviar internal_cost)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    price_cents: int = Field(ge=0, le=100_000_000)


class ProductResponse(BaseModel):
    """Somente campos públicos: ``internal_cost_cents`` não existe aqui."""

    product_id: str
    name: str
    price_cents: int


class AdminAccountsResponse(BaseModel):
    count: int
    emails: list[str]


class ProxyResponse(BaseModel):
    content: str


class _RateLimiter:
    """Janela deslizante em memória por chave (IP + rota)."""

    def __init__(self, capacity: int, window_seconds: int, clock: Clock) -> None:
        self._capacity = capacity
        self._window = window_seconds
        self._clock = clock
        self._hits: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str) -> None:
        now = self._clock.now().timestamp()
        cutoff = now - self._window
        hits = [hit for hit in self._hits[key] if hit > cutoff]
        if len(hits) >= self._capacity:
            self._hits[key] = hits
            raise RateLimitedError("muitas tentativas; tente novamente depois")
        hits.append(now)
        self._hits[key] = hits


def _problem(
    request: Request,
    status: int,
    title: str,
    detail: str,
    *,
    error_type: str = "about:blank",
) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    return JSONResponse(
        status_code=status,
        media_type="application/problem+json",
        content={
            "type": error_type,
            "title": title,
            "status": status,
            "detail": detail,
            "instance": request.url.path,
            "request_id": request_id,
        },
        headers={"WWW-Authenticate": "Bearer"} if status == 401 else None,
    )


def create_app(
    settings: Settings,
    accounts: AccountRepository,
    products: ProductRepository,
    clock: Clock,
    fetcher: Fetcher | None = None,
) -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="OWASP API Top 10: ataque, código vulnerável e correção testada.",
        debug=False,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    bearer = HTTPBearer(auto_error=False)
    limiter = _RateLimiter(
        settings.auth_rate_limit_capacity,
        settings.auth_rate_limit_window_seconds,
        clock,
    )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        incoming = request.headers.get("x-request-id", "")
        valid = 8 <= len(incoming) <= 64 and incoming.replace("-", "").isalnum()
        request.state.request_id = incoming if valid else uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.exception_handler(UnauthorizedError)
    async def _unauthorized(request: Request, exc: UnauthorizedError) -> JSONResponse:
        return _problem(request, 401, "Unauthorized", str(exc))

    @app.exception_handler(ForbiddenError)
    async def _forbidden(request: Request, exc: ForbiddenError) -> JSONResponse:
        return _problem(request, 403, "Forbidden", str(exc))

    @app.exception_handler(NotFoundError)
    async def _not_found(request: Request, exc: NotFoundError) -> JSONResponse:
        return _problem(request, 404, "Not Found", str(exc))

    @app.exception_handler(RateLimitedError)
    async def _limited(request: Request, exc: RateLimitedError) -> JSONResponse:
        return _problem(request, 429, "Too Many Requests", str(exc))

    @app.exception_handler(BlockedRequestError)
    async def _blocked(request: Request, exc: BlockedRequestError) -> JSONResponse:
        return _problem(request, 400, "Blocked", str(exc))

    @app.exception_handler(UpstreamError)
    async def _upstream(request: Request, exc: UpstreamError) -> JSONResponse:
        return _problem(request, 502, "Bad Gateway", str(exc))

    @app.exception_handler(SecurityError)
    async def _security(request: Request, exc: SecurityError) -> JSONResponse:
        return _problem(request, 400, "Security Error", str(exc))

    def current_account(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Account:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise UnauthorizedError("credencial ausente")
        payload = decode_access_token(credentials.credentials, settings)
        account = accounts.find_by_email(str(payload["sub"]))
        if account is None or not account.active:
            raise UnauthorizedError("conta inexistente ou inativa")
        return account

    def require_scope(scope: str):
        def dependency(account: Annotated[Account, Depends(current_account)]) -> Account:
            if not account.has_scope(scope):
                raise ForbiddenError(f"escopo {scope} obrigatório")
            return account

        return dependency

    @app.get("/health", tags=["platform"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/auth/token", response_model=TokenResponse, tags=["auth"])
    def login(payload: LoginRequest, request: Request) -> TokenResponse:
        client = request.client.host if request.client else "unknown"
        limiter.check(f"{client}:login")
        account = accounts.find_by_email(payload.email)
        if (
            account is None
            or not account.active
            or not verify_password(payload.password, account.password_hash)
        ):
            raise UnauthorizedError("credenciais inválidas")
        token = create_access_token(account, settings, clock.now())
        return TokenResponse(access_token=token, expires_in=settings.jwt_ttl_seconds)

    @app.get("/v1/accounts/me", response_model=MeResponse, tags=["accounts"])
    def me(account: Annotated[Account, Depends(current_account)]) -> MeResponse:
        return MeResponse(email=account.email, scopes=sorted(account.scopes))

    @app.get("/v1/products", response_model=list[ProductResponse], tags=["products"])
    def list_products(
        account: Annotated[Account, Depends(require_scope("products:read"))],
    ) -> list[ProductResponse]:
        return [
            ProductResponse(
                product_id=item.product_id,
                name=item.name,
                price_cents=item.price_cents,
            )
            for item in products.list_by_owner(account.email)
        ]

    @app.get("/v1/products/{product_id}", response_model=ProductResponse, tags=["products"])
    def get_product(
        product_id: str,
        account: Annotated[Account, Depends(require_scope("products:read"))],
    ) -> ProductResponse:
        item = products.get_for_owner(product_id, account.email)
        if item is None:
            # 404 (e não 403) para não confirmar a existência do recurso alheio.
            raise NotFoundError("produto não encontrado")
        return ProductResponse(
            product_id=item.product_id, name=item.name, price_cents=item.price_cents
        )

    @app.post(
        "/v1/products",
        response_model=ProductResponse,
        status_code=201,
        tags=["products"],
    )
    def create_product(
        payload: ProductCreate,
        account: Annotated[Account, Depends(require_scope("products:write"))],
    ) -> ProductResponse:
        item = Product(
            product_id=f"prd_{uuid.uuid4().hex[:12]}",
            owner_email=account.email,
            name=payload.name,
            price_cents=payload.price_cents,
            internal_cost_cents=0,
        )
        products.add(item)
        return ProductResponse(
            product_id=item.product_id, name=item.name, price_cents=item.price_cents
        )

    @app.get("/v1/admin/accounts", response_model=AdminAccountsResponse, tags=["admin"])
    def admin_accounts(
        account: Annotated[Account, Depends(require_scope("admin"))],
    ) -> AdminAccountsResponse:
        emails = sorted(item.email for item in accounts.list_all())  # type: ignore[attr-defined]
        return AdminAccountsResponse(count=len(emails), emails=emails)

    @app.get("/v1/proxy", response_model=ProxyResponse, tags=["integrations"])
    def proxy(
        url: Annotated[str, Query(min_length=1, max_length=2048)],
        account: Annotated[Account, Depends(require_scope("proxy:read"))],
    ) -> ProxyResponse:
        validate_outbound_url(url, settings.allowed_proxy_hosts)
        if fetcher is None:
            raise UpstreamError("cliente externo não configurado")
        content = fetcher.fetch(url)
        if len(content) > _PROXY_RESPONSE_LIMIT:
            raise UpstreamError("resposta externa excede o limite")
        return ProxyResponse(content=content)

    return app
