# Arquitetura — secure-api-jwt-rbac

## Camadas

```
interfaces/http/app.py     FastAPI: rotas, schemas, middlewares, exception handlers
application/ports.py       AccountRepository, ProductRepository, Fetcher, Clock
domain/
  models.py                Account, Product (invariantes)
  errors.py                Unauthorized, Forbidden, NotFound, BlockedRequest, RateLimited, ...
infrastructure/
  security.py              scrypt + JWT HS256
  repositories.py          memória e SQLite (SQL parametrizado)
  guard.py                 SystemClock + validação anti-SSRF
main.py                    composition root
```

Regra: `interfaces → application → domain`. `infrastructure` implementa as portas de
`application`. `domain` não importa FastAPI nem `sqlite3`.

## Fluxo de autenticação e autorização

```
POST /v1/auth/token
  → rate limit por IP (429 se exceder)
  → find_by_email (SQL parametrizado) + verify_password (scrypt, tempo constante)
  → create_access_token (HS256, exp/iat/iss/aud/sub/jti)
  → 200 { access_token, expires_in }

GET /v1/products/{id}
  → HTTPBearer extrai o token
  → decode_access_token (assinatura, alg, exp, iss, aud, claims)
  → carrega a conta; 401 se inativa
  → require_scope("products:read") → 403 se faltar
  → get_for_owner(product_id, account.email)
      ├─ encontrado → 200 (ProductResponse sem custo interno)
      └─ não é do dono / não existe → 404
```

O `owner_email` vem **do token**, nunca do corpo/query. Essa é a defesa estrutural
contra BOLA.

## Decisões de segurança

1. **404 para recurso alheio**: não revela que o ID existe (evita enumeração).
2. **`extra="forbid"`**: mass assignment vira erro de validação.
3. **`response_model` como allowlist**: o domínio tem `internal_cost_cents`; a resposta
   não.
4. **Algoritmo fixo**: `algorithms=["HS256"]` impede `alg: none` e confusão de algoritmo.
5. **Claims obrigatórias** em `decode_access_token`: `exp`, `iat`, `iss`, `aud`, `sub`,
   `jti`.
6. **Allowlist de SSRF** antes de qualquer fetch: esquema, credenciais, porta, host.
7. **Rate limit por IP no login**: janela deslizante em memória.
8. **Problem Details**: contrato de erro estável, sem stack/SQL/caminho.

## Por que a suíte de segurança é o produto

Cada arquivo em `tests/security/` monta o ataque e verifica o status esperado. Se um
controle for removido, o teste de ataque correspondente falha. É a diferença entre
"escrevemos código seguro" e "provamos que este ataque específico é bloqueado".
