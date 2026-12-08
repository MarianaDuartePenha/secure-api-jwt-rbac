# secure-api-jwt-rbac — laboratório OWASP API Top 10 da `loja_01`

API de catálogo do e-commerce fictício **`loja_01`** construída como **laboratório de
segurança**: cada vulnerabilidade do OWASP API Security Top 10 aparece como ataque,
código vulnerável e correção, com um **teste que prova o bloqueio**.

![CI](https://github.com/MarianaDuartePenha/secure-api-jwt-rbac/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12-blue)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

## O problema

"API segura" não se prova com `HTTPS` e um `if token`. As falhas reais de API são
**BOLA/IDOR** (ver o recurso de outro usuário), **mass assignment** (enviar
`internal_cost_cents` e gravar), **excessive data exposure** (devolver o objeto inteiro),
**SSRF** (usar o servidor para acessar a rede interna), **JWT** aceito com `alg: none`
ou audiência errada, e `403` que confirma a existência de um recurso alheio.

## A solução

O repositório traz a aplicação correta **e** a suíte que tenta quebrá-la. Os testes em
`tests/security/` são escritos como ataque: forjar token, trocar UUID, injetar SQL,
apontar o proxy para `169.254.169.254`, repetir login até o rate limit. Se algum
controle regredir, o teste falha.

## Ataques cobertos (e o controle)

| OWASP | Ataque testado | Controle | Teste |
|---|---|---|---|
| API1 BOLA | Bob lê produto da Alice | ownership na consulta → **404**, não 403 | `test_bola_bob_nao_ve_produto_da_alice` |
| API2 Auth | JWT com `alg: none`, expirado, `aud`/`iss` errados, adulterado | algoritmo fixo HS256, `exp/iss/aud/jti` obrigatórios | `test_alg_none_e_rejeitado`, ... |
| API3 Exposure | Resposta com `internal_cost_cents` | `response_model` só com campos públicos | `test_resposta_nao_expoe_custo_interno` |
| API3 Mass assignment | Enviar `internal_cost_cents` no POST | Pydantic `extra="forbid"` → 422 | `test_mass_assignment_no_create_e_422` |
| API5 RBAC | Bob cria produto / acessa admin | escopos por rota → 403 | `test_bob_nao_pode_criar_produto` |
| API7 SSRF | Proxy para metadados/`localhost`/`file://`/porta não padrão | allowlist + esquema + sem credenciais | `test_ssrf_bloqueado[*]` |
| API8 Misconfig | Rota sem versão, headers ausentes | tudo sob `/v1`, headers de segurança | `test_rota_nao_versionada_responde_404` |
| Rate limit | Brute force no login | janela deslizante por IP → 429 | `test_rate_limit_no_login_retorna_429` |
| Injeção | `'OR'1'='1` no e-mail | SQL parametrizado | `test_sql_injection_no_login_nao_autentica` |

## Arquitetura

```
src/secure_api_jwt_rbac/
  domain/            Account, Product, erros de segurança (puro)
  application/       portas (AccountRepository, ProductRepository, Fetcher, Clock)
  infrastructure/    scrypt + JWT, repositórios (memória/SQLite), guard anti-SSRF
  interfaces/http/   FastAPI: login, me, produtos (BOLA), admin (RBAC), proxy (SSRF)
  main.py            composition root com contas/produtos de demonstração
```

`domain` não importa FastAPI; a validação HTTP fica em `interfaces/http`. As decisões de
segurança (404 vs 403, claims do JWT, allowlist) são explícitas e testadas.

## Como rodar

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
cp .env.example .env
uvicorn secure_api_jwt_rbac.main:app --reload
```

Docs em `http://127.0.0.1:8000/docs` (desabilitadas em produção).

Contas de demonstração (senha fictícia):

| E-mail | Senha | Escopos |
|---|---|---|
| `alice@loja01.example` | `senha-forte-alice` | `products:read`, `products:write`, `proxy:read` |
| `bob@loja01.example` | `senha-forte-bob` | `products:read` |
| `admin@loja01.example` | `senha-forte-admin` | `admin` |

```bash
# login
curl -X POST http://127.0.0.1:8000/v1/auth/token ^
  -H "Content-Type: application/json" ^
  -d "{\"email\":\"alice@loja01.example\",\"password\":\"senha-forte-alice\"}"

# acesso ao próprio produto (troque o token)
curl http://127.0.0.1:8000/v1/products/prd_alice_001 ^
  -H "Authorization: Bearer <TOKEN>"

# ataque BOLA: Bob tentando o produto da Alice -> 404
curl http://127.0.0.1:8000/v1/products/prd_alice_001 ^
  -H "Authorization: Bearer <TOKEN_DO_BOB>"
```

Com Docker:

```bash
docker compose up --build
```

## Endpoints

| Método | Rota | Escopo | Observação |
|---|---|---|---|
| POST | `/v1/auth/token` | público | rate limit por IP; JWT com `exp/iss/aud/jti` |
| GET | `/v1/accounts/me` | autenticado | identidade vem do token, nunca do corpo |
| GET | `/v1/products` | `products:read` | só produtos do dono |
| GET | `/v1/products/{id}` | `products:read` | 404 se não for do dono |
| POST | `/v1/products` | `products:write` | `extra="forbid"`; ignora campos internos |
| GET | `/v1/admin/accounts` | `admin` | 403 sem escopo |
| GET | `/v1/proxy?url=` | `proxy:read` | allowlist obrigatória (anti-SSRF) |
| GET | `/health` | público | liveness |

Erros seguem **RFC 9457** (`application/problem+json`) com `request_id`.

## Testes

```bash
pytest
```

- **63 testes**, **96% de cobertura** (gate de 85%).
- `tests/security/` prova cada ataque bloqueado; `tests/unit/` cobre scrypt, JWT,
  guard de URL e repositórios; `tests/integration/` cobre o fluxo HTTP e o
  composition root.

## Decisões técnicas

- **404 em vez de 403** para recurso de outro dono: não confirma a existência do ID.
- **`response_model` como allowlist de saída**: o objeto de domínio tem
  `internal_cost_cents`; a resposta não.
- **`extra="forbid"`**: mass assignment vira 422 em vez de campo gravado.
- **JWT com algoritmo fixo e claims obrigatórias**: `alg: none` e token de outra
  audiência/emissor são rejeitados.
- **SSRF guard**: esquema, credenciais, porta e host validados contra allowlist antes
  de qualquer chamada externa.
- **scrypt** para senha (sem dependência nativa), comparação em tempo constante.
- **Rate limit em memória**: didático; em produção, Redis com contador atômico.

## Segurança

- Segredos só por ambiente (`LOJA01_SEC_*`); produção recusa segredo de exemplo e `debug`.
- Logs/respostas sem PII; erros não devolvem stack, SQL nem caminho.
- Headers: `nosniff`, `DENY`, `no-referrer`, `no-store`, HSTS, CSP restritiva.
- `X-Request-ID` validado e propagado.
- Nenhum dado de cartão: o catálogo não toca em PAN/CVV.
- CI roda `ruff`, `mypy`, `pytest`, `bandit`, `pip-audit` e build da imagem.

- [`SECURITY.md`](SECURITY.md) — STRIDE, reporte e limites.
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — dados, fronteiras e controles.
- [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md) — exemplo de BOLA explorado.

## English summary

Security lab for the fictional store `loja_01`: an API where every OWASP API Top 10
failure is demonstrated as an attack plus a tested fix — BOLA/IDOR (404 on foreign
resources), broken JWT (fixed HS256, required exp/iss/aud), mass assignment
(`extra="forbid"`), excessive data exposure, SSRF allowlist, RBAC scopes, login rate
limiting and parameterized SQL. 63 tests, 96% coverage, STRIDE model and a data-leak
incident plan.
