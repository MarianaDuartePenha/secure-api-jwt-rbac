# Política de Segurança — secure-api-jwt-rbac

## Versões suportadas

| Versão | Suporte |
|--------|---------|
| 1.0.x  | ✅       |

## Como reportar uma vulnerabilidade

- Canal: `security@loja01.example` (fictício, deste portfólio).
- Confirmação de recebimento em até **2 dias úteis**.
- Correção de falha crítica em até **7 dias**; demais em até **30 dias**.
- Disclosure coordenada em **90 dias** ou antes, por acordo.
- Não abra issue pública com detalhe explorável.

## Modelo de ameaças (STRIDE)

| Ameaça | Cenário neste serviço | Controle | Onde está |
|---|---|---|---|
| Spoofing | JWT com `alg: none` ou assinado com outro segredo | algoritmo fixo HS256; `iss`/`aud`/`exp`/`jti` obrigatórios | `infrastructure/security.py` |
| Tampering | Enviar `internal_cost_cents` no corpo | `extra="forbid"` no schema de entrada | `interfaces/http/app.py` |
| Repudiation | Negar acesso a um recurso | `request_id` correlacionável em toda resposta de erro | `interfaces/http/app.py` |
| Information disclosure | Bob lê produto da Alice (BOLA); resposta traz custo interno | ownership na consulta (404) + `response_model` só com campos públicos | `interfaces/http/app.py` |
| Denial of service | Brute force no login | janela deslizante por IP → 429 | `_RateLimiter` |
| Elevation of privilege | Bob chama rota `admin` ou cria produto | escopos por rota → 403 | `require_scope` |
| SSRF | Proxy para `169.254.169.254`, `localhost`, `file://` | allowlist + esquema + credenciais + porta | `infrastructure/guard.py` |

## Controles implementados

- [x] JWT HS256 com `exp`, `iat`, `iss`, `aud`, `sub`, `jti` — `infrastructure/security.py`
- [x] Rejeição de `alg: none`, token expirado, audiência/emissor errados — testado
- [x] Senha com scrypt + salt e comparação em tempo constante — `infrastructure/security.py`
- [x] RBAC por escopo — `interfaces/http/app.py`
- [x] Ownership (404 para recurso alheio) — `interfaces/http/app.py`
- [x] `extra="forbid"` contra mass assignment — `interfaces/http/app.py`
- [x] Resposta como allowlist (sem custo interno) — `interfaces/http/app.py`
- [x] Allowlist anti-SSRF — `infrastructure/guard.py`
- [x] Rate limit no login — `_RateLimiter`
- [x] SQL parametrizado — `infrastructure/repositories.py`
- [x] Security headers e `X-Request-ID` — `interfaces/http/app.py`
- [x] Erros em Problem Details sem detalhe interno — `interfaces/http/app.py`
- [x] Produção recusa segredo de exemplo e `debug=True` — `config.py`
- [x] `bandit`, `pip-audit`, `ruff` e `mypy` no CI

## Dados tratados

| Dado | Classificação | Onde | Retenção |
|---|---|---|---|
| E-mail e hash de senha (scrypt) | Pessoal/sensível | repositório | enquanto a conta existir |
| Produtos e preço de venda | Interno | repositório | — |
| `internal_cost_cents` | Confidencial | domínio | **nunca** serializado na resposta |
| Token JWT | Credencial | cliente | 15 minutos |

Nenhum dado de cartão é tratado: o catálogo não recebe PAN/CVV.

## Limites conhecidos

- Rate limit em memória: não é compartilhado entre réplicas (produção: Redis).
- Sem MFA, sem rotação automática de chave JWT, sem revogação de token (roadmap).
- Allowlist de proxy é estática por configuração; não cobre DNS rebinding (produção:
  resolver e validar o IP de destino, egress proxy dedicado).
- Repositórios de demonstração em memória/SQLite; não é um banco de produção.

## Verificação local

```bash
pip install -e ".[dev]"
ruff check .
mypy src
bandit -r src -ll
pip-audit
pytest
```
