# Modelo de Segurança — secure-api-jwt-rbac

## 1. Classificação dos dados

| Campo | Classificação | Controle |
|---|---|---|
| `accounts.email` | Pessoal | retornado só ao dono/admin; sem listagem pública |
| `accounts.password_hash` | Sensível | scrypt + salt; nunca serializado |
| `products.price_cents` | Interno | visível ao dono |
| `products.internal_cost_cents` | Confidencial | **nunca** na resposta HTTP |
| JWT | Credencial | TTL 15 min; `jti`; não logado |

## 2. Fronteira de confiança

```
Internet ──► TLS/proxy ──► FastAPI ──► application ──► repositório
             (TLS)        valida       autoriza         SQL parametrizado
                          claims       escopo+dono
```

- Entrada não confiável: headers, corpo, query, path, e a URL do proxy.
- `owner_email` e escopos vêm **exclusivamente** do token verificado.
- A URL do proxy é tratada como hostil: allowlist, esquema, credenciais e porta.

## 3. Controles por arquivo

| Controle | Arquivo |
|---|---|
| Hash de senha (scrypt) | `infrastructure/security.py` |
| Emissão/validação de JWT | `infrastructure/security.py` |
| RBAC por escopo | `interfaces/http/app.py` |
| Ownership / BOLA | `interfaces/http/app.py` |
| Mass assignment | `interfaces/http/app.py` (`extra="forbid"`) |
| Allowlist / SSRF | `infrastructure/guard.py` |
| Rate limit | `interfaces/http/app.py` (`_RateLimiter`) |
| SQL parametrizado | `infrastructure/repositories.py` |
| Headers de segurança | `interfaces/http/app.py` (middleware) |
| Configuração segura | `config.py` |

## 4. Segredos

`LOJA01_SEC_JWT_SECRET` vem do ambiente; o padrão é de desenvolvimento e é rejeitado em
produção. `.env` no `.gitignore`; `.env.example` só com valores falsos.

## 5. Ameaças residuais

- **SSRF por DNS rebinding**: a validação é pelo hostname; um DNS malicioso poderia
  resolver para IP interno. Mitigação de produção: resolver e validar o IP, usar egress
  proxy com allowlist de IP.
- **Token roubado**: sem revogação/rotação; mitigar com TTL curto, rotação de chave e
  detecção de uso anômalo.
- **Rate limit distribuído**: a versão em memória é por processo.

## 6. Não objetivo

- Não armazena dados de cartão (PCI DSS).
- Não substitui WAF/API Gateway.
- Não implementa MFA.
