# Resposta a Incidentes — secure-api-jwt-rbac

Plano para **exposição de recursos de outros usuários (BOLA/IDOR)** no catálogo do
`loja_01`. S1 = dados pessoais/financeiros expostos; S2 = exposição provável;
S3 = acesso indevido sem confirmação de cópia; S4 = ataque bloqueado pelo teste.

## 1. Detecção

Sinais:

- Respostas **200** em `GET /v1/products/{id}` para `product_id` de outro dono.
- Sequência de 404 seguida de 200 com o mesmo token, indicando varredura de IDs.
- Volume anômalo de leitura por token/IP; rate limit batendo seguido.
- Alerta de `403`/`404` inconsistente para o mesmo recurso.

Consulta de auditoria (tabela de acessos):

```sql
SELECT request_id, actor_email, product_id, owner_email, status, created_at
FROM access_audit
WHERE route LIKE '/v1/products/%'
  AND status = 200
  AND owner_email IS DISTINCT FROM actor_email
ORDER BY created_at DESC
LIMIT 100;
```

## 2. Contenção (primeiros 15 minutos)

1. **Rotacionar o segredo JWT** e reiniciar a API: todos os tokens emitidos caem.
   ```bash
   openssl rand -base64 48   # novo LOJA01_SEC_JWT_SECRET
   kubectl rollout restart deployment/loja01-secure-api
   ```
2. Revogar/desativar a conta do ator e bloquear o IP no WAF.
3. Se o vetor não estiver claro, desabilitar a rota afetada por feature flag.
4. Preservar logs e banco **antes** de corrigir (ver §4).

## 3. Erradicação e recuperação

- Corrigir a consulta para sempre filtrar por dono:
  `get_for_owner(product_id, account.email)` e **404** quando não bater.
- Adicionar teste de regressão que falha no código antigo (Bob → 404).
- Revisar **todas** as rotas com identificador: ownership obrigatório.
- Rotacionar segredo, invalidar sessões, revisar escopos do token comprometido.
- Reprocessar a auditoria para listar exatamente quais recursos foram vistos.

## 4. Evidências e forense

- Snapshot do banco e cópia imutável dos logs do período.
- `sha256sum` de cada arquivo, registrado no checklist de evidências.
- Guardar o hash do token usado no ataque (nunca o valor em claro) e o IP.
- Nunca editar o log original; analisar em cópia.

## 5. Notificação (LGPD art. 48)

Se houve exposição de e-mail/nome/preço de outro usuário: comunicar **ANPD** e
**titulares** em prazo razoável (a ANPD orienta até 3 dias úteis). Conteúdo mínimo:
dados afetados, medidas adotadas, risco, canal de contato e DPO.

## 6. Comunicação

> Assunto: Comunicado de segurança — loja_01
>
> Prezado(a) cliente, em 07/12/2026 identificamos uma falha de autorização que permitiu
> acesso indevido a dados de catálogo de outras contas (nome do produto e preço). Não
> solicitamos senha, código ou pagamento por e-mail. A falha foi corrigida, todos os
> tokens foram revogados e os testes de autorização foram ampliados. Dúvidas:
> privacidade@loja01.example. DPO: dpo@loja01.example.

## 7. Pós-incidente

- RCA sem culpa em até 5 dias úteis.
- Ações: matriz de autorização por rota, teste negativo obrigatório em toda rota com
  `{id}`, alerta para 404→200 no mesmo token.
- Métricas: MTTD, MTTR, nº de registros expostos, recorrência.

## 8. Exemplo narrado (loja_01)

**T+0 — detecção.** O alerta `bola_suspected` dispara: 1.240 respostas 200 em
`GET /v1/products/{id}` com um único token em 5 minutos; 71% dos produtos pertencem a
outro dono. A auditoria confirma 880 produtos distintos de 214 contas.

**T+7min — contenção.** O segredo JWT é rotacionado e a conta do ator é desativada. O
rollout reinicia as réplicas; 100% dos tokens antigos passam a responder 401.

**T+25min — escopo.** A auditoria lista 880 produtos; campos expostos: nome e preço.
`internal_cost_cents` **não** foi exposto (nunca serializado). Nenhum dado de cartão.

**T+1h — correção.** A consulta passa a usar `get_for_owner(id, email)`. O teste
`test_bola_bob_nao_ve_produto_da_alice` falha no código antigo (200) e passa no novo
(404). Deploy com a suíte de segurança no gate.

**T+3h — notificação.** ANPD e titulares são comunicados com o texto do §6. Evidências
(hash dos logs, snapshot, diff) ficam no registro do incidente.

**T+5 dias — RCA.** Causa raiz: a rota buscava por `product_id` sem filtrar dono; o teste
original só cobria o caso feliz. Ação: toda rota com identificador tem teste negativo de
ownership no CI.
