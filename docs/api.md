# Interface HTTP local

A documentação Swagger foi desabilitada para evitar dependência externa de scripts e reduzir superfície.

| Método | Rota | Autorização |
|---|---|---|
| GET | /health | Público, estado genérico |
| GET/POST | /login | Nonce + credenciais; TOTP admin |
| POST | /logout | Sessão + CSRF |
| GET | / | Sessão, UI no escopo |
| GET | /api/session | Sessão; devolve CSRF da sessão corrente |
| GET | /api/jobs?search=... | Sessão; busca literal e escopo |
| GET | /api/jobs/{id} | Sessão; 404 fora do escopo |
| GET | /api/reviews | Sessão e escopo |
| POST | /api/jobs/{id}/review | Operador/admin no escopo + X-CSRF-Token |
| POST | /api/reviews/{id}/resolve | Admin + X-CSRF-Token, JSON decision APPROVED ou REJECTED |
| GET | /api/audit | Admin |
| GET | /api/audit.csv | Admin |

A interface usa formulários equivalentes em /reviews/{id} e /reviews/{id}/resolve. A API é same-origin, com cookie HttpOnly e token CSRF retornado pela sessão autenticada. CORS externo não é habilitado. Status: 401 sessão inválida, 403 permissão/CSRF, 404 recurso inexistente ou fora de escopo, 409 conflito, 422 validação, 429 limite. Nenhuma integração com APIs reais.
