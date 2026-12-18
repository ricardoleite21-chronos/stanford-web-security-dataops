# Modelo de ameaças STRIDE

Fronteiras: navegador → servidor local (credenciais, sessão e CSRF); servidor → banco (dados sintéticos e auditoria); servidor → arquivo de chave MFA; exportação exclusiva do administrador.

| Categoria | Risco | Mitigação no laboratório |
|---|---|---|
| Spoofing | Impersonação | Argon2id, MFA, limite e sessão |
| Tampering | Operação sem autorização | CSRF, roles, transações |
| Repudiation | Negar revisão | Registro de ator, evento e horário, não imutável |
| Information Disclosure | Acesso fora da equipe | Escopo, 404 e no-store |
| Denial of Service | Tentativas repetidas | Janela fixa e limite de tamanho declarado; sem teste de carga |
| Elevation of Privilege | Viewer tenta decidir | RBAC em API e operações de banco |

Não há execução real de pipelines nem integração com ambiente empresarial. Um pedido por pipeline simplifica a idempotência. Logs e indicadores são exclusivamente do cenário fictício.
