# Controles defensivos e limites

O OWASP Top 10:2025 serve de referência de conscientização; ASVS 5.0 orienta o tipo de controle verificável. Não há alegação de cobertura integral ou conformidade ASVS.

| Top 10:2025 | Controle demonstrado | Limite |
|---|---|---|
| A01 Acesso quebrado | RBAC, escopo de equipe, CSRF | Sem SSO corporativo |
| A02 Configuração insegura | TrustedHost, headers, loopback, TLS | Não publicar na internet |
| A03 Cadeia de suprimentos | Dependências diretas fixadas, pip-audit, CI | Sem garantia integral de cadeia |
| A04 Criptografia | Argon2id, hash de sessão, Fernet, TLS local | Chave local, sem HSM |
| A05 Injeção | SQL parametrizado, autoescape e CSP | Testes defensivos, não pentest |
| A06 Design inseguro | STRIDE e revisão humana | Sem análise empresarial formal |
| A07 Autenticação | MFA admin, rate limit, TTL | Limite fixo, sem proteção distribuída |
| A08 Integridade | Transações e restrições relacionais | Sem assinatura de dados |
| A09 Monitoramento | Log de eventos e CSV admin | Log não imutável, sem SIEM real |
| A10 Condições excepcionais | Validação de formato, tamanho declarado, erros genéricos | Sem teste de carga, sem limite de proxy por streaming |

Sessões possuem tokens opacos; apenas o hash do identificador fica no banco. CSRF é aleatório e associado à sessão. HTTPS é obrigatório no modo TLS e a configuração HTTP só existe para loopback. As tentativas são limitadas por conta (5) e cliente (20) em janelas fixas de 5 minutos, com chaves hash, sem confiar em X-Forwarded-For. O TOTP administrativo rejeita reutilização do intervalo, com tolerância de um intervalo adjacente; não é resistente a phishing. Não existe fluxo de recuperação, reset, rotação de chaves ou gestão de usuários reais. A auditoria armazena ator fictício, tipo de evento, resultado, recurso e horário, nunca senhas ou tokens. Aprovação é apenas registro; não dispara nenhum processo.

Aplicação local, de usuário único por sessão e dados fictícios. Uma implantação real exigiria revisão independente, IAM, hardening, proteção de abuso, privacidade/retenção, backup e monitoramento.
