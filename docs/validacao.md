# Relatório de validação v2.0 — 18/12/2026

Testes executados localmente (Linux x86_64, Python 3.12.16). Dados e contas exclusivamente fictícios. O relatório registra verificações realizadas, não uma declaração de segurança integral.

| Verificação | Resultado | Evidência |
|---|---|---|
| Testes automatizados em SQLite | 39/39 aprovados | [Saída pytest](evidencias/testes-sqlite.txt) |
| Testes automatizados em PostgreSQL 16.2 nativo | 39/39 aprovados | [Saída pytest](evidencias/testes-postgresql.txt), [versão real](evidencias/postgresql-versao.txt) |
| Cobertura de instruções | 435 de 441 (98,64%; arredondada a 99% pelo relatório) | Ambas as saídas pytest |
| Interface web (v1.0) | Chromium real: login, escopo por equipe, MFA, solicitação, aprovação, auditoria, logout; sem erros JavaScript | [Registro](evidencias/navegador-tls.txt), [captura](assets/dashboard-admin.png) |
| HTTPS | Servidor Uvicorn local, certificado de teste verificado no cliente HTTPX; revalidado pelo ensaio ZAP v2.0 | [Registro v1.0](evidencias/navegador-tls.txt), [scan v2.0](evidencias/zap-depois.json) |
| Ruff | Sem ocorrências | Execução local |
| Bandit | 0 ocorrências de todas as severidades | [Saída Bandit](evidencias/bandit.txt) |
| pip-audit | 64 pacotes do ambiente de teste verificados; nenhuma vulnerabilidade conhecida retornada | [Relatório estruturado](evidencias/pip-audit.json) |
| Docker Compose v2.40.3 | Modelo validado pelo binário oficial, código 0; acesso ao daemon bloqueado | [Saída](evidencias/compose-config.txt), [compose.yaml](../compose.yaml) |
| GitHub Actions | Dois workflows validados por actionlint 1.7.12; suíte SQLite/PostgreSQL e análise estática localmente executadas; execução hospedada depende da publicação | [Lint](evidencias/actionlint.txt), [CI](../.github/workflows/ci.yml), [Compose e ZAP](../.github/workflows/extended.yml) |
| OWASP ZAP 2.17.1 nativo | 36 requisições HTTPS; 0 alto/médio, 6 baixo, 6 informação; correção e reexecução realizadas | [Análise](zap.md), [resultado](evidencias/zap-depois.json) |

São 39 casos de teste únicos, executados contra dois bancos (78 execuções de testes aprovadas). Os testes cobrem, entre outros, autenticação, MFA e replay, autorização por papel e equipe, sessões, CSRF, validação de origem, limites de tentativas, SQL parametrizado e auditoria. A suíte foi reexecutada nos dois bancos após o ajuste de segurança. O ensaio browser/TLS da v1.0 é complementar; as capturas correspondem à interface real daquela versão, preservada na v2.0. O scan ZAP v2.0 revalidou login com MFA, perfis e HTTPS.

O ensaio PostgreSQL usou o servidor nativo 16.2 com banco descartável em loopback, não um emulador. Não implica validação da imagem Docker, de outra versão do PostgreSQL ou de ambiente de produção. O certificado TLS local foi criado apenas para o ensaio; nenhum certificado privado ou chave foi empacotado.

### Observações

- A suíte emite um aviso de depreciação do adaptador HTTPX no Starlette TestClient, sem falhas de testes.
- A análise de dependências corresponde ao instante da execução; novos avisos podem surgir. Repita o audit antes de uso.
- Não houve pentest, auditoria de produção, teste de carga, publicação externa ou homologação institucional. O laboratório não realiza ações reais em pipelines.
- A documentação da turma histórica de Stanford não foi recuperada em sua totalidade; as referências usadas são identificadas em [trilha](trilha.md).


## Revalidação — 30/12/2026

| Verificação | Resultado local |
|---|---|
| SQLite e Python 3.12.16 | 44/44 testes aprovados, sem avisos do pytest |
| Cobertura de instruções (gateway/) | 441/441, 100%; limiar obrigatório de 100% |
| Ruff e Bandit | 0 ocorrências |
| pip check / pip-audit | Dependências consistentes; nenhuma vulnerabilidade conhecida retornada |
| ZAP 2.17.1 nativo (passivo, loopback HTTPS) | 36 requisições, fila 0; 0 alto/médio, 6 baixo, 7 informativos, 3 regras distintas |
| Docker Compose v2.40.3 | Modelo validado, código 0; daemon não disponível no ensaio local |
| actionlint 1.7.12 | Dois workflows válidos, ações migradas para Node.js 24 |

Cinco testes de regressão verificam a preservação de sessão e chave, rejeição de dialeto inválido e de código TOTP incorreto, e execução do entry point de bootstrap. O adaptador httpx2 elimina a depreciação de TestClient, preservando httpx para o ensaio ZAP. A cobertura corresponde a gateway/, não a todos os scripts nem a cobertura de ramificações. Os resultados hospedados, inclusive PostgreSQL e Docker, podem ser conferidos na [aba Actions](https://github.com/ricardoleite21-chronos/stanford-web-security-dataops/actions).
