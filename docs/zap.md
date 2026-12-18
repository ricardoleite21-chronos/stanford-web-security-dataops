# Análise dinâmica defensiva — OWASP ZAP 2.17.1

Execução em 18/12/2026 com a distribuição Linux oficial, Java 21 e verificação SHA-256 do instalador. O alvo foi exclusivamente a aplicação descartável em HTTPS no loopback. Não houve varredura ativa, acesso a produção ou teste de serviço de terceiros.

## Resultado antes e depois

| Severidade | Antes | Depois |
|---|---:|---:|
| Alta | 0 | 0 |
| Média | 0 | 0 |
| Baixa | 6 | 6 |
| Informativa | 15 | 6 |
| Total de ocorrências | 21 | 12 |
| Regras distintas com alertas | 4 | 3 |

O scanner processou 36 requisições em cada rodada, com fila final de zero registros pendentes. As sessões incluem navegação anônima, login de operador e consulta, login com MFA administrativo, leitura autorizada das APIs, recusa de acesso anônimo/não autorizado, consulta de auditoria e logout. Não houve spider, força bruta, injeção ativa nem alteração de pipelines durante o scan. Mutações fictícias são cobertas pelos testes automatizados da aplicação.

### Triagem

- **10015 — Re-examine Cache-control Directives (informativo):** 8 instâncias antes, zero depois. O header passou de `no-store` a `no-cache, no-store, must-revalidate`, conforme recomendação da [regra](https://www.zaproxy.org/docs/alerts/10015/). A regra não reapareceu no reteste; a contagem total de informativos caiu também por variação de uma ocorrência de identificação de sessão.
- **10096 — Timestamp Disclosure - Unix (baixo):** 6 instâncias nas duas rodadas em endpoints de sessão e auditoria, confiança baixa. O horário de expiração e os timestamps dos eventos fazem parte do contrato da aplicação. São dados sintéticos, visíveis apenas nos escopos autorizados. Mantidos deliberadamente, sem ocultar ou suprimir a regra. Em um ambiente corporativo real, avaliar granularidade e padrões de atividade conforme [a regra oficial](https://www.zaproxy.org/docs/alerts/10096/).
- **10111 / 10112 — Identificação de autenticação e gerenciamento de sessão (informativo):** comportamentos esperados em requisições de login; não constituem por si só uma vulnerabilidade. Não foram suprimidos.

Os relatórios não incluem valores de tokens, cookies, senhas, corpos HTTP, chaves ou outros dados sensíveis. Os campos de alerta são derivados da API real do ZAP; números representam ocorrências retornadas, não vulnerabilidades independentes.

## Evidências

- [Relatório antes da correção](evidencias/zap-antes.json)
- [Relatório depois da correção](evidencias/zap-depois.json)
- [Script reproduzível](../tools/zap_passive.py)
- [Workflow de validação](../.github/workflows/extended.yml)

A análise passiva não demonstra ausência de vulnerabilidades e não equivale a pentest, certificação OWASP ou homologação de produção.
