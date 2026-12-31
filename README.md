# Secure DataOps Gateway — v2.0

**Segurança de aplicações web, proteção de APIs e governança de operações de dados.**

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-API%20%26%20UI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20validado-4169E1?logo=postgresql&logoColor=white)](docs/validacao.md)
[![SQLite](https://img.shields.io/badge/SQLite-local-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%3A2025-202A44?logo=owasp&logoColor=white)](docs/controles.md)
[![Pytest](https://img.shields.io/badge/Testes%20locais-44%2F44-238636)](docs/validacao.md)
[![Coverage](https://img.shields.io/badge/Cobertura-100%25-238636)](docs/validacao.md)
[![ZAP](https://img.shields.io/badge/ZAP%202.17.1-passivo%20validado-238636)](docs/zap.md)
[![Compose](https://img.shields.io/badge/Compose-config%20validada-2496ED?logo=docker&logoColor=white)](docs/validacao.md)
[![CI](https://github.com/ricardoleite21-chronos/stanford-web-security-dataops/actions/workflows/ci.yml/badge.svg)](https://github.com/ricardoleite21-chronos/stanford-web-security-dataops/actions/workflows/ci.yml)
[![Compose e ZAP](https://github.com/ricardoleite21-chronos/stanford-web-security-dataops/actions/workflows/extended.yml/badge.svg)](https://github.com/ricardoleite21-chronos/stanford-web-security-dataops/actions/workflows/extended.yml)
[![MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue)](LICENSE)

Laboratório **autoral, independente e local** de Ricardo Oliveira Junqueira Leite para demonstrar práticas defensivas de AppSec e DevSecOps em um cenário fictício de DataOps. O sistema não acessa pipelines, credenciais ou ambientes de empresas reais. Solicitações e aprovações são registros internos, nunca disparam jobs.

## Contexto acadêmico

| Informação | Descrição |
|---|---|
| Instituição de referência | Stanford University — School of Engineering / Stanford Center for Professional Development |
| Curso | Introduction to Web Security |
| Turma | XCS100-017 |
| Oferta/matrícula | 10/04/2022 |
| Período da oferta | 10/04/2022 a 09/06/2022 (60 dias de acesso) |
| Evidência | Comprovante oficial de matrícula de 10/04/2022 |
| Carga horária | Não especificada |
| Certificado | A oferta não emitia registro digital de conclusão, conforme recibo |

[**Comprovante de matrícula (dados pessoais ocultados)**](docs/evidencias/matricula-stanford-redigida.pdf) · [Referência acadêmica CUNY sobre XCS100](https://openlab.citytech.cuny.edu/slattery3512sp2023/resources/) · [Matriz de aprendizagem](docs/trilha.md)

O documento comprova inscrição, não conclusão ou concessão de título acadêmico. A grade detalhada da turma de 2022 não foi recuperada. O projeto foi desenvolvido posteriormente com base nos temas introdutórios, materiais públicos relacionados de Stanford e referências contemporâneas da OWASP. Não há afiliação, aprovação institucional ou certificação de Stanford.

## Funcionalidades

- Controle de acesso por papel **e escopo de equipe**, aplicado no servidor.
- Argon2id, credenciais iniciais aleatórias, segundo fator TOTP obrigatório para administrador, segredo protegido com Fernet e rejeição de replay.
- Sessões opacas e revogáveis, expiração e hash do identificador no banco.
- CSRF no login e nas operações mutáveis; validação de origem quando presente; cookies HttpOnly, SameSite=Strict e Secure em modo TLS.
- Consultas parametrizadas, validação de entradas, escaping automático da interface e CSP restritiva.
- Limitação de tentativas de login por conta e cliente.
- Auditoria sem senhas ou tokens, painel de indicadores e exportação CSV.
- SQLite e PostgreSQL executados nativamente; testes controlados, análise estática e de dependências.

## Arquitetura

```mermaid
flowchart LR
    U[Usuários fictícios] -->|HTTPS local| A[FastAPI e UI same-origin]
    A --> B[Autenticação, sessão e MFA]
    B --> C[RBAC e escopo por equipe]
    C --> D[API de pipelines e revisão]
    D --> E[(SQLite ou PostgreSQL)]
    B --> F[Trilha de eventos]
    C --> F
    D --> F
    F --> E
    E --> G[Painel e CSV restritos]
```

A interface é renderizada por FastAPI/Jinja2, em vez de uma aplicação Streamlit separada, para demonstrar cookies, CSRF, CSP e autorização same-origin no mesmo servidor.

## Como executar

Pré-requisitos: Python 3.11 ou 3.12. A execução padrão é **somente local**, com SQLite, sem Docker ou serviço remoto.

```bash
git clone https://github.com/ricardoleite21-chronos/stanford-web-security-dataops.git
cd stanford-web-security-dataops
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell, em vez do comando anterior:
# .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m gateway.bootstrap demo
python -m uvicorn gateway.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Abra **http://127.0.0.1:8000**. O bootstrap imprime credenciais aleatórias uma única vez no terminal (não publique a saída). Cadastre o segredo TOTP mostrado para admin em um aplicativo autenticador, com 6 dígitos e intervalo de 30 s. Use o código vigente a cada login administrativo. Para visualizar sem MFA, utilize operador ou consulta.

| Usuário fictício | Papel | Escopo | Ações |
|---|---|---|---|
| admin | Administrador + MFA | Todas as equipes | Ler, solicitar, decidir, visualizar auditoria |
| operador | Operador | retail | Ler e solicitar revisão |
| consulta | Visualizador | supply | Somente leitura |

As senhas não são predefinidas nem distribuídas. Dados, chave MFA e credenciais locais não fazem parte do ZIP.

### PostgreSQL com Docker Compose (alternativo)

```bash
python tools/configure_compose.py
docker compose up -d db
docker compose run --rm gateway python -m gateway.bootstrap demo
docker compose up -d gateway
```

Acesse http://127.0.0.1:8000. O helper gera um arquivo .env com senha aleatória; mantenha-o privado. A aplicação publica somente em loopback; o banco não expõe porta. Compose v2.40.3 validou o modelo com o binário oficial; a execução dos containers requer um daemon Docker acessível. O PostgreSQL 16 foi validado com binário nativo local. Para encerrar, utilize docker compose down sem excluir volumes.

### HTTPS e segurança

[Operação e TLS](docs/operacao.md) · [API](docs/api.md) · [Controles e limitações](docs/controles.md) · [Modelagem de ameaças](docs/ameacas.md).
O modo HTTP padrão é apenas de demonstração local. Ative HTTPS para testar HSTS e cookies Secure.

## Interface e resultados

Capturas reais da sessão de teste em Chromium da versão 1.0, com TLS local e base fictícia. A versão 2.0 mantém a interface e reforça os headers de cache.

![Dashboard administrativo após uma aprovação](docs/assets/dashboard-admin.png)

[Login com MFA](docs/assets/login.png) · [Escopo operador](docs/assets/operador.png) · [Escopo consulta](docs/assets/consulta.png) · [Trilha de auditoria](docs/assets/auditoria.png)

## Evidências técnicas

```bash
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m bandit -r gateway
python -m pytest --cov=gateway --cov-report=term-missing --cov-fail-under=100
python -m pip_audit --local
```

[Relatório de validação](docs/validacao.md) · [Modelo STRIDE](docs/ameacas.md).

### Revalidação em 30/12/2026

- **44/44 testes locais**, incluindo cinco regressões; **441/441 instruções Python de `gateway/` cobertas (100%)**.
- Ruff e Bandit sem ocorrências; pip-audit sem vulnerabilidades conhecidas no ambiente testado.
- ZAP passivo nativo: 36 requisições HTTPS em loopback, zero alertas altos/médios, seis baixos e sete informativos (mantidos para análise).
- Modelo Docker Compose validado; a execução nativa de containers e do PostgreSQL é verificada nos workflows hospedados.
- Workflows restaurados com ações Node.js 24; consulte os badges do CI para o estado atual.

### Validação histórica v2.0

| Item | Resultado verificável |
|---|---|
| OWASP ZAP nativo 2.17.1 | Scan passivo HTTPS de 36 requisições, 0 alertas altos/médios, 6 baixos e 6 informativos |
| Correção pós-scan | Cache-Control reforçado; alerta 10015 não reapareceu |
| Docker Compose v2.40.3 | Configuração validada; execução de containers bloqueada por ausência de acesso ao daemon |
| GitHub Actions | Dois workflows validados pelo actionlint 1.7.12; comandos centrais executados localmente; execução hospedada aguardando publicação |

[Análise dos alertas e reprodução](docs/zap.md) · [Workflow de containers e ZAP](.github/workflows/extended.yml) · [Relatório de validação](docs/validacao.md).

As verificações não equivalem a pentest ou certificação OWASP. Consulte a aba Actions: os dois workflows são disparados por push/pull request ou manualmente. O workflow adicional realiza o smoke test Docker e gera o relatório passivo sanitizado do ZAP.

## Estrutura

```text
gateway/           # API, autenticação, banco, templates e CSS
tests/             # verificações defensivas
docs/              # evidências, trilha, controles e operação
examples/          # dados fictícios
tools/             # criação de configuração local
.github/workflows/ # CI
compose.yaml       # PostgreSQL + API em loopback
Dockerfile
```

## Autor e licença

**Ricardo Oliveira Junqueira Leite** · [GitHub](https://github.com/ricardoleite21-chronos) · [LinkedIn](https://www.linkedin.com/in/ricardo-oliveira-junqueira-leite/)

Código autoral sob [MIT](LICENSE). O comprovante e as marcas de Stanford são de terceiros, não abrangidos pela licença do código.
