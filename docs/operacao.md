# Operação e reprodução local

## HTTPS de laboratório

Em Linux/macOS ou ambiente com OpenSSL:

```bash
mkdir -p .local
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -keyout .local/local.key -out .local/local.pem -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
GATEWAY_TLS=1 python -m uvicorn gateway.app:create_app --factory --host 127.0.0.1 --port 8443 --no-proxy-headers --ssl-keyfile .local/local.key --ssl-certfile .local/local.pem
```

Em PowerShell, defina a variável com $env:GATEWAY_TLS="1" antes de executar Uvicorn. O certificado autoassinado gera alerta no navegador, até que se confie no próprio certificado local. Não desative a verificação TLS em serviços externos. Verifique o conteúdo e os headers localmente:

```bash
curl --cacert .local/local.pem -i https://127.0.0.1:8443/health
```

## PostgreSQL existente

Crie banco dedicado, defina GATEWAY_DB_URL no ambiente com dialeto postgresql+psycopg, execute bootstrap e inicie Uvicorn. Os testes PostgreSQL exigem GATEWAY_TEST_POSTGRES=1 e URL de banco descartável contendo gateway_test. **Os testes removem e recriam as tabelas do projeto**, nunca use banco de produção. Use uma conta e banco exclusivos.

## OWASP ZAP nativo

O scan passivo v2.0 foi executado com ZAP 2.17.1 nativo, em HTTPS local, usando as quatro sessões (anônima e três perfis fictícios).

Instale o [ZAP oficial](https://www.zaproxy.org/download/) com Java 17+ e OpenSSL; instale as dependências de desenvolvimento e execute:

```bash
python -m pip install -r requirements-dev.txt
python -m tools.zap_passive --zap /caminho/ZAP_2.17.1/zap.sh --output zap-report.json
```

O script cria dados, credenciais, chave e servidor descartáveis exclusivamente em loopback; usa a API do ZAP para esperar o término do scan passivo e exporta apenas metadados sanitizados. Não executa ataques ativos nem aceita URL externa. Não publique dados brutos, tokens ou logs do proxy.

[Resultados e análise](zap.md). O [baseline passivo em Docker](https://www.zaproxy.org/docs/docker/baseline-scan/) é uma alternativa, não executada neste ambiente.

## GitHub Actions

Abra **Actions** para conferir o estado atual. Os workflows `Defensive security checks` e `Container smoke and ZAP passive scan` executam em push, pull request e também sob disparo manual. A etapa Compose inicia PostgreSQL e a aplicação, testa saúde e recusa de acesso anônimo; a etapa ZAP guarda relatório sanitizado e falha se o scan detectar risco alto ou médio. Os dois YAML foram revalidados pelo actionlint local; os resultados hospedados estão na aba Actions.

## Retenção

Banco SQLite data/gateway.sqlite e chave .local/mfa.key são gerados localmente e excluídos do Git. O bootstrap recusa sobrescrever contas existentes. Para reiniciar o laboratório, pare o serviço, preserve cópia privada caso necessária, remova apenas o banco fictício e execute bootstrap novamente. Não apague a chave de uma base que queira preservar.
