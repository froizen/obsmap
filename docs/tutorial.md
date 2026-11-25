# Tutorial: do zero ao mapa vivo

Três caminhos, do mais simples ao mais real:

- **A. Local, sem Docker** (Windows/Linux/macOS): painel + Prometheus **falso**. Bom para testar
  a interface, MFA, permissões e auditoria em 10 minutos.
- **B. Demo com Docker Compose**: Prometheus de verdade + node_exporters + painel atrás de TLS.
- **C. Na sua infraestrutura**: apontar para o seu Prometheus e os seus servidores.

Os comandos aparecem em **PowerShell** (Windows) e em **bash** quando são diferentes.

---

## A. Local, sem Docker

### A1. Instalar

```powershell
# PowerShell, na raiz do projeto
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install --no-deps -e .
pytest            # deve terminar com "passed"
```

```bash
# bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt && pip install --no-deps -e .
pytest
```

### A2. Criar usuários

Rode tudo **da raiz do projeto**: banco, auditoria e credenciais ficam em `./data`
(`OBSMAP_DATA_DIR`). As senhas são pedidas no terminal e precisam ter no mínimo 12 caracteres.

```powershell
obsmap create-user admin --role admin    --groups "*" --actions "*"
obsmap create-user ana   --role operator --groups web --actions "uptime,disk-usage,service-status,service-restart"
obsmap create-user leo   --role reader   --groups "web,db"
obsmap list-users
```

- **admin**: vê tudo, aprova, consulta a auditoria e gerencia usuários.
- **ana** (operadora): só age em nós do grupo `web` e só com as ações listadas.
- **leo** (leitor): só olha o mapa dos grupos `web` e `db`; não executa nada e não precisa de MFA.

### A3. Subir o Prometheus falso (terminal 1)

```powershell
python tools/fake_prometheus.py
# Prometheus falso em http://127.0.0.1:9099
```

Ele responde às consultas do painel para os nós de `examples/inventory.yaml`.

### A4. Subir o painel (terminal 2)

```powershell
.\.venv\Scripts\Activate.ps1
$env:OBSMAP_PROMETHEUS_URL = "http://127.0.0.1:9099"
$env:OBSMAP_HEALTH_INTERVAL = "3"
$env:OBSMAP_METRICS_PORT = "9464"
$env:OBSMAP_LOG_JSON = "false"      # logs em texto, mais fáceis de ler no terminal
obsmap serve
```

```bash
OBSMAP_PROMETHEUS_URL=http://127.0.0.1:9099 OBSMAP_HEALTH_INTERVAL=3 OBSMAP_METRICS_PORT=9464 \
OBSMAP_LOG_JSON=false obsmap serve
```

Abra **http://localhost:8000**. HTTP só é aceito porque é localhost; de qualquer outro endereço
o painel recusa.

### A5. Primeiro login com MFA

1. Entre como **admin**. Como é o primeiro login, a tela pede o cadastro do autenticador.
2. No app autenticador (Aegis, Google Authenticator, 1Password, Bitwarden...), adicione a
   **chave** mostrada (entrada manual, tipo TOTP baseado em tempo).
3. Digite o código de 6 dígitos. Pronto, você está no mapa.

Nos próximos logins o painel pede só o código. Se perder o celular:
`obsmap reset-totp admin` (também derruba as sessões abertas).

### A6. O mapa vivo

Os seis nós devem aparecer **verdes**. Cada cartão mostra um ícone pelo tipo (servidor web,
VM, container, banco...) com um selo do sistema (pinguim para Linux, janela para Windows), o
nome da distro e barras de CPU, memória e disco. Clique num nó para abrir o painel com métricas,
alertas e ações. Outros atalhos:

- clique nos **números do topo** para filtrar por estado (ex.: só os "fora do ar");
- **`/`** foca a busca (nome, grupo, distro, descrição); **Esc** fecha o painel do nó;
- o botão de **sol/lua** troca entre tema claro e escuro.

Agora provoque problemas. Rode no terminal 3 ou abra as URLs no navegador:

```powershell
curl.exe http://127.0.0.1:9099/control/down/web-02     # web-02 fica VERMELHO (fora do ar + alerta InstanceDown)
curl.exe http://127.0.0.1:9099/control/cpu/web-01/96   # web-01 fica AMARELO (CPU alta + alerta HighCPU)
curl.exe http://127.0.0.1:9099/control/disk/db-01/93   # db-01 AMARELO (disco)
curl.exe http://127.0.0.1:9099/control/up/web-02       # web-02 volta a VERDE
curl.exe http://127.0.0.1:9099/control/reset           # tudo normal
```

Em até ~5 s o mapa muda sozinho: o cartão pisca, aparece um aviso no canto
(`web-02: ok → fora do ar`) e o resumo no topo é recalculado.

**Prometheus caiu?** Pare o terminal 1 (Ctrl+C). O painel mostra um aviso e, depois de 3
intervalos, os nós ficam **cinza** (sem dados). Ele não mostra verde velho como se fosse atual.
Suba de novo e o mapa se recupera sozinho.

**Permissões no mapa:** entre como `leo` numa **janela anônima** (assim as sessões não se
misturam). Ele vê os nós dos grupos permitidos e nenhuma ação.

### A7. Executar uma ação e a aprovação em duas pessoas

Sem um servidor SSH de verdade, a execução chega até o executor e falha com
*"credencial não configurada"*. Isso já mostra o fluxo completo e a auditoria. Para executar de
verdade, veja a seção C.

1. Entre como **ana** numa janela anônima e cadastre o TOTP dela.
2. Clique em `web-01` → ação **Uptime e carga** → **Executar**. A execução aparece em
   *Execuções* (vai falhar por falta de credencial; clique em **Detalhes**).
3. Agora escolha **Reiniciar serviço** (`service-restart`, risco alto) com `nginx`, marque
   *Entendo o impacto* e envie. O status fica **aguardando aprovação**: nada foi executado.
4. Ana **não** consegue aprovar o próprio pedido. Na janela do **admin**, em *Execuções*,
   clique em **Aprovar** ou **Rejeitar**.
5. A interface só esconde o que Ana não pode fazer. Quem barra de verdade é o servidor: mesmo
   chamando a API direto, ela recebe 403 em `db-01`, 404 se mandar um IP como alvo e 400 com
   parâmetro fora do enum. Os casos estão em `tests/test_manager.py::test_validacao_no_servidor`.

### A8. Auditoria

- No painel do admin, a seção **Auditoria** mostra os eventos (logins, falhas, pedidos,
  aprovações, execuções), com paginação.
- No terminal:

```powershell
obsmap verify-audit
# OK: 37 registros, cadeia íntegra
```

Para ver a detecção de adulteração, **faça uma cópia antes**:

```powershell
Copy-Item data\audit.log data\audit.log.bak
(Get-Content data\audit.log) -replace '"actor":"ana"', '"actor":"leo"' | Set-Content data\audit.log
obsmap verify-audit          # FALHA (linha N): hash da linha não confere
Copy-Item data\audit.log.bak data\audit.log -Force
```

### A9. O painel observando a si mesmo

```powershell
curl.exe http://127.0.0.1:9464/metrics
```

Procure por `http_server_request_duration_seconds`, `obsmap_health_nodes{status="down"}`,
`obsmap_health_data_age_seconds` e `obsmap_auth_logins_total`. O que cada uma significa e os SLOs
estão em [observabilidade.md](observabilidade.md).

### A10. Zabbix junto com o Prometheus (falsos)

O painel também lê do **Zabbix** (API JSON-RPC), sozinho ou **junto com o Prometheus**. Com os
dois, os dados são mesclados por nó: se qualquer fonte diz que o nó caiu, ele fica vermelho;
CPU/memória/disco vêm do Prometheus e, se ele não tiver, do Zabbix; os alertas das duas
aparecem juntos, cada um com a origem (`prometheus` ou `zabbix`).

Num terminal novo (terminal 3), suba o Zabbix falso, deixando o Prometheus falso rodando:

```powershell
python tools/fake_zabbix.py                      # Zabbix falso em http://127.0.0.1:9098
```

No terminal do painel, **pare o `obsmap serve` (Ctrl+C)**. Ele só lê as variáveis ao subir.
Depois acrescente o Zabbix:

```powershell
"qualquer-token" | Out-File -Encoding ascii data/zabbix-token
$env:OBSMAP_ZABBIX_URL = "http://127.0.0.1:9098"
$env:OBSMAP_ZABBIX_TOKEN_FILE = "data/zabbix-token"
obsmap check-datasource      # consulta as fontes uma vez e mostra o resultado por nó
obsmap serve
```

O `check-datasource` deve listar `fontes: prometheus (...), zabbix (...)`, e o topo do painel
passa a mostrar `ao vivo · prometheus+zabbix`. Os comandos de controle do Zabbix falso são os
mesmos, na porta 9098:

```powershell
curl.exe http://127.0.0.1:9098/control/down/web-02   # agente indisponível no Zabbix: VERMELHO
curl.exe http://127.0.0.1:9098/control/reset
```

Com o web-02 fora, o alerta é a trigger `Linux: Zabbix agent is not available (for 3m)` (origem
`zabbix`), e o runbook **Reiniciar serviço** aparece como sugerido. Ele declara
`"*Zabbix agent is not available*"` em `alerts`, e o curinga casa com o nome que o template do
Zabbix usa.

Para usar **só** o Zabbix, tire a variável do Prometheus antes de subir:
`Remove-Item Env:OBSMAP_PROMETHEUS_URL`.

**Se o painel continuar mostrando só `prometheus`:** o `obsmap serve` foi iniciado antes de
definir as variáveis, ou num terminal sem elas. Rode `obsmap check-config` no mesmo terminal
(última linha: `fonte de dados: ...`) e reinicie o `serve`.

---

## B. Demo com Docker Compose

Requisitos: Docker com Compose v2.

```bash
cd deploy/demo
docker compose up -d --build
docker compose ps                     # painel "healthy"; keygen "exited (0)" é normal
docker compose exec -it painel obsmap create-user admin --role admin --groups '*' --actions '*'
```

- Painel: **https://localhost:8443**. O certificado vem da CA interna do Caddy, então aceite o
  aviso do navegador. É HTTPS de verdade, só não é de uma CA pública.
- Prometheus: **http://localhost:9090** (veja *Status → Targets* e *Alerts*).

Os três nós da demo são containers Alpine com **node_exporter e SSH de verdade**. O serviço
`keygen` gera, na primeira subida, a chave SSH do painel e uma chave de host fixa para cada nó,
em volumes Docker (nada vai para o git). A credencial `demo-ssh` já está configurada, então os
runbooks rodam de verdade. Na primeira conexão o painel registra a chave de host de cada nó
(TOFU).

Runbooks da demo (`deploy/demo/actions.yaml`): uptime, disco, processos, status e log do
node_exporter, **Reiniciar node_exporter** (risco médio) e **Parar node_exporter** (risco alto,
exige aprovação de outra pessoa).

### O roteiro do vídeo (alerta → vermelho → runbook → verde)

```bash
# 1. "incidente": o coletor de métricas de web-02 cai
docker compose exec -u obsmap web-02 demo-svc stop node_exporter
#    ~5 s: up=0, web-02 fica VERMELHO e aparece o aviso "web-02: ok → fora do ar"
#    ~20 s: o alerta InstanceDown dispara (aparece no painel do nó)
```

2. O cartão de web-02 ganha o selo **runbook**. Clique nele: o painel do nó mostra
   **Runbook sugerido → Reiniciar node_exporter** (porque o runbook declara que resolve o
   alerta `InstanceDown`). Clique em **Executar**, confira o resumo (nó, risco, verificação),
   marque *Entendo o impacto* e confirme.
3. Em *Execuções recentes neste nó* o status passa por **executando → verificando**. Depois de
   rodar, o servidor **reconsulta o Prometheus** até o nó voltar a verde (prazo de 90 s).
4. Quando volta, aparecem os avisos `web-02: fora do ar → ok` e
   `Reiniciar node_exporter em web-02: voltou a verde (12 s)`, e a execução ganha o selo
   **voltou a verde**. Tudo fica na auditoria (`run.requested`, `run.finished`, `run.verified`).

Se o nó não normalizar no prazo, a execução termina com **não normalizou**: o comando rodou,
mas o problema continua, e o painel não finge que resolveu.

**Aprovação em duas pessoas na demo:** crie um operador
(`docker compose exec -it painel obsmap create-user ana --role operator --groups '*' --actions '*'`),
peça **Parar node_exporter** como ana (janela anônima) e aprove como admin. O nó cai pelo próprio
painel, e você recupera com o runbook de reinício.

No Prometheus, as regras de SLO do painel já estão gravadas. Experimente as consultas
`obsmap:api_latency_good_ratio:rate5m`, `obsmap_health_nodes` e `obsmap:health_fresh:bool`.

Para encerrar: `docker compose down` (mantém os dados) ou `docker compose down -v` (apaga tudo).

> A execução de ações na demo ainda falha com *"credencial não configurada"*: os containers
> são só node_exporters. A etapa 3 adiciona nós com SSH e runbooks para fechar o ciclo do vídeo.

---

## C. Na sua infraestrutura

1. **Inventário**: copie `examples/inventory.yaml` e liste seus nós. O valor de
   `labels.instance` precisa ser **exatamente** o label `instance` do alvo no seu Prometheus
   (ex.: `srv-web-01:9100`). Se você usa outro label, defina `OBSMAP_PROMETHEUS_INSTANCE_LABEL`.
   Opcionais, só para o visual: `kind` (`server`, `vm`, `database`, `web`, `container`,
   `network`, `storage`) escolhe o ícone, e `distro` (`ubuntu`, `debian`, `rocky`,
   `windows-server`...) mostra o nome e a cor da distro.
2. **Prometheus**: `OBSMAP_PROMETHEUS_URL=https://prometheus.interno:9090`. Se ele exige token,
   use `OBSMAP_PROMETHEUS_TOKEN_FILE=/caminho/token` (só é enviado por https). Para uma CA interna,
   use `OBSMAP_PROMETHEUS_CA_FILE`.
   **E/ou Zabbix** (6.0+; com as duas, os dados são mesclados por nó, veja A10):
   - crie no Zabbix um usuário **só leitura** com acesso aos hosts e gere um **token de API**
     para ele (*Users → API tokens*). Grave o token num arquivo 0600;
   - antes de subir o painel, rode `obsmap check-datasource`: ele mostra a versão da API, quantos
     nós foram encontrados e o status de cada um (bom primeiro teste num Zabbix novo);
   - `OBSMAP_ZABBIX_URL=https://zabbix.interno/zabbix` (o painel chama
     `<url>/api_jsonrpc.php`) e `OBSMAP_ZABBIX_TOKEN_FILE=/caminho/token`;
   - no inventário, `labels.zabbix_host` = nome **técnico** do host no Zabbix (o campo *Host
     name*, não o *Visible name*). Sem o label, vale o nome do nó;
   - métricas vêm das chaves dos templates oficiais (`system.cpu.util`,
     `vm.memory.utilization`/`vm.memory.util`, `vfs.fs.*size[*,pused]`); `up` vem da
     disponibilidade das interfaces do host; alertas são as triggers em PROBLEM (severidade
     *high* e *disaster* deixam o nó vermelho).
3. **Runbooks** (`OBSMAP_ACTIONS`): veja os comentários de `examples/actions.yaml`. Além de
   comando, parâmetros e risco, cada runbook pode declarar `targets` (onde pode rodar),
   `alerts` (que alertas resolve, para o painel sugerir) e `verify` (conferir depois se o nó
   voltou a `ok` ou a `up`). `obsmap check-config` avisa se um runbook cita grupo ou nó
   inexistente.
4. **Credenciais** (para executar ações): copie `examples/credentials.example.yaml` para
   `data/credentials.yaml` e aponte para a chave SSH do usuário de serviço. No servidor alvo,
   esse usuário precisa de `sudo -n` só para os comandos do catálogo.
5. **TLS**: atrás de um proxy (nginx, Caddy, Traefik), rode
   `obsmap serve --host 0.0.0.0 --behind-proxy --forwarded-allow-ips <IP do proxy>` e defina
   `OBSMAP_PUBLIC_URL=https://obsmap.suaempresa`. Sem proxy:
   `obsmap serve --host 0.0.0.0 --ssl-certfile cert.pem --ssl-keyfile key.pem`.
6. **Valide antes de subir**: `obsmap check-config`.
7. **Coleta das métricas do painel**: `OBSMAP_METRICS_PORT=9464` e um job no seu Prometheus
   (veja `deploy/demo/prometheus/`).

Primeira execução via SSH num host novo: a chave de host é **registrada** (TOFU). Se ela mudar
depois, o painel recusa a conexão **antes** de enviar a chave do cliente. Se a troca for legítima
(reinstalação), um admin apaga o registro com `DELETE /api/admin/host-keys/<nó>`; a ação é auditada.

---

## Problemas comuns

| Sintoma | Causa provável |
|---|---|
| `{"detail":"HTTPS obrigatório"}` | Acesso por IP/nome que não é localhost sem TLS. Use https ou localhost. |
| `erro de configuração: HTTPS é obrigatório fora de localhost` | `OBSMAP_PUBLIC_URL` com http e host que não é local. |
| Todos os nós cinza com "sem fonte de dados configurada" | `OBSMAP_PROMETHEUS_URL` (ou `OBSMAP_ZABBIX_URL`) não definida no terminal do `serve`. |
| Painel continua só com `prometheus` depois de configurar o Zabbix | O `serve` foi iniciado antes das variáveis (ou em outro terminal). Confira com `obsmap check-config` e reinicie o `serve`. |
| `check-datasource` mostra `[zabbix] FALHA: ... Not authorized` | Token inválido/expirado, ou o usuário do token sem permissão de leitura nos hosts. |
| Com Zabbix, nó cinza mesmo existindo no Zabbix | `labels.zabbix_host` diferente do nome técnico do host, host desabilitado, ou o token não enxerga o host (permissão do usuário da API). |
| Um nó cinza com "sem dados de up" | `labels.instance` do inventário não bate com o label no Prometheus. |
| `429 muitas tentativas` | Rate limit de login (5 por usuário / 20 por IP em 15 min). Espere a janela. |
| Login funciona, mas tudo dá 401 | Cookie bloqueado: use `localhost` (não um IP da rede) no modo local. |
| `código inválido` no TOTP | Relógio do celular ou do servidor dessincronizado (tolerância de ±30 s), ou código já usado. |
