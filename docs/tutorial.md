# Tutorial: do zero ao mapa vivo

Três caminhos, do mais simples ao mais real:

- **A. Local, sem Docker**: o painel na sua máquina, lendo um Prometheus **falso** e um Zabbix
  **falso** ao mesmo tempo. Serve para testar a interface, MFA, permissões, runbooks e auditoria
  em uns 15 minutos.
- **B. Demo com Docker Compose**: Prometheus de verdade, nós Linux com SSH de verdade e o painel
  atrás de TLS. É onde o runbook executa e o nó volta a verde.
- **C. Na sua infraestrutura**: apontar para o seu Prometheus e/ou Zabbix e para os seus
  servidores.

Os comandos estão em **PowerShell** (Windows). Quando o bash (Linux/macOS) é diferente, ele vem
logo abaixo.

---

## A. Local, sem Docker

Você vai usar **dois terminais**, os dois abertos **na raiz do projeto**:

| Terminal | O que roda | Fica aberto? |
|---|---|---|
| **1** | as fontes de dados falsas (Prometheus + Zabbix) | sim |
| **2** | o painel (`obsmap serve`) e os comandos `obsmap ...` | sim |

Toda a configuração fica num arquivo só, o **`obsmap.env`**, que o `obsmap` lê sozinho. Não é
preciso definir variável de ambiente em nenhum terminal.

Os passos **A1 a A3** você faz **uma vez só**. Do **A4** em diante é o dia a dia.

### A1. Instalar (uma vez)

No terminal 2:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install --no-deps -e .
pytest            # deve terminar com "passed"
```

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt && pip install --no-deps -e .
pytest
```

> Se o PowerShell recusar o `Activate.ps1`, rode uma vez
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` e tente de novo.

### A2. Configurar (uma vez)

Copie o arquivo de configuração do modo local para a raiz do projeto:

```powershell
Copy-Item examples\obsmap.env.local obsmap.env
```

```bash
cp examples/obsmap.env.local obsmap.env
```

Ele liga as **duas** fontes falsas, atualiza o mapa a cada 3 s, expõe as métricas do painel na
porta 9464 e deixa os logs em texto. Abra o arquivo: cada linha está comentada. O `obsmap.env`
não vai para o git.

Confira se a configuração foi lida:

```powershell
obsmap check-config
```

Procure estas duas linhas na saída (a primeira vem no começo, a outra no fim):

```
obsmap: configuração de obsmap.env
...
fonte de dados: prometheus (http://127.0.0.1:9099) + zabbix (http://127.0.0.1:9098)
```

### A3. Criar o primeiro admin (uma vez)

Ainda no terminal 2. A senha é pedida no terminal e precisa ter no mínimo 12 caracteres. Banco,
auditoria e credenciais ficam em `./data`.

```powershell
obsmap create-user admin --role admin --groups "*" --actions "*"
```

Só o primeiro admin é criado pelo terminal. Os demais usuários você cria pela interface, com
link de convite (A6).

### A4. Subir tudo (toda vez)

**Terminal 1**, as fontes falsas:

```powershell
python tools/fake_sources.py
```

Saída esperada:

```
prometheus falso em http://127.0.0.1:9099  (controle: /control/down/web-02)
kubernetes falsa em https://127.0.0.1:9097 (CA em tools/.fake-k8s/ca.pem)
zabbix     falso em http://127.0.0.1:9098  (controle: /control/down/web-02)
Ctrl+C para sair.
```

A API Kubernetes falsa recebe os runbooks do cluster de exemplo (A9). Ela usa HTTPS de verdade,
com uma CA gerada a cada início, e o painel confere o certificado como faria com um cluster
real.

**Terminal 2**, o painel:

```powershell
.\.venv\Scripts\Activate.ps1        # se ainda não estiver ativo
obsmap check-datasource             # consulta as duas fontes uma vez (diagnóstico)
obsmap serve
```

O `check-datasource` mostra cada fonte e uma tabela com os 6 nós em `ok`. Ao subir, o `serve`
repete qual fonte está usando:

```
obsmap: configuração de obsmap.env
obsmap: fonte de dados: prometheus (http://127.0.0.1:9099) + zabbix (http://127.0.0.1:9098)
obsmap: abrindo em http://127.0.0.1:8000
```

Abra **http://localhost:8000**. Só aceita HTTP porque é localhost: de qualquer outro endereço,
o painel recusa.

> **Recomeçar do zero:** feche os dois terminais com Ctrl+C e suba de novo pelo A4. Se aparecer
> `porta ... ocupada`, ainda existe um terminal antigo rodando um falso ou o painel: feche-o.
> Mudou o `obsmap.env`? Reinicie o `obsmap serve`, porque ele só lê a configuração ao subir.

### A5. Primeiro login com MFA

1. Entre como **admin**. Como é o primeiro login, a tela pede o cadastro do autenticador.
2. No app autenticador (Aegis, Google Authenticator, 1Password, Bitwarden...), adicione a
   **chave** mostrada (entrada manual, TOTP baseado em tempo).
3. Digite o código de 6 dígitos. Pronto, você está no mapa.

Nos próximos logins, o painel pede só o código. Se perder o celular, rode
`obsmap invite admin` no terminal: ele gera um link para você redefinir senha e MFA e derruba as
sessões abertas.

### A6. Criar usuários pela interface (convite)

Na aba **Usuários** (só admin), clique em **Novo usuário**:

| Nome | Papel | Grupos | Runbooks |
|---|---|---|---|
| `ana` | operador | `web` | `uptime`, `disk-usage`, `service-status`, `service-restart` |
| `leo` | leitor | `web`, `db` | (leitor não executa) |

Ao criar, aparece um **link de convite**, por exemplo `http://localhost:8000/#convite=...`.

- O link vale 24 h, funciona uma vez só e só aparece nesse momento. Copie e guarde.
- Abra o link numa **janela anônima**. Ali a pessoa define a **própria senha** e, se for
  operadora ou admin, cadastra o **MFA**. O admin nunca fica sabendo a senha.
- Depois disso, ela entra normalmente com usuário, senha e código.

Na mesma aba ficam as outras ações:

- **Editar**: papel, grupos e runbooks. Mudar o papel derruba as sessões da pessoa.
- **Resetar acesso**: para celular perdido ou senha esquecida. Gera um convite novo, zera o MFA e
  derruba as sessões.
- **Revogar sessões**: desloga a pessoa em todos os navegadores.
- **Desativar**: bloqueia a conta.
- **Chaves SSH registradas (TOFU)**: as chaves de host dos nós. Esquecer uma chave só se a troca
  for legítima.

Uma conta criada pela interface **não consegue** cadastrar MFA só com a senha: sem o link, o login
para em "ative a conta pelo convite". Isso fecha a brecha de alguém que descobriu a senha de um
operador novo cadastrar o próprio autenticador.

### A7. Conhecendo o mapa

No topo aparece **`ao vivo · prometheus+zabbix`**, e os seis nós aparecem **verdes**.

- Cada cartão traz o ícone do tipo de nó (servidor web, VM, container, banco...), um selo do
  sistema (pinguim para Linux, janela para Windows), a distro e barras de CPU, memória e disco.
- Clique num nó para abrir o painel com métricas, alertas, execuções recentes e ações.
- Os **números do topo** filtram por estado. **`/`** vai para a busca e **Esc** fecha o painel
  do nó.
- O botão de **sol/lua** troca o tema.
- No painel do nó, operador e admin têm **Estou vendo** (a equipe e a TV veem quem está
  cuidando; some sozinho quando o nó volta a verde) e **Manutenção** (motivo e duração: o nó
  fica azul, sai da contagem de problemas e da parede, e volta sozinho no fim do prazo).
- No fim do mapa, só para admin, a seção **Descobertos, não gerenciados** (recolhida) lista
  três alvos que o Prometheus falso coleta e o inventário de exemplo não declara: `mon-01`,
  `pg-02` e `legado-01` (fora do ar). Veja [Descobertos, não gerenciados](#descobertos-não-gerenciados).

### A8. Provocando problemas

Abra um **terceiro terminal** na raiz do projeto. Cada fonte falsa tem seus próprios controles,
então dá para ver a mesclagem. O `tools/fake_ctl.py` faz as chamadas e mostra o estado depois de
cada uma:

```powershell
# Pelo Prometheus
python tools/fake_ctl.py prometheus down web-02     # web-02 VERMELHO (alerta InstanceDown)
python tools/fake_ctl.py prometheus cpu web-01 96   # web-01 AMARELO (alerta HighCPU)

# Pelo Zabbix
python tools/fake_ctl.py zabbix down db-01          # db-01 VERMELHO (trigger do agente Zabbix)
python tools/fake_ctl.py zabbix disk app-01 95      # app-01 AMARELO (trigger de disco)

# Ver o estado e voltar ao normal
python tools/fake_ctl.py ambos state
python tools/fake_ctl.py ambos reset

# No cluster Kubernetes falso (seção k8s-demo, no fim do mapa)
python tools/fake_ctl.py k8s crash loja/checkout     # AMARELO: container em CrashLoopBackOff
python tools/fake_ctl.py k8s sidecar loja/vitrine    # AMARELO: só o sidecar reiniciando
python tools/fake_ctl.py k8s down pagamentos/api     # VERMELHO: nenhuma réplica disponível
python tools/fake_ctl.py k8s ok loja/checkout        # volta ao normal
```

Também dá para abrir as URLs de controle direto no navegador, por exemplo
`http://127.0.0.1:9099/control/down/web-02` (Prometheus) ou
`http://127.0.0.1:9098/control/down/db-01` (Zabbix).

> **Por que não `curl.exe`?** Em algumas máquinas corporativas, o antivírus ou EDR bloqueia o
> `curl.exe`, e ele trava sem mensagem nenhuma, mesmo em `curl.exe --version`. O `fake_ctl.py`
> usa só Python, que já está instalado.

Em até ~5 s o mapa muda sozinho: o cartão pisca, aparece um aviso no canto
(`web-02: ok → fora do ar`) e o resumo do topo é recalculado. No painel do nó, cada alerta
mostra a **origem** (`prometheus` ou `zabbix`).

Como as duas fontes se combinam:

- **Fora do ar:** basta **uma** fonte dizer que o nó caiu para ele ficar vermelho.
- **CPU, memória e disco:** vêm do Prometheus. Se ele não tiver o dado, vêm do Zabbix.
- **Alertas:** os das duas fontes aparecem juntos.
- **Uma fonte caiu?** Pare o terminal 1 com Ctrl+C. O painel avisa que a fonte está
  indisponível e, depois de 3 intervalos, os nós ficam **cinza** (sem dados). O mapa nunca mostra
  um "verde velho". Suba de novo e ele se recupera sozinho.

**Permissões no mapa:** entre como `leo` numa **janela anônima**, para as sessões não se
misturarem. Ele vê só os grupos permitidos e nenhuma ação.

### A9. Runbook sugerido e aprovação em duas pessoas

No modo local os nós não existem de verdade (IPs de documentação, sem credencial SSH). A
execução passa por todas as regras e falha no fim com *"credencial não configurada"*. Para ver
o comando rodar de fato, use a demo (parte B).

1. Derrube o web-02: `python tools/fake_ctl.py prometheus down web-02`.
2. O cartão ganha o selo **runbook**. Clique nele: o painel do nó mostra **Runbook sugerido**,
   porque o runbook declara em `alerts` que resolve o `InstanceDown`. Para a trigger do Zabbix,
   ele usa o curinga `*Zabbix agent is not available*`.
3. Entre como **ana** numa janela anônima (conta criada em A6) e peça **Reiniciar serviço**
   (risco alto) em `web-02`. O pedido fica **aguardando aprovação**: nada foi executado, e ana
   não pode aprovar o próprio pedido.
4. Na janela do **admin**, aba **Execuções**, clique em **Aprovar** (ou **Rejeitar**).
5. A interface só esconde o que ana não pode fazer. Quem barra de verdade é o servidor: mesmo
   chamando a API direto, ela recebe 403 em `db-01`, 404 se mandar um IP como alvo e 400 com
   parâmetro fora do permitido (veja `tests/test_manager.py`).

**No cluster Kubernetes falso o runbook roda de verdade**, contra a API falsa em HTTPS. É o
fluxo completo: alerta, cartão amarelo, runbook, cartão verde.

1. Quebre o checkout: `python tools/fake_ctl.py k8s crash loja/checkout`. O cartão fica
   **amarelo** com `CrashLoopBackOff`.
2. Clique nele. O painel sugere **Reiniciar workload (rollout restart)**, porque o runbook
   declara o alerta `KubePodCrashLooping`. Clique em **Executar**: a confirmação mostra o
   equivalente em `kubectl` (o painel chama a API, não roda comando).
3. Em alguns segundos os pods trocam de nome (ReplicaSet novo), o cartão volta a **verde** e a
   execução ganha o selo **voltou a verde**.
4. No mesmo painel: **Escalar réplicas** no formulário (de 1 a 10) e **Recriar** em cada pod.

O cluster só aceita ações porque tem `credential: k8s-demo` no inventário de exemplo, e o
`obsmap.env` do modo local aponta `OBSMAP_CREDENTIALS` para `examples/credentials.local.yaml`.
Se o seu `obsmap.env` é de antes disso, copie de novo o `examples/obsmap.env.local` (A2).

### A10. Auditoria

- **No painel:** na aba **Auditoria** do admin, veja logins, falhas, pedidos, aprovações,
  execuções e verificações.
- **No terminal 2:**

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

### A11. O painel observando a si mesmo

Abra **http://127.0.0.1:9464/metrics** no navegador, ou, no terminal:

```powershell
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9464/metrics).Content
```

Procure por `obsmap_datasource_query_duration_seconds_count`, que mostra uma série por fonte,
`obsmap_health_nodes{status="down"}`, `obsmap_run_verifications_total` e
`http_server_request_duration_seconds`. O significado de cada uma e os SLOs estão em
[observabilidade.md](observabilidade.md).

### A12. Variações

- **Só Prometheus ou só Zabbix:** no `obsmap.env`, comente a linha da outra fonte com `#` e
  reinicie o `obsmap serve`. No terminal 1, use
  `python tools/fake_sources.py --only prometheus` (ou `--only zabbix`).
- **Mudar algo só uma vez, sem editar o arquivo:** uma variável definida no terminal vale mais que
  o `obsmap.env`, por exemplo `$env:OBSMAP_HEALTH_INTERVAL = "10"`. Para voltar ao arquivo,
  use `Remove-Item Env:OBSMAP_HEALTH_INTERVAL`.
- **Outro arquivo de configuração:** `obsmap --env-file caminho\outro.env serve`.

### A13. Login por SSO (provedor falso)

Para ver o login único (OpenID Connect) sem instalar Keycloak nem mexer no Entra ID, há um
provedor de identidade **falso** em `tools/fake_oidc.py`. Ele não pede senha: só pergunta
quem está entrando e se a pessoa passou por um segundo fator.

1. Num **terceiro terminal**, na raiz: `python tools/fake_oidc.py` (precisa do Python do
   obsmap, o da `.venv`). Ele fica em `http://127.0.0.1:9096`.
2. No `obsmap.env`, descomente o bloco **SSO** (as linhas `OBSMAP_OIDC_...` e
   `OBSMAP_SSO_MAPPINGS`) e reinicie o `obsmap serve`.
3. Abra **`http://localhost:8000`** (o endereço do `OBSMAP_PUBLIC_URL`; por `127.0.0.1` o
   retorno do provedor cai em outro endereço e o login é recusado). A tela de login ganha o
   botão **Entrar com Provedor falso**.

| Pessoa no provedor | Grupo | O que acontece (`examples/sso.yaml`) |
|---|---|---|
| Ana Leitora | `noc` | entra como **leitora** dos grupos `web` e `app` |
| Bruno Operador | `sre` | entra como **operador** do grupo `web`; cadastra o TOTP do painel |
| Carla Admin | `infra-admins` | entra como **admin** |
| Diego Financeiro | `financeiro` | **não entra**: nenhum grupo dele está no `sso.yaml` |

Na aba **Usuários**, as contas do SSO aparecem marcadas: papel e permissões vêm do
`sso.yaml` (não dá para editar ali) e são recalculados a cada login. Dá para desativar,
derrubar sessões e resetar o MFA.

---

## B. Demo com Docker Compose

Requisitos: Docker com Compose v2. A demo usa a configuração do próprio `docker-compose.yml`
(não lê o `obsmap.env`).

```bash
cd deploy/demo
docker compose up -d --build
docker compose ps                     # painel "healthy"; keygen "exited (0)" é normal
docker compose exec -it painel obsmap create-user admin --role admin --groups '*' --actions '*'
```

- **Painel:** **https://localhost:8443**. O certificado vem da CA interna do Caddy, então aceite o
  aviso do navegador. É HTTPS de verdade, só não é de uma CA pública.
- **Prometheus:** **http://localhost:9090** (veja *Status → Targets* e *Alerts*).

Os três nós da demo são containers Alpine com **node_exporter e SSH de verdade**.

- **Chaves:** na primeira subida, o serviço `keygen` gera a chave SSH do painel e uma chave de
  host fixa para cada nó. Elas ficam em volumes Docker e nada vai para o git.
- **Credencial:** a credencial `demo-ssh` já vem configurada, então os runbooks rodam de verdade.
- **Primeira conexão:** o painel registra a chave de host de cada nó (TOFU).

**Runbooks da demo** (`deploy/demo/actions.yaml`):
- uptime, disco, processos, status e log do node_exporter;
- **Reiniciar node_exporter** (risco médio);
- **Parar node_exporter** (risco alto, exige aprovação de outra pessoa).

### O roteiro do vídeo (alerta → vermelho → runbook → verde)

Roteiro de gravação com tempos e narração: [roteiro-video.md](roteiro-video.md).

```bash
# 1. "incidente": o coletor de métricas de web-02 cai
docker compose exec -u obsmap web-02 demo-svc stop node_exporter
#    ~5 s: up=0, web-02 fica VERMELHO e aparece o aviso "web-02: ok → fora do ar"
#    ~20 s: o alerta InstanceDown dispara (aparece no painel do nó)
```

2. O cartão de web-02 ganha o selo **runbook**. Clique nele: o painel do nó mostra
   **Runbook sugerido → Reiniciar node_exporter**. Clique em **Executar**, confira o resumo (nó,
   risco, verificação), marque *Entendo o impacto* e confirme.
3. Em *Execuções recentes neste nó*, o status passa por **executando → verificando**. Depois de
   rodar, o servidor **reconsulta o Prometheus** até o nó voltar a verde (prazo de 90 s).
4. Quando volta, aparecem os avisos `web-02: fora do ar → ok` e
   `Reiniciar node_exporter em web-02: voltou a verde (12 s)`, e a execução ganha o selo
   **voltou a verde**. Tudo fica na auditoria (`run.requested`, `run.finished`, `run.verified`).

Se o nó não normalizar dentro do prazo, a execução termina com **não normalizou**. O comando
rodou, mas o problema continua, e o painel não finge que resolveu.

**Aprovação em duas pessoas na demo:**
1. Crie um operador:
   `docker compose exec -it painel obsmap create-user ana --role operator --groups '*' --actions '*'`.
2. Entre como ana numa janela anônima e peça **Parar node_exporter**.
3. Aprove como admin. O nó cai pelo próprio painel, e você recupera com o runbook de reinício.

No Prometheus, as regras de SLO do painel já estão gravadas. Experimente as consultas
`obsmap:api_latency_good_ratio:rate5m`, `obsmap_health_nodes` e `obsmap:health_fresh:bool`.

Para encerrar: `docker compose down` (mantém os dados) ou `docker compose down -v` (apaga tudo).

### Demo com Zabbix (Prometheus + Zabbix juntos)

Um arquivo extra soma à demo um Zabbix completo (Postgres, server e web) e um agente Zabbix em
cada nó. O painel passa a ler as duas fontes, mescladas por nó. É mais pesado: conte com cerca
de 1,5 GB de RAM a mais e de 1 a 2 minutos na primeira subida.

```bash
cd deploy/demo
docker compose down                   # se a demo simples estiver no ar
export COMPOSE_FILE=docker-compose.yml:docker-compose.zabbix.yml   # PowerShell: $env:COMPOSE_FILE="docker-compose.yml;docker-compose.zabbix.yml"
docker compose up -d --build
docker compose logs zabbix-setup      # deve terminar com "zabbix-setup: pronto"
```

Com `COMPOSE_FILE` definido, todos os comandos `docker compose` deste terminal usam os dois
arquivos. Para outra versão do Zabbix, defina `ZABBIX_TAG` antes do `up`, por exemplo
`ZABBIX_TAG=alpine-8.0.0` (o padrão é a 7.0 LTS).

O que o serviço `zabbix-setup` faz sozinho, pela API do Zabbix:
- troca a senha padrão do `Admin` por uma aleatória;
- cria os hosts `web-01`, `web-02` e `db-01` com o template oficial *Linux by Zabbix agent*;
- cria o usuário `obsmap-api`, **só leitura** e só no grupo da demo, com um papel que libera na
  API apenas `host.get`, `item.get` e `trigger.get`, e gera o token que o painel usa. O painel nunca usa a conta Admin.

O painel fala com o Zabbix por **HTTPS**. O `keygen` gera uma CA só da demo, assina o
certificado do `zabbix-web` e descarta a chave da CA. O painel confia só nessa CA
(`OBSMAP_ZABBIX_CA_FILE`).

- **Painel:** https://localhost:8443. O indicador no topo mostra `prometheus+zabbix`.
- **Zabbix:** https://localhost:8444, usuário `Admin`. A senha está em
  `docker compose run --rm --no-deps --entrypoint cat zabbix-setup /admin/password`.

**Incidente pelo lado do Zabbix:**

```bash
docker compose exec -u obsmap web-02 demo-svc stop zabbix_agent
```

- Em cerca de 20 a 40 s, o Zabbix marca o agente como indisponível e o web-02 fica **vermelho**.
  O Prometheus ainda vê o nó, mas a mescla usa o pior caso.
- Em 1 a 2 minutos, o trigger *Zabbix agent is not available* aparece nos alertas do nó, com o
  runbook sugerido **Reiniciar agente Zabbix**. Execute e acompanhe o **verificando → voltou a
  verde**.

Para encerrar: `docker compose down -v` (com o `COMPOSE_FILE` ainda definido, para derrubar
também os serviços do Zabbix).

---

## C. Na sua infraestrutura

A configuração pode ir num `obsmap.env` (como no modo local) ou em variáveis de ambiente do
serviço (systemd, Docker, Kubernetes). As variáveis estão no [README](../README.md).

1. **Inventário** (`OBSMAP_INVENTORY`): copie `examples/inventory.yaml` e liste seus nós. Com
   Zabbix, dá para partir dos hosts que ele já conhece (mesmo token só leitura da fonte de
   dados; precisa de `OBSMAP_ZABBIX_URL` e `OBSMAP_ZABBIX_TOKEN_FILE`):

   ```bash
   obsmap import-zabbix inventario.yaml --hostgroup 'Infra/*' --strip-prefix 'Infra/'
   ```

   - Só hosts **monitorados**. `--hostgroup` (curinga `*`, pode repetir) escolhe quais grupos
     do Zabbix entram; o primeiro que bater vira o grupo do mapa, sem o `--strip-prefix`
     (`Infra/Web` vira `web`). "Discovered hosts" só vale se for o único grupo do host.
   - O nó ganha o nome técnico em minúsculas e `labels.zabbix_host` com o nome exato; Windows
     e o ícone (rede, banco, web, container) saem dos templates; o endereço vem da interface
     principal.
   - **Nenhum nó sai com `credential`**: aparecem no mapa e não executam. Acrescente a
     credencial só nos nós que podem rodar runbook.
   - O comando **só lê** o Zabbix e **só grava o arquivo** (não sobrescreve sem `--force`;
     `-` imprime na tela). Revise antes de apontar `OBSMAP_INVENTORY` para ele: o inventário
     é a allowlist do painel. Rodar de novo gera outro arquivo, sem mesclar.

   Com Prometheus, o mesmo a partir dos alvos que ele coleta (precisa de
   `OBSMAP_PROMETHEUS_URL`):

   ```bash
   obsmap import-prometheus inventario.yaml --job node
   ```

   - Um nó por alvo de `up`. `--job` (curinga `*`, pode repetir) escolhe quais jobs entram; o
     resumo no fim lista os jobs encontrados, para você escolher. O grupo do mapa é o `job`, ou
     outro label com `--group-label` (ex.: `team`, `env`).
   - O nome do nó é o host do alvo (`srv-web-01:9100` vira `srv-web-01`, ou o `nodename` do
     node_exporter) e `labels.instance` guarda o valor exato. Windows sai do
     `windows_os_info`; a distro, do `node_os_info`.
   - O mesmo host em dois jobs (node_exporter e blackbox, por exemplo) vira dois nós: filtre
     com `--job`. As mesmas regras de revisão do import do Zabbix valem aqui.
   - **Prometheus:** `labels.instance` precisa ser **exatamente** o label `instance` do alvo (ex.:
     `srv-web-01:9100`). Se você usa outro label, defina `OBSMAP_PROMETHEUS_INSTANCE_LABEL`.
     Sem node_exporter? Veja [consultas próprias](#sem-node_exporter-consultas-próprias).
   - **Zabbix:** `labels.zabbix_host` = nome **técnico** do host (o campo *Host name*, não o
     *Visible name*). Sem esse label, vale o nome do nó.
   - **Opcionais, só para o visual:** `kind` (`server`, `vm`, `database`, `web`, `container`,
     `network`, `storage`) escolhe o ícone, e `distro` (`ubuntu`, `debian`, `rocky`,
     `windows-server`...) mostra o nome e a cor da distro.
   - **Atalhos** (`links:`, opcional): botões no painel do nó para o Grafana, o Zabbix ou a
     wiki. A URL é montada no servidor para cada nó com `{name}`, `{group}` e
     `{labels.<chave>}` (valor codificado), e só aceita `https://` ou `http://`:

     ```yaml
     links:
       - name: Grafana
         url: "https://grafana.interno/d/rYdddlPWk/node-exporter-full?var-instance={labels.instance}"
       - name: Zabbix
         url: "https://zabbix.interno/zabbix.php?action=search&search={labels.zabbix_host}"
     ```

     `groups: [db]` limita um atalho a alguns grupos; um nó sem o label usado fica sem ele.
     O botão leva o símbolo do Grafana, do Zabbix ou do Prometheus quando o nome ou o
     endereço do atalho cita a ferramenta; para escolher, use `icon:` (`grafana`, `zabbix`,
     `prometheus` ou `link`).

     **Logs do nó (Grafana Explore + Loki).** O Explore recebe a consulta como JSON no
     parâmetro `panes`, e as chaves `{ }` dele precisam ir codificadas (`%7B`, `%7D`), porque
     na URL do atalho chave é placeholder. Para gerar a URL com o uid da sua fonte Loki e o
     label que o seu coletor usa (aqui, `host` igual ao nome do nó):

     ```bash
     python -c "
     import json, urllib.parse as u
     panes = {'a': {'datasource': 'UID_DO_LOKI', 'range': {'from': 'now-1h', 'to': 'now'},
              'queries': [{'refId': 'A', 'expr': '{host=\"NO\"}'}]}}
     q = u.quote(json.dumps(panes, separators=(',', ':')), safe='')
     print('https://grafana.interno/explore?schemaVersion=1&orgId=1&panes=' + q.replace('NO', '{name}'))
     "
     ```

     Cole o resultado como `url:` de um atalho `name: Logs` (o exemplo em
     `examples/inventory.yaml` já vem montado). O painel não lê nem guarda log: o botão só
     abre o Grafana, com o login e as permissões do próprio Grafana.
2. **Fontes de dados**: Prometheus, Zabbix ou os dois (mesclados por nó, como em A8).
   - **Prometheus:** `OBSMAP_PROMETHEUS_URL=https://prometheus.interno:9090`. Se ele exige token,
     use `OBSMAP_PROMETHEUS_TOKEN_FILE` (só enviado por https). Para uma CA interna,
     use `OBSMAP_PROMETHEUS_CA_FILE`.
   - **Zabbix (6.0+):**
     - crie um **papel** (*Users → User roles*) com tipo *User*, **acesso à API ligado** e
       lista de permissão só com `host.get`, `item.get` e `trigger.get`. No Zabbix 8.0 o
       acesso à API vem **desligado** por padrão nos papéis, e o papel padrão *User role* não
       serve;
     - crie um usuário com esse papel, num grupo com permissão de **leitura** nos hosts, e gere
       um **token de API** para ele (*Users → API tokens*);
     - grave o token num arquivo 0600;
     - defina `OBSMAP_ZABBIX_URL=https://zabbix.interno/zabbix` (o painel chama
       `<url>/api_jsonrpc.php`) e `OBSMAP_ZABBIX_TOKEN_FILE=/caminho/token`.

     De onde vêm os dados do Zabbix:
     - **Métricas:** das chaves dos templates oficiais (`system.cpu.util`,
       `vm.memory.utilization`/`vm.memory.util`, `vfs.fs.*size[*,pused]`).
     - **No ar ou fora:** da disponibilidade das interfaces do host.
     - **Alertas:** das triggers em PROBLEM. As de severidade *high* e *disaster* deixam o nó
       vermelho.
   - **Primeiro teste:** rode `obsmap check-datasource` antes de subir o painel. Ele mostra a
     versão da API do Zabbix, quantos nós cada fonte encontrou e o status de cada um.
3. **Runbooks** (`OBSMAP_ACTIONS`): veja os comentários de `examples/actions.yaml`. Além de
   comando, parâmetros e risco, cada runbook pode declarar três campos:
   - `targets`: onde ele pode rodar;
   - `alerts`: que alertas ele resolve, para o painel sugerir. Aceita curinga `*`;
   - `verify`: conferir depois se o nó voltou a `ok` ou a `up`.
4. **Credenciais** (para executar ações): copie `examples/credentials.example.yaml` para
   `data/credentials.yaml` e aponte para a chave SSH do usuário de serviço. No servidor alvo,
   esse usuário precisa de `sudo -n` só para os comandos do catálogo.
5. **TLS**:
   - **Atrás de um proxy** (nginx, Caddy, Traefik): rode
     `obsmap serve --host 0.0.0.0 --behind-proxy --forwarded-allow-ips <IP do proxy>` e defina
     `OBSMAP_PUBLIC_URL=https://obsmap.suaempresa`.
   - **Sem proxy:** rode `obsmap serve --host 0.0.0.0 --ssl-certfile cert.pem --ssl-keyfile key.pem`.
6. **Valide antes de subir**: `obsmap check-config`, `obsmap check-datasource` e, se usar
   notificações, `obsmap check-notify`.
7. **Notificações** (opcional): Telegram e/ou webhook, ver
   [Notificações](#notificações-telegram-e-webhook) logo abaixo.
8. **Coleta das métricas do painel**: defina `OBSMAP_METRICS_PORT=9464` e crie um job no seu
   Prometheus (veja `deploy/demo/prometheus/`).

**Chave de host SSH (TOFU):**
- Na primeira execução via SSH num host novo, a chave de host é **registrada**.
- Se ela mudar depois, o painel recusa a conexão **antes** de enviar a chave do cliente.
- Se a troca for legítima (reinstalação), um admin apaga o registro com
  `DELETE /api/admin/host-keys/<nó>`. A ação é auditada.

### Sem node_exporter: consultas próprias

O mapa usa quatro números por nó: **no ar**, **CPU**, **memória** e **disco**. O padrão lê o
node_exporter (Linux) e o windows_exporter. Se os servidores não têm esses exporters, não
precisa instalar nada: troque a consulta de cada métrica por uma que já exista no seu
Prometheus. Os alertas ativos funcionam com qualquer alvo, sem configuração.

Regras:
- a consulta precisa **agregar pelo label de instância** (`by (instance)`, ou o label de
  `OBSMAP_PROMETHEUS_INSTANCE_LABEL`), porque é por ele que o painel acha o nó;
- CPU, memória e disco são **porcentagem de uso** (0 a 100); "no ar" é 1 ou 0;
- vazio = padrão; uma métrica sem dado aparece como "sem dado", sem quebrar o resto;
- a consulta é configuração do servidor: o navegador nunca manda PromQL.

**"No ar" pelo blackbox_exporter (ping ou HTTP), sem agente nos servidores.** Um único
blackbox_exporter, já usado em muitas empresas, testa todos os hosts de fora:

```bash
OBSMAP_PROMETHEUS_QUERY_UP='min by (instance) (probe_success{job="blackbox-icmp"})'
```

O `labels.instance` do nó passa a ser o alvo do probe (ex.: `srv-web-01` ou o IP), igual ao
label `instance` que o Prometheus grava. Se o seu relabel guarda o host em outro label (ex.:
`target`), use `by (target)` e `OBSMAP_PROMETHEUS_INSTANCE_LABEL=target`.

**Métricas com outro nome.** Exporter diferente, regra de gravação própria ou métrica do
Telegraf: aponte cada uma para a sua série, por exemplo
`OBSMAP_PROMETHEUS_QUERY_CPU='max by (instance) (cpu_usage_percent)'`.

**Conferir antes de abrir o painel:** `obsmap check-datasource` mostra quais consultas são
próprias, quantos nós foram encontrados e os números de cada um.

### Descobertos, não gerenciados

Servidor novo entra no Prometheus e ninguém lembra de pôr no inventário: o mapa mostraria
tudo verde sem ele. Para o admin, o painel lista no fim do mapa os alvos do `up` cujo
`instance` não aparece em nenhum nó do inventário, com o `job`, se estão no ar e quantos
alertas têm.

- **Só o admin vê.** Alvo descoberto não tem grupo, então operador e leitor não veem nada.
- **Só mostra.** Não tem runbook, "estou vendo", manutenção nem contador do topo: para agir, o
  alvo precisa estar no inventário (a allowlist).
- **Promover:** abra a seção, marque os alvos (até 50) e clique em **Gerar YAML**. O trecho vem
  pronto para colar no `inventory.yaml`, com as regras do `import-prometheus` (nome pelo host
  ou `nodename`, grupo pelo `job`, distro, sem credencial), sem colidir com os nomes que já
  existem e só com os grupos novos. Revise, cole e reinicie o painel. **O painel nunca escreve
  o inventário sozinho**: quem amplia a allowlist é uma pessoa, no arquivo versionado.
- **Custo:** uma consulta a `up` e aos alertas no máximo por minuto, só enquanto um admin está
  com o painel aberto, com teto de 500 alvos. Para desligar: `OBSMAP_DISCOVERY=false`.
- Alvo que você não quer no mapa nem nos descobertos (o próprio Prometheus, um pushgateway):
  ele continua aparecendo aqui. É informação, não alerta; a seção fica recolhida.

### Kubernetes

Se o seu Prometheus já coleta o **kube-state-metrics** (o kube-prometheus-stack instala por
padrão), o cluster entra no mapa sem nada novo no cluster: nenhum token, nenhuma conta de
serviço, nenhuma porta aberta. O painel lê só o Prometheus.

No inventário, declare o cluster e os namespaces que devem aparecer, cada um ligado a um
grupo. As permissões são as mesmas dos nós: quem vê o grupo `web` vê os workloads dos
namespaces ligados a `web`.

```yaml
clusters:
  - name: k8s-prod
    description: Cluster de produção
    selector: { cluster: prod }    # só se o Prometheus coleta mais de um cluster
    namespaces:
      loja: web
      pagamentos: app
```

- **Namespace fora da lista não aparece**, nem para admin. A lista é a allowlist, como os nós.
- **Cada cartão é um workload** (Deployment, StatefulSet ou DaemonSet), com réplicas
  disponíveis e o motivo do problema. Clique para ver os pods e os containers de cada um:
  estado, último término (ex.: `OOMKilled`), restarts nos últimos 15 min, CPU e memória.
- **Saúde:** vermelho com nenhuma réplica disponível; amarelo com réplicas faltando, container
  em `CrashLoopBackOff`/`ImagePullBackOff`, restarts recentes (inclusive de sidecar) ou pod em
  `Pending`; crítico com alerta de severidade crítica no workload.
- **Alertas** (`KubePodCrashLooping`, `KubeDeploymentReplicasMismatch`...) entram no workload
  pelo label `deployment`/`statefulset`/`daemonset` ou pelo `pod`.
- **CPU e memória** vêm do cAdvisor (`container_cpu_usage_seconds_total`,
  `container_memory_working_set_bytes`), se o Prometheus coletar. Sem ele, o resto funciona.
- **Até aqui, só leitura:** sem `credential` no cluster, o painel não tem como mudar nada nele.

Conferir: `obsmap check-datasource` mostra, por cluster, quantos workloads foram encontrados e
o estado deles, ou o erro se o kube-state-metrics não responder.

#### Ações no cluster (rollout restart, escalar, recriar pod)

São três operações fixas, cada uma uma chamada conhecida à API do Kubernetes. Não existe
`kubectl` livre nem comando digitado:

| `operation` | Vale para | O que faz |
|---|---|---|
| `rollout-restart` | Deployment, StatefulSet, DaemonSet | troca os pods aos poucos, como `kubectl rollout restart` |
| `scale` | Deployment, StatefulSet | ajusta as réplicas, entre o `min` e o `max` do runbook |
| `delete-pod` | pod de um desses | apaga o pod; o controlador cria outro no lugar |

**1. ServiceAccount com o mínimo**, só nos namespaces liberados. Um `Role` e um `RoleBinding`
por namespace, nunca `ClusterRole` com `ClusterRoleBinding`:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: { name: obsmap, namespace: obsmap }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: obsmap-runbooks, namespace: loja }   # repita para cada namespace liberado
rules:
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets]
    verbs: [get, patch]                  # rollout restart
  - apiGroups: [apps]
    resources: [deployments/scale, statefulsets/scale]
    verbs: [get, patch]                  # escalar
  - apiGroups: [apps]
    resources: [replicasets]
    verbs: [get]                         # conferir o dono do pod
  - apiGroups: [""]
    resources: [pods]
    verbs: [get, delete]                 # recriar pod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: obsmap-runbooks, namespace: loja }
subjects: [{ kind: ServiceAccount, name: obsmap, namespace: obsmap }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: obsmap-runbooks }
```

Tire o que você não vai usar (sem `delete` em pods, por exemplo, ninguém recria pod pelo
painel, mesmo que um runbook peça).

**2. Token de curta duração** num arquivo só do obsmap. Renove antes de vencer: o obsmap relê
o arquivo a cada ação.

```bash
kubectl -n obsmap create token obsmap --duration=24h > /run/secrets/obsmap-k8s-token
chmod 600 /run/secrets/obsmap-k8s-token
```

**3. Credencial** em `credentials.yaml`, com a CA do cluster (o TLS é sempre verificado):

```yaml
credentials:
  k8s-prod:
    type: kubernetes
    server: https://k8s.exemplo.interno:6443
    token_file: /run/secrets/obsmap-k8s-token
    ca_file: /run/secrets/k8s-ca.pem
```

**4. Ligue no inventário** com `credential: k8s-prod` no cluster, e crie os runbooks
(`os: kubernetes`) em `actions.yaml`. Os de `examples/actions.yaml` servem de ponto de partida:

```yaml
  - id: k8s-rollout-restart
    title: Reiniciar workload (rollout restart)
    os: kubernetes
    operation: rollout-restart
    risk: medium
    alerts: [KubePodCrashLooping, KubePodNotReady]
    verify: { expect: ok, timeout_s: 180 }

  - id: k8s-scale
    title: Escalar réplicas
    os: kubernetes
    operation: scale
    risk: medium
    params:
      replicas: { type: int, min: 1, max: 10 }
```

As regras são as dos runbooks de servidor: o usuário precisa do grupo do namespace e do
runbook; risco alto exige uma segunda pessoa; `targets: {groups: [...]}` limita a alguns
grupos. Antes de rodar, o painel mostra o equivalente em `kubectl`, que também vai para a
auditoria.

O que o servidor confere em cada pedido:

- o cluster está no inventário e tem `credential`; o namespace está na allowlist;
- o workload aparece na última leitura do kube-state-metrics;
- para recriar pod: o pod é daquele workload no retrato **e** na própria API (pod, ReplicaSet,
  Deployment), e é apagado com pré-condição de UID (se ele mudou no meio, nada é apagado).

`obsmap check-config` mostra para qual API cada cluster aponta e avisa de runbook que não tem
cluster onde rodar.

### SSO (Keycloak, Entra ID)

O painel entra por **OpenID Connect** (authorization code + PKCE) com qualquer provedor que
siga o padrão. Quem entra e com que papel fica no **`sso.yaml`** (exemplo comentado em
`examples/sso.yaml`): cada grupo do provedor vira um papel e uma lista de grupos de servidores
e runbooks. Quem não está em nenhum grupo da lista **não entra**.

```
OBSMAP_PUBLIC_URL=https://obsmap.exemplo.com
OBSMAP_OIDC_ISSUER=https://...                  # ver abaixo, por provedor
OBSMAP_OIDC_CLIENT_ID=obsmap
OBSMAP_OIDC_CLIENT_SECRET_FILE=/etc/obsmap/oidc.secret   # o segredo fica num arquivo 0600
OBSMAP_SSO_MAPPINGS=/etc/obsmap/sso.yaml
OBSMAP_OIDC_NAME=Keycloak                       # texto do botão "Entrar com ..."
```

No provedor, cadastre o endereço de retorno
**`https://obsmap.exemplo.com/api/auth/sso/callback`** (ou defina outro em
`OBSMAP_OIDC_REDIRECT_URL`). `obsmap check-config` e o boot conferem o `sso.yaml` contra o
inventário e o catálogo: grupo de servidores ou runbook inexistente impede a subida.

**MFA.** Por padrão (`OBSMAP_OIDC_MFA=totp`), operador e admin confirmam o **TOTP do painel**
depois do SSO (no primeiro login, cadastram). Funciona com qualquer provedor. Com
`OBSMAP_OIDC_MFA=idp`, o painel confia no MFA do provedor, **desde que o token prove**: a claim
`amr` precisa ter um destes valores (`OBSMAP_OIDC_MFA_AMR`, padrão
`mfa,otp,hwk,swk,sc,fpt,face,iris,pop`) ou a `acr` precisa ser uma de `OBSMAP_OIDC_MFA_ACR`.
Sem a prova, o login é recusado. Antes de trocar para `idp`, confira num login de teste se o
seu provedor manda `amr`/`acr` no id_token.

**Só admin com senha.** `OBSMAP_LOCAL_LOGIN=admin-only` faz o login com senha valer só para
admin (acesso de emergência, se o provedor cair) e para a conta tela (TV). As outras pessoas
entram só pelo SSO.

#### Keycloak

1. No realm, **Clients > Create client**: OpenID Connect, Client ID `obsmap`, **Client
   authentication** ligado, só **Standard flow**.
2. **Valid redirect URIs**: `https://obsmap.exemplo.com/api/auth/sso/callback`. Em
   **Advanced**, *Proof Key for Code Exchange Code Challenge Method* = `S256`.
3. Aba **Credentials**: copie o segredo para o arquivo de `OBSMAP_OIDC_CLIENT_SECRET_FILE`.
4. Grupos no token: **Client scopes > obsmap-dedicated > Add mapper > Group Membership**,
   *Token Claim Name* `groups`, *Add to ID token* ligado. Com *Full group path* ligado, o grupo
   chega como `/sre` (use assim no `sso.yaml`); desligado, como `sre`.
5. `OBSMAP_OIDC_ISSUER=https://keycloak.exemplo.com/realms/NOME-DO-REALM`.

O nome de usuário vem de `preferred_username` (o username do Keycloak).

#### Microsoft Entra ID

1. **App registrations > New registration**, plataforma **Web**, redirect URI
   `https://obsmap.exemplo.com/api/auth/sso/callback`.
2. **Certificates & secrets > New client secret**: o valor vai para o arquivo do segredo
   (anote a validade: quando vencer, o login por SSO para).
3. **Token configuration > Add groups claim**: *Security groups* (ou, melhor, *Groups assigned
   to the application*), no **ID** token. O Entra manda o **ID (GUID)** do grupo: é ele que vai
   em `idp_group` no `sso.yaml`. Quem está em muitos grupos (mais de 200) recebe o token
   **sem** a lista; o painel trata como "sem grupo" e recusa. "Groups assigned to the
   application" evita isso.
4. `OBSMAP_OIDC_ISSUER=https://login.microsoftonline.com/ID-DO-TENANT/v2.0` e
   `OBSMAP_OIDC_CLIENT_ID` = *Application (client) ID*.

O nome de usuário vem de `preferred_username` (o UPN): `ana.silva@exemplo.com` vira
`ana.silva` no painel.

#### Outras variáveis

`OBSMAP_OIDC_SCOPES` (padrão `openid profile email`), `OBSMAP_OIDC_USERNAME_CLAIM`
(`preferred_username`), `OBSMAP_OIDC_GROUPS_CLAIM` (`groups`) e `OBSMAP_OIDC_TIMEOUT` (10 s).
Se o provedor não põe os grupos no id_token, o painel busca no userinfo.

### Notificações (Telegram e webhook)

O obsmap **não reenvia os alertas da infraestrutura**: quem avisa alerta é o Alertmanager ou o
Zabbix, que já fazem isso bem (agrupamento, silêncio, escalonamento). Repetir aqui só criaria
mensagens duplicadas. O obsmap avisa **o que só ele sabe**:

| `OBSMAP_NOTIFY_EVENTS` | Quando | Padrão |
|---|---|---|
| `approval` | alguém pediu um runbook de risco alto e precisa de outra pessoa | sim |
| `run_failed` | runbook falhou, ou rodou e o nó **não normalizou** | sim |
| `security` | chave SSH de um nó mudou (conexão recusada), login bloqueado por tentativas, novo admin, chave SSH esquecida | sim |
| `run` | runbook concluído ou "voltou a verde" | não (gera muito volume) |

A mensagem **só avisa**: ela traz um link para o painel, e a aprovação continua lá, com sessão e
MFA. Ela também nunca leva o comando, os parâmetros nem a saída da execução.

**Telegram:**
1. No Telegram, fale com o **@BotFather**, mande `/newbot` e siga os passos. Ele devolve o
   **token** do bot.
2. Grave o token num arquivo só seu: `data/telegram.token` (no Linux, `chmod 600`).
3. Adicione o bot ao grupo da equipe (ou mande qualquer mensagem para ele no privado). Depois
   abra no navegador `https://api.telegram.org/bot<TOKEN>/getUpdates` e copie o número de
   `"chat":{"id": ...}`. Grupos têm id negativo, por exemplo `-1001234567890`.
4. No `obsmap.env`:
   ```
   OBSMAP_NOTIFY_TELEGRAM_TOKEN_FILE=data/telegram.token
   OBSMAP_NOTIFY_TELEGRAM_CHAT_ID=-1001234567890
   ```

**Webhook (Slack, Mattermost, Discord, n8n, ntfy...):**
- Grave a URL num arquivo (`OBSMAP_NOTIFY_WEBHOOK_URL_FILE`). URL de webhook costuma ser segredo:
  quem tem a URL posta no seu canal.
- O corpo é JSON com `event`, `severity`, `title`, `lines`, `url` e `data`, mais um `text`
  pronto, que o Slack e o Mattermost exibem direto.
- Opcional: `OBSMAP_NOTIFY_WEBHOOK_SECRET_FILE`. Com ele, cada envio leva
  `X-Obsmap-Timestamp` e `X-Obsmap-Signature: sha256=<HMAC do "timestamp.corpo">`, para o
  receptor conferir que veio do obsmap.

**Teste:** `obsmap check-notify` manda uma mensagem de teste para cada canal e mostra `ok` ou o
motivo da falha. O `serve` também mostra, ao subir, quais canais estão ligados.

### Link do alerta para o obsmap (Alertmanager e Zabbix)

O painel abre direto num nó com `https://obsmap.interno/#no=<nó>`. O `<nó>` pode ser o **nome
do nó** ou o **valor de um label** dele (`instance`, `zabbix_host`...), então dá para montar o
link com o que o alerta já tem. Se a pessoa não estiver logada, o link é aplicado depois do
login.

**Prometheus/Alertmanager:** uma anotação na regra de alerta já aparece em qualquer receptor:

```yaml
- alert: InstanceDown
  expr: up == 0
  annotations:
    summary: "{{ $labels.instance }} fora do ar"
    obsmap: "https://obsmap.interno/#no={{ $labels.instance }}"
```

No template do receptor do Telegram ou do Slack, use `{{ .CommonAnnotations.obsmap }}`.

**Zabbix:** no *Media type* (Telegram, Slack...), acrescente à mensagem do problema:

```
Abrir no obsmap: https://obsmap.interno/#no={HOST.HOST}
```

Assim, a mensagem que já chega hoje no seu canal vira o primeiro passo do runbook: um clique
leva ao nó, com o runbook sugerido para aquele alerta.

---

## Problemas comuns

| Sintoma | Causa provável |
|---|---|
| O topo mostra só `prometheus` (ou só `zabbix`) | O `serve` não leu o `obsmap.env`: ele não está na raiz, foi aberto em outra pasta ou a outra fonte está comentada. Rode `obsmap check-config` (linha `fonte de dados`) e reinicie o `serve`. Variável definida no terminal vence o arquivo: veja com `Get-ChildItem Env:OBSMAP*`. |
| `curl.exe` trava e não volta nem com Ctrl+C rápido | Bloqueio do antivírus/EDR da máquina (trava até em `curl.exe --version`). Use `python tools/fake_ctl.py ...`, o navegador ou `Invoke-WebRequest`. |
| `porta 9099 ocupada` / `porta 9098 ocupada` | Já existe um falso rodando (outro terminal). Feche-o com Ctrl+C. |
| `erro no arquivo de configuração: linha N` | No `obsmap.env` só valem linhas `OBSMAP_...=valor` ou `OTEL_...=valor`, além de comentários com `#`. |
| Todos os nós cinza com "sem fonte de dados configurada" | Nenhuma fonte definida: falta o `obsmap.env` (A2) ou as variáveis. |
| `[zabbix] FALHA: ... Not authorized` no `check-datasource` | Token inválido/expirado, ou o usuário do token sem permissão de leitura nos hosts. |
| `[zabbix] FALHA: ... No permissions to call "host.get"` | O papel do usuário do token não libera esse método na API. No Zabbix 8.0 o acesso à API vem desligado nos papéis: ligue e libere `host.get`, `item.get` e `trigger.get`. |
| Com Zabbix, nó cinza mesmo existindo no Zabbix | `labels.zabbix_host` diferente do nome técnico, host desabilitado ou o token não enxerga o host. |
| Um nó cinza com "sem dados de up" (Prometheus) | `labels.instance` do inventário não bate com o label no Prometheus. |
| `{"detail":"HTTPS obrigatório"}` | Acesso por IP/nome que não é localhost, sem TLS. Use https ou localhost. |
| `erro de configuração: HTTPS é obrigatório fora de localhost` | `OBSMAP_PUBLIC_URL` com http e host que não é local. |
| `429 muitas tentativas` | Rate limit de login (5 por usuário / 20 por IP em 15 min). Espere a janela. |
| Login funciona, mas tudo dá 401 | Cookie bloqueado: no modo local, use `localhost` (não um IP da rede). |
| Login para em "Ative a conta pelo convite" | Conta criada/resetada pela interface: use o link de convite. Expirou? Admin → Usuários → **Resetar acesso** gera outro (ou `obsmap invite NOME`). |
| `convite inválido, expirado ou já usado` | O link vale 24 h e uma vez só, e um convite novo invalida o anterior. Peça outro. |
| `código inválido` no TOTP | Relógio do celular ou do servidor dessincronizado (tolerância de ±30 s), ou código já usado. |
