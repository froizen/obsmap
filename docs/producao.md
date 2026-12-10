# obsmap em produção

Como colocar o painel para a equipe usar de verdade: instalação, primeiro acesso, backup e
atualização. Para conhecer o produto antes, use a [demo](tutorial.md#b-demo-com-docker-compose);
para o detalhe de cada configuração, a [parte C do tutorial](tutorial.md#c-na-sua-infraestrutura).

## Antes de começar

- **Um endereço com HTTPS**, por exemplo `obsmap.suaempresa.com.br`. O painel recusa HTTP fora
  de localhost.
- **Um usuário de serviço nos servidores-alvo** (ex.: `obsmap`), com chave SSH e `sudo -n`
  liberado só para os comandos dos seus runbooks. No Windows, um usuário para WinRM sobre HTTPS.
- **A URL do seu Prometheus e/ou Zabbix** (no Zabbix, um token de usuário só leitura: tutorial,
  parte C).
- **Inventário e runbooks**: partir de `examples/inventory.yaml` e `examples/actions.yaml`.

## Opção A: Docker Compose (recomendado)

Usa a imagem publicada (`ghcr.io/froizen/obsmap`, com versão fixa) e um Caddy na frente que
emite o certificado sozinho.

```bash
mkdir -p /opt/obsmap && cd /opt/obsmap
# copie para cá os arquivos de deploy/producao/ do repositório
cp exemplo.env .env                  # domínio e versão da imagem
cp obsmap.env.exemplo obsmap.env     # URL pública, Prometheus/Zabbix, notificações
mkdir -p config secrets
```

- `config/`: `inventory.yaml`, `actions.yaml` e `credentials.yaml`. Nas credenciais, os
  caminhos apontam para `/secrets/...` (ex.: `key_file: /secrets/obsmap_ed25519`).
- `secrets/`: a chave SSH do usuário de serviço, tokens etc. O container roda como o usuário
  10001, que precisa ler esses arquivos e mais ninguém:

  ```bash
  sudo chown -R 10001:10001 secrets && sudo chmod 700 secrets && sudo chmod 600 secrets/*
  ```

Certificado: por padrão o Caddy usa o Let's Encrypt (o domínio precisa apontar para o servidor
e as portas 80/443 precisam ser alcançáveis da internet). Em rede interna, edite o `Caddyfile`:
`tls internal` (CA do próprio Caddy) ou o certificado da sua CA.

```bash
docker compose run --rm painel obsmap check-config        # inventário, runbooks, credenciais
docker compose run --rm painel obsmap check-datasource    # Prometheus/Zabbix respondem?
docker compose up -d
docker compose ps                                         # painel "healthy"
```

## Opção B: systemd (sem Docker)

Precisa de Python 3.12 no servidor.

```bash
sudo useradd --system --home-dir /var/lib/obsmap --shell /usr/sbin/nologin obsmap
sudo python3.12 -m venv /opt/obsmap/venv
git clone --branch v0.10.0 https://github.com/froizen/obsmap.git /tmp/obsmap
sudo /opt/obsmap/venv/bin/pip install -r /tmp/obsmap/requirements.txt
sudo /opt/obsmap/venv/bin/pip install --no-deps /tmp/obsmap

sudo install -d -m 750 -o root -g obsmap /etc/obsmap
sudo install -d -m 700 -o obsmap -g obsmap /etc/obsmap/secrets
# coloque em /etc/obsmap: obsmap.env, inventory.yaml, actions.yaml, credentials.yaml
# e em /etc/obsmap/secrets: chave SSH e tokens (dono obsmap, modo 0600)

sudo cp /tmp/obsmap/deploy/systemd/obsmap.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now obsmap
```

No `obsmap.env`, aponte os caminhos para `/etc/obsmap/...` (`OBSMAP_INVENTORY`,
`OBSMAP_ACTIONS`, `OBSMAP_CREDENTIALS`) e defina `OBSMAP_PUBLIC_URL=https://...`.

O serviço escuta só em `127.0.0.1:8000`. O HTTPS fica com um proxy no mesmo host:

```
# Caddy (/etc/caddy/Caddyfile)
obsmap.suaempresa.com.br {
	reverse_proxy 127.0.0.1:8000
}
```

```nginx
# nginx: o painel só confia no X-Forwarded-Proto vindo de 127.0.0.1
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    # mapa ao vivo (SSE): conexão longa; o painel manda um batimento a cada 15 s
    proxy_http_version 1.1;
    proxy_read_timeout 60s;
}
```

Se usar `gzip` no nginx ou `encode` no Caddy, deixe `text/event-stream` de fora: comprimido,
o mapa ao vivo chega atrasado, em blocos (o `Caddyfile` de `deploy/producao/` já faz isso).

Os comandos administrativos rodam como o usuário do serviço, com a mesma configuração:

```bash
sudo -u obsmap env OBSMAP_ENV_FILE=/etc/obsmap/obsmap.env OBSMAP_DATA_DIR=/var/lib/obsmap \
  /opt/obsmap/venv/bin/obsmap check-config
```

O unit já vem com isolamento do systemd (`ProtectSystem=strict`, sem capabilities, filtro de
chamadas de sistema). Para conferir: `systemd-analyze security obsmap`.

## Primeiro acesso

Crie o primeiro admin pelo terminal (Docker:
`docker compose exec -it painel obsmap create-user admin --role admin --groups '*' --actions '*'`)
e entre pelo navegador. O MFA é cadastrado no primeiro login. As demais pessoas você convida
pela aba **Usuários**: cada uma define a própria senha e MFA pelo link de convite.

## Piloto só leitura

Para começar numa empresa sem pedir acesso a servidor nenhum: com `OBSMAP_READ_ONLY=true`, o
obsmap vira só o mapa, a parede da TV e a coordenação da equipe.

**O que funciona:** mapa ao vivo, colmeia, parede, atalhos para Grafana/Zabbix, "estou vendo",
janela de manutenção, usuários, MFA e auditoria.

**O que fica desligado, no servidor (não só escondido na tela):**
- runbooks e credenciais nem são lidos (os arquivos podem nem existir);
- não há executor SSH nem WinRM: o painel não abre conexão com servidor nenhum;
- pedir ou aprovar execução pela API dá 403, para qualquer papel, inclusive admin.

**O que o piloto pede da empresa:**
1. Um token de API do Zabbix **só leitura** (papel com `host.get`, `item.get` e
   `trigger.get`; tutorial, parte C) ou a URL do Prometheus.
2. Um lugar para rodar: uma VM Linux com Docker (Opção A) ou com Python (Opção B).
3. Um nome DNS e certificado interno para a TV acessar por HTTPS.

No inventário, `credential` é opcional: no piloto, basta nome, grupo, sistema, endereço e o
label que liga ao Zabbix/Prometheus. Com Zabbix, `obsmap import-zabbix inventario.yaml` gera
esse arquivo a partir dos hosts monitorados (com o mesmo token só leitura; detalhes no
[tutorial, parte C](tutorial.md#c-na-sua-infraestrutura)). Revise, e `obsmap check-config`
confirma o modo:

```
modo só leitura: execução desligada (runbooks e credenciais não são carregados)
```

O início do painel fica na auditoria com `"read_only": true`, e a interface mostra o selo
**só leitura** no topo. Para ligar a execução depois, basta tirar a variável, configurar
runbooks e credenciais e reiniciar.

### Piloto no notebook em 5 minutos

Antes de pedir VM, DNS ou certificado para alguém: rode no seu notebook, lendo o Prometheus
que a empresa já tem, e mostre o mapa. Precisa só de Docker, deste repositório e da URL do
Prometheus (que o seu navegador já acessa). O painel fica em `https://localhost:9443`,
publicado só em `127.0.0.1`: ninguém da rede acessa o seu notebook.

```bash
cd deploy/piloto
cp obsmap.env.exemplo obsmap.env       # edite OBSMAP_PROMETHEUS_URL
docker compose build

# inventário a partir dos alvos do Prometheus: veja os jobs no resumo e filtre com --job
docker compose run --rm -T --no-deps painel obsmap import-prometheus - --job node > config/inventory.yaml

docker compose up -d
docker compose exec -it painel obsmap create-user admin --role admin --groups '*'
```

Abra https://localhost:9443. O certificado vem da CA interna do Caddy, então o navegador
avisa uma vez: aceite. No primeiro login, cadastre o MFA.

- **Conferir a leitura:** `docker compose exec painel obsmap check-datasource` mostra quantos
  nós foram encontrados e as métricas de cada um.
- **Prometheus com token ou CA interna:** grave o arquivo em `secrets/` e descomente
  `OBSMAP_PROMETHEUS_TOKEN_FILE` / `_CA_FILE` no `obsmap.env`. No Linux, o container lê como o
  usuário 10001: `chmod 644 secrets/*` (o notebook é seu) ou `sudo chown 10001 secrets/*`.
- **Prometheus só acessível do notebook** (port-forward, túnel): use
  `OBSMAP_PROMETHEUS_URL=http://host.docker.internal:9090`.
- **Sem node_exporter:** veja as [consultas próprias](tutorial.md#sem-node_exporter-consultas-próprias)
  (ex.: "no ar" pelo blackbox_exporter).
- **Com Zabbix:** `import-zabbix` no lugar do `import-prometheus`, com `OBSMAP_ZABBIX_URL` e o
  token em `secrets/`.
- O inventário gerado e os segredos ficam em `config/` e `secrets/`, que o git ignora.
- Para encerrar: `docker compose down` (os usuários e a auditoria ficam no volume; `down -v`
  apaga tudo).

O mesmo fluxo roda no CI a cada push (job `piloto`), contra um Prometheus falso.

## TV do NOC (parede)

A **parede** é o mapa em tela cheia para a TV da sala de operação: só leitura, com o que
está com problema em destaque e um aviso grande se a TV perder a conexão com o painel.
Com cluster Kubernetes no inventário, os contadores somam nós e workloads, o workload com
problema vira cartão grande (com as réplicas e o motivo) e os saudáveis viram uma linha de
resumo por cluster; cluster sem dados do kube-state-metrics aparece em vermelho nessa linha.
Qualquer pessoa logada abre pelo botão **Parede** no mapa; para a TV, use uma conta própria:

1. Na aba **Usuários**, crie uma conta com o papel **tela** e marque só os grupos que a TV
   deve mostrar (ou, no terminal: `obsmap create-user tv-noc --role display --groups '*'`).
2. Abra o link de convite **no navegador da TV** e defina a senha. A conta tela não usa MFA.
3. Na TV, entre em `https://obsmap.suaempresa.com.br/#parede` e faça login. Ela vai direto
   para a parede; use **Tela cheia** (ou F11). Cursor e botões somem sozinhos.

A sessão da tela dura até 30 dias (`OBSMAP_DISPLAY_SESSION_DAYS`) e aguenta até 72 h com a
TV desligada (`OBSMAP_DISPLAY_IDLE_HOURS`); depois disso, a TV pede login de novo. Para
desconectar a TV na hora: aba **Usuários**, **Revogar sessões** na conta dela. O que a conta
tela pode e não pode fazer está em [docs/seguranca.md](seguranca.md#papel-tela-tv-do-noc).

## Backup

`obsmap backup` copia o banco e a auditoria com o painel no ar, consistentes entre si, e confere
a cópia (`verify-audit`) antes de terminar:

```bash
# Docker: grava no volume de dados e copia para o host
docker compose exec painel obsmap backup /data/backups
docker compose cp painel:/data/backups ./backups

# systemd
sudo -u obsmap env OBSMAP_ENV_FILE=/etc/obsmap/obsmap.env OBSMAP_DATA_DIR=/var/lib/obsmap \
  /opt/obsmap/venv/bin/obsmap backup /var/backups/obsmap
```

Cada backup é uma pasta `obsmap-AAAAMMDD-HHMMSS/` com `obsmap.db`, `audit.log` e `SHA256SUMS`.
Ela contém hashes de senha, segredos TOTP e a trilha de auditoria: guarde como dado sensível.

**Não entram no backup**: as credenciais (chaves SSH, senhas, tokens) e a configuração. Elas
ficam no seu cofre de segredos e no seu repositório de configuração. Os certificados do Caddy
estão no volume `caddy-data`.

**Restaurar**: pare o painel, copie `obsmap.db` e `audit.log` para a pasta de dados (dono do
usuário do serviço, modo 0600), suba de novo e rode `obsmap verify-audit`.

## Atualizar

Leia o [CHANGELOG](../CHANGELOG.md) antes. Faça um backup. Depois:

```bash
# Docker: troque OBSMAP_VERSION no .env
docker compose pull && docker compose up -d

# systemd: instale a nova tag no venv e reinicie
sudo systemctl restart obsmap
```

As mudanças no banco são aplicadas sozinhas ao subir, sem apagar dados.

## Checklist de segurança

- [ ] Imagem com versão fixa (não `latest`) e atualizada quando o CHANGELOG trouxer correção.
- [ ] `secrets/` só legível pelo usuário do painel; nada de segredo dentro de `config/`.
- [ ] Usuário de serviço nos servidores com `sudo -n` restrito aos comandos dos runbooks.
- [ ] Runbooks de risco alto marcados como `risk: high` (exigem outra pessoa para aprovar).
- [ ] Notificações ligadas, para saber de aprovação pendente e de chave SSH trocada.
- [ ] Backup agendado (ex.: cron diário) e uma restauração testada.
- [ ] Métricas do painel no seu Prometheus (`OBSMAP_METRICS_PORT`) com alerta se ele cair.
