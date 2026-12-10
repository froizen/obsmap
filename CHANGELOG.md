# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). Versões seguem
[SemVer](https://semver.org/lang/pt-BR/): antes da 1.0, mudanças incompatíveis podem acontecer
entre versões menores, e ficam marcadas aqui.

## [Unreleased]

## [0.10.0] - 2026-12-10

Saída ao vivo também no Windows: runbooks por WinRM mostram a saída enquanto rodam, com os
erros do PowerShell já em texto. Cancelar, estourar o prazo ou o limite de saída agora
encerra o comando no Windows, em vez de deixá-lo rodando até o fim.

### Saída ao vivo no WinRM
- Runbooks em Windows também mostram a saída ao vivo no painel do nó e no detalhe da
  execução, com as mesmas regras do SSH (só quem vê a saída, mesmo teto, nada gravado a mais).
  A saída chega a cada ciclo de leitura do WinRM: na hora, quando há saída, ou em até 5 s.
- Erros do PowerShell (stderr em CLIXML) aparecem como texto, já durante a execução.
- Prazo, limite de saída e cancelamento agora encerram o comando no Windows e fecham o shell.
  Antes, o comando seguia até o fim e o resultado era descartado.
- Limite de saída no WinRM interrompe a execução (status `truncated`), como no SSH.

## [0.9.0] - 2026-12-10

SSO: login único por OpenID Connect com qualquer provedor (Keycloak, Entra ID...). O papel de
cada pessoa vem dos grupos do provedor, pelo `sso.yaml`, negado por padrão. O MFA pode ser o
TOTP do painel ou o do provedor, desde que o token prove. Contas locais continuam valendo, ou
só para admin e TV.

### SSO (OpenID Connect)
- Login único com qualquer provedor OIDC (Keycloak, Entra ID...): authorization code com PKCE
  S256, `state`/`nonce` no servidor, uso único, ligados ao navegador. `id_token` conferido com
  o JWKS, só algoritmos assimétricos. Nenhum token do provedor é guardado.
- `sso.yaml` (`OBSMAP_SSO_MAPPINGS`): grupos do provedor viram papel, grupos de servidores e
  runbooks. Nega por padrão, recalcula a cada login, valida contra o inventário no boot.
- MFA: `OBSMAP_OIDC_MFA=totp` (padrão, TOTP do painel depois do SSO) ou `idp` (confia no MFA
  do provedor se o token provar por `amr`/`acr`).
- `OBSMAP_LOCAL_LOGIN=admin-only`: com SSO, senha só para admin (emergência) e conta tela.
- Tela de login com "Entrar com ...", aba Usuários com as contas SSO marcadas e "Resetar MFA".
- Provedor OIDC falso para testar localmente (`tools/fake_oidc.py`) e `examples/sso.yaml`.
- Dependência nova: PyJWT (com `cryptography`, que já vinha).

## [0.8.0] - 2026-12-10

Saída ao vivo: enquanto o runbook roda por SSH, a saída chega ao painel do nó e ao detalhe
da execução, só para quem pode ver a saída e sem gravar nada além do que já era gravado. O
README ganha o fluxo no Kubernetes, com GIF gravado pelo CI.

### Saída ao vivo das execuções
- Enquanto o runbook roda por SSH, a saída aparece no painel do nó, linha a linha, com o selo
  "ao vivo"; quando termina, fica ali marcada até a próxima execução ou a troca de nó. O
  detalhe da execução também mostra a saída ao vivo e, no fim, o resultado gravado.
- `GET /api/runs/{id}/live` (SSE): só para quem vê a saída completa, sessão e permissão
  conferidas de novo a cada 5 s, mesmo teto de bytes, nada gravado além do que já era. WinRM e
  runbooks de cluster continuam mostrando o resultado no fim.
- O vídeo da demo mostra a saída chegando, e o e2e do CI confere que ela aparece.

### README e vídeos
- Tópico "Também no Kubernetes" no começo do README, com o GIF do fluxo no cluster
  (CrashLoopBackOff, runbook sugerido, rollout restart, volta ao verde).
- O workflow **Vídeo da demo** também gera esse GIF (`obsmap-k8s.gif`), e o GIF principal
  foi regravado com a saída ao vivo.

## [0.7.0] - 2026-12-09

Descobertos, não gerenciados: o admin vê no mapa o que o Prometheus monitora e o inventário
ainda não lista, e gera o trecho de YAML para promover esses alvos. O painel continua sem
escrever o inventário. A parede da TV passa a mostrar o Kubernetes, e o vídeo da demo ganha
um segundo, só do cluster.

### Descobertos, não gerenciados
- Para o admin, uma seção no fim do mapa com os alvos do Prometheus (`up`) que nenhum nó do
  inventário usa: instância, `job`, se está no ar e quantos alertas tem. Só mostra: nada dali
  vira alvo de runbook, "estou vendo" ou manutenção, e os contadores do topo não mudam.
- **Gerar YAML:** marque até 50 alvos e receba o trecho para colar no `inventory.yaml` (regras
  do `import-prometheus`, sem colidir com nomes existentes, só grupos novos, validado junto com
  o inventário atual). O painel nunca escreve o inventário.
- Consulta no máximo por minuto e só quando um admin pede, teto de 500 alvos;
  `OBSMAP_DISCOVERY=false` desliga.
- O Prometheus falso ganhou três alvos fora do inventário de exemplo (`mon-01`, `pg-02`,
  `legado-01`), que agora também aparecem no `import-prometheus` contra ele.

### Parede da TV com Kubernetes
- Os contadores da parede somam nós e workloads (como o topo do mapa). Workload com
  problema vira cartão grande, com `namespace/nome`, há quanto tempo e o motivo; os
  saudáveis viram uma linha de resumo por cluster, que fica vermelha quando há problema ou
  quando o cluster está sem dados do kube-state-metrics. A conta tela vê o mesmo, só leitura.

### Vídeos da demo
- O vídeo principal ganhou a parede da TV (durante a espera do alerta) e os descobertos, não
  gerenciados (com o Gerar YAML).
- Segundo vídeo, do Kubernetes, no mesmo workflow **Vídeo da demo** (`e2e/gravar_k8s.py`,
  artefato `obsmap-k8s-video`): CrashLoopBackOff, parede, runbook sugerido, equivalente em
  kubectl, rollout restart pela API e volta ao verde. Roda no modo local, sem Docker.

## [0.6.0] - 2026-12-08

Kubernetes no mapa e na ação: o cluster aparece a partir do kube-state-metrics que o
Prometheus já coleta, e o fluxo do produto vale para ele também. O alerta dispara, o workload
fica amarelo, o painel sugere o runbook, o rollout restart roda pela API do cluster e o cartão
volta a verde, tudo auditado.

**Atenção, modo local do tutorial:** copie de novo o `examples/obsmap.env.local` para o
`obsmap.env` (ganhou `OBSMAP_CREDENTIALS`, que liga as ações no cluster de exemplo).

### Kubernetes: leitura
- Clusters no inventário (`clusters:`): namespaces em allowlist, cada um ligado a um grupo
  (as permissões dos nós valem para os workloads). Nenhum acesso novo ao cluster: tudo vem do
  kube-state-metrics (e do cAdvisor, se houver) pelo Prometheus que já existe.
- Uma seção por cluster no mapa, com um cartão por Deployment, StatefulSet e DaemonSet:
  réplicas, estado e o motivo (CrashLoopBackOff, ImagePullBackOff, restarts recentes, pod
  Pending). Filtros, contadores e avisos de mudança valem para os workloads também.
- Painel do workload: alertas e cada pod com seus containers (sidecars incluídos): estado,
  último término (ex.: OOMKilled), restarts em 15 min, CPU e memória.
- `check-config` e `check-datasource` mostram os clusters; o Prometheus falso simula um
  (`fake_ctl.py k8s crash loja/checkout`).

### Kubernetes: ações
- Runbooks de cluster (`os: kubernetes`, `operation:`): **rollout restart**, **escalar** (réplicas
  entre o `min` e o `max` do runbook) e **recriar pod**. São chamadas fixas à API do cluster, sem
  `kubectl` nem comando livre, com as regras dos runbooks de servidor: permissão por grupo do
  namespace e por runbook, aprovação de segunda pessoa no risco alto, auditoria e verificação
  até o workload voltar a verde.
- O servidor confere cada alvo: cluster no inventário com `credential`, namespace na allowlist,
  workload na última leitura. Recriar pod confere o dono na própria API e apaga com
  pré-condição de UID.
- Credencial `type: kubernetes` (`server` https, `token_file`, `ca_file`): TLS sempre verificado,
  token relido a cada ação (serve token de curta duração). Tutorial com ServiceAccount e `Role`
  mínimo por namespace.
- No painel do workload: runbook sugerido pelo alerta, formulário com o equivalente em
  `kubectl` antes de rodar, botão **Recriar** em cada pod e execuções recentes.
- Modo local: API Kubernetes falsa em HTTPS (`tools/fake_kube_api.py`, sobe com o
  `fake_sources.py`) e runbooks de exemplo; o fluxo alerta, runbook e verde roda de verdade.
  Quem já tinha `obsmap.env` precisa copiar de novo o `examples/obsmap.env.local` (ganhou
  `OBSMAP_CREDENTIALS`).
- `check-config` mostra a API de cada cluster e avisa de runbook sem cluster onde rodar.

## [0.5.1] - 2026-12-08

### Corrigido
- Imagem: as correções de segurança do Debian (OpenSSL 3.5.10) não entravam na imagem
  publicada, porque a camada do `apt-get upgrade` vinha do cache do build. O scan barrou a
  publicação da 0.5.0 (sem assinatura nem release); agora essa camada é refeita a cada build.

## [0.5.0] - 2026-12-08

Pronto para mostrar com os dados da sua empresa sem pedir nada a ninguém: o piloto roda no
notebook, lê o Prometheus que já existe e monta o inventário a partir dele, inclusive sem
node_exporter. E o repositório fica público, com licença Apache-2.0.

### Piloto
- **Piloto no notebook** (`deploy/piloto`): só leitura, lendo o Prometheus que a empresa já
  tem, em `https://localhost:9443`, sem VM, DNS nem certificado. Testado no CI (job `piloto`).
- `obsmap import-prometheus`: inventário a partir dos alvos do Prometheus (filtro por job,
  grupo por qualquer label, Windows e distro detectados), como o `import-zabbix`.

### Fontes de dados
- Consultas do Prometheus configuráveis por métrica (`OBSMAP_PROMETHEUS_QUERY_UP`, `_CPU`,
  `_MEMORY`, `_DISK`): o mapa funciona **sem node_exporter**, por exemplo com "no ar" vindo do
  blackbox_exporter. `check-datasource` mostra quais consultas são próprias.
- As consultas padrão passam a agregar pelo `OBSMAP_PROMETHEUS_INSTANCE_LABEL` configurado
  (antes, com um label diferente de `instance`, CPU, memória e disco ficavam sem dado).

### Projeto
- Licença **Apache-2.0**, `SECURITY.md` (relato privado de vulnerabilidade) e `CONTRIBUTING.md`.
- Arquivo `NOTICE` (autoria, mantido em redistribuições) e GIF da demo no topo do README.
- README reorganizado: por onde começar, o que o obsmap é e não é, roadmap (Kubernetes).
- `obsmap --version`.

## [0.4.0] - 2026-12-03

Transparência nas execuções: todo mundo vê **o que** vai rodar antes de rodar, e quem
acompanha o nó vê o que rodou, sem expor a saída para quem não pode executar. E um vídeo da
demo gravado sozinho no CI, para mostrar o produto sem montar ambiente.

### Execuções
- O comando exato que vai rodar aparece **antes** de confirmar (no diálogo e, para runbooks com
  parâmetros, ao vivo abaixo do formulário), montado no servidor pela nova
  `POST /api/runs/preview`. Também aparece nos detalhes da execução, mascarado.
- Leitores dos grupos dos alvos passam a acompanhar as execuções (comando, status, quem pediu e
  aprovou), **sem a saída**, que continua só para quem pode executar o runbook.
- Atalho "Logs" (Grafana Explore + Loki) no inventário de exemplo, com receita no tutorial.

### Demo
- Workflow manual **Vídeo da demo**: grava o fluxo real com legendas (`e2e/gravar_demo.py`).

## [0.3.0] - 2026-12-02

Pronto para um piloto numa empresa sem pedir acesso a servidor: o modo **só leitura** desliga
a execução no servidor, `import-zabbix` monta o inventário a partir do Zabbix, e a equipe
ganha coordenação no mapa ("estou vendo" e janela de manutenção) e atalhos para as
ferramentas que já usa.

**Atualização:** o banco ganha duas tabelas ao subir (`acks` e `maintenance`), sem mexer
nos dados. Faça um `obsmap backup` antes, como em toda atualização.

### Piloto
- **Modo só leitura** (`OBSMAP_READ_ONLY=true`): runbooks, credenciais e executores
  SSH/WinRM nem são carregados, e o servidor recusa pedir ou aprovar execução (403,
  inclusive para admin). Selo "só leitura" na interface e registro na auditoria. Guia em
  [docs/producao.md](https://github.com/froizen/obsmap/blob/main/docs/producao.md#piloto-só-leitura).
- `obsmap import-zabbix ARQUIVO`: gera o inventário a partir dos hosts monitorados do Zabbix
  (mesmo token só leitura), com filtro e prefixo de grupo (`--hostgroup`, `--strip-prefix`),
  sistema e ícone pelos templates, endereço da interface principal e `zabbix_host` exato.
  Nenhum nó sai com credencial; o comando só lê o Zabbix e só grava o arquivo, para revisão.
- `credential` passou a ser opcional no inventário: o nó aparece no mapa e não executa.

### Mapa
- **Estou vendo**: operador ou admin avisa que está cuidando do nó; o nome aparece no cartão,
  na colmeia e em destaque na parede da TV. Quem marca de novo assume; some sozinho quando o
  nó volta a ficar ok.
- **Janela de manutenção**: motivo e duração (de 30 min a 3 dias pela interface; a API
  aceita de 5 min a 7 dias). O nó fica azul, sai da contagem de problemas, do "Só problemas"
  e do destaque da parede, e volta sozinho no fim. O painel do nó continua mostrando o que a
  fonte de dados diz. Tudo auditado (`node.ack`, `node.maintenance_started`...), inclusive
  os fins automáticos.
- **Atalhos** no painel do nó (`links:` no inventário): Grafana, Zabbix, wiki ou o que for,
  com a URL montada por nó no servidor (`{name}`, `{group}`, `{labels.<chave>}`), só
  http(s). O botão leva o símbolo da ferramenta (Grafana, Zabbix, Prometheus), na cor do
  painel. A demo traz um atalho para o gráfico do nó no Prometheus.

## [0.2.0] - 2026-12-02

O mapa ficou vivo: mudanças chegam na hora, o que tem problema chama atenção sozinho, e
há três jeitos de olhar a infra (cartões, colmeia e a parede da TV), pensados também para
inventários grandes. Inclui o papel **tela**, para deixar uma TV do NOC logada com segurança.

**Atualização:** o banco é migrado ao subir (a tabela de usuários é recriada). Faça um
`obsmap backup` antes, como em toda atualização.

### Mapa
- Atualização ao vivo por SSE (`/api/stream`): o nó fica vermelho logo depois da consulta à
  fonte de dados, sem esperar o próximo ciclo de polling. Se o stream não passar pelo proxy, o
  painel volta sozinho ao polling.
- Animações: o nó fora do ar pulsa (crítico pulsa mais devagar), o cartão que muda de estado
  pisca e desliza para o começo do grupo, um anel gira em volta do nó enquanto o runbook roda,
  e os contadores do topo reagem à mudança. Tudo desliga com "reduzir movimento" do sistema.
- Avisos em linguagem de operação: "web-02 caiu (fora do ar)", "web-02 voltou a verde".
- Gráfico de CPU dos últimos 15 minutos em cada cartão (Prometheus `query_range`, uma
  consulta por minuto no servidor para todas as abas). Sem histórico (ex.: só Zabbix), o
  cartão continua com a barra.
- Feito para muitas máquinas: filtro "Só problemas", modo compacto e grupos que recolhem.
  Um grupo recolhido mostra um resumo ("1 fora do ar · 15 ok") e só os nós que pedem
  atenção; com mais de 30 nós, todos os grupos começam recolhidos. As escolhas ficam salvas
  no navegador.
- Visão em colmeia (seletor Cards | Colmeia): um hexágono por máquina, agrupado por grupo,
  em posição fixa. A cor ocupa o hexágono inteiro; fora do ar pulsa, runbook em andamento
  aparece listrado. Passar o mouse mostra os detalhes; clicar abre o nó. Filtros apagam os
  hexágonos que não batem, sem tirá-los do lugar.
- Parede do NOC (botão **Parede**, ou `#parede` no endereço): tela cheia para TV, só
  leitura. Os problemas ocupam o dobro e vão para o começo, com "há quanto tempo" e o motivo;
  embaixo, a linha do tempo das mudanças. Com mais de 48 nós, só os problemas viram cartão e
  o resto vira resumo por grupo. Se a conexão parar, um aviso grande cobre a tela e os
  cartões ficam cinza: a TV nunca mostra "tudo verde" com dado velho. Mantém a tela acesa
  e esconde o cursor.
- CPU, memória e disco em todo lugar: barras grandes em cada cartão da parede e uma linha
  curta ("CPU 23% · MEM 41% · DSK 37%") no modo compacto, com o valor alto em amarelo
  (75%) ou vermelho (90%).

### Segurança
- Papel **tela** para a TV do NOC: só vê o mapa dos grupos liberados (execuções, ações,
  auditoria e usuários são recusados pelo servidor), não usa MFA e tem sessão própria e mais
  longa (`OBSMAP_DISPLAY_IDLE_HOURS`, padrão 72 h; `OBSMAP_DISPLAY_SESSION_DAYS`, padrão 30
  dias), revogável pelo admin. Sessão longa e papel precisam combinar. Detalhes em
  [docs/seguranca.md](https://github.com/froizen/obsmap/blob/main/docs/seguranca.md#papel-tela-tv-do-noc).
- O banco é migrado sozinho ao subir (a tabela de usuários é recriada para aceitar o papel
  novo, preservando os dados). Faça um backup antes de atualizar, como sempre.

### Corrigido
- Com Prometheus e Zabbix juntos, CPU, memória e disco agora mostram o maior valor entre as
  fontes (antes: o do Prometheus). A barra não contradiz mais o alerta: disco em 95% no Zabbix
  não aparece como 29%.
- Em telas estreitas, conteúdo largo podia alargar a coluna do mapa em vez de se ajustar.
- Painel do nó: o motivo do estado ("alvo fora do ar") aparecia solto no fim do painel; agora
  fica junto do estado, e as métricas ganharam título.

### Deploy
- Caddy (demo e produção) não comprime mais o stream ao vivo. Quem usa nginx: veja
  [docs/producao.md](https://github.com/froizen/obsmap/blob/main/docs/producao.md#opção-b-systemd-sem-docker).

## [0.1.0] - 2026-11-26

Primeira versão. O fluxo completo funciona: alerta dispara, o nó fica vermelho no mapa, o
operador roda um runbook aprovado e o painel confere sozinho se o nó voltou a verde, tudo
auditado.

### Mapa e observabilidade
- Mapa vivo da infraestrutura por grupo, com ícone por tipo de nó e distro, filtros, busca e
  tema claro/escuro.
- Fontes de dados **Prometheus** (`/api/v1/query` e `/api/v1/alerts`) e **Zabbix** 6.0+ (API
  JSON-RPC, testado no CI com 7.0 e 8.0), sozinhas ou juntas, mescladas por nó.
- `obsmap check-datasource` para diagnosticar a conexão com as fontes.
- O painel se observa: métricas OpenTelemetry no formato Prometheus, traces OTLP, logs JSON
  com `trace_id` e SLOs documentados.

### Runbooks
- Catálogo em YAML com parâmetros tipados (validação e quoting no servidor), SO, nível de
  risco, alvos permitidos, alertas que o runbook resolve e verificação pós-execução.
- Runbook sugerido direto no nó em alerta; depois de rodar, o painel reconsulta a fonte de
  dados até o nó normalizar ("voltou a verde") ou o prazo acabar ("não normalizou").
- Execução por SSH (asyncssh, chave de host TOFU) e WinRM (sempre HTTPS), com limites de
  concorrência, alvos, tempo e tamanho de saída, e cancelamento.
- Risco alto exige aprovação de **outra pessoa**, inclusive para o admin.

### Segurança
- RBAC (leitor, operador, admin) por grupo de servidores e por runbook.
- Sessões no servidor, revogáveis; MFA TOTP para operador e admin; rate limit de login
  persistente por IP e por usuário.
- Usuários criados pela interface recebem **convite de uso único**: a pessoa define a própria
  senha e o MFA, e o admin nunca conhece a senha.
- Auditoria append-only com hash encadeado, segredos mascarados, `obsmap verify-audit` e
  gravação segura com painel e CLI ao mesmo tempo.
- HTTPS obrigatório fora de localhost, cookie `__Host-` (Secure, HttpOnly, SameSite=Strict),
  CSP sem `unsafe-inline` e sem asset externo.
- Revisão de segurança completa antes do lançamento: 9 achados corrigidos, cada um com teste
  de regressão (detalhes em [docs/seguranca.md](https://github.com/froizen/obsmap/blob/main/docs/seguranca.md)).

### Notificações
- Telegram e webhook JSON (com assinatura HMAC opcional) para o que só o obsmap sabe:
  aprovação pendente, runbook que falhou ou não normalizou, e eventos de segurança.
- Link direto `#no=<nó>` para usar nas mensagens do Alertmanager e do Zabbix.
- `obsmap check-notify` para testar os canais.

### Distribuição e qualidade
- Imagem `ghcr.io/froizen/obsmap` (amd64 e arm64), não-root e sem pip, com SBOM e
  proveniência anexadas, scan de vulnerabilidades e publicação só de commit aprovado no CI.
- Deploy de produção com Docker Compose (imagem publicada + Caddy com HTTPS) ou systemd (com
  isolamento), `obsmap backup` com o painel no ar, e guia para quem vai testar.
- Demo reproduzível com Docker Compose (nós com SSH e `node_exporter` reais), opcionalmente
  com um Zabbix completo.
- CI com lint, tipos, testes, `pip-audit`, scan da imagem, demo de ponta a ponta e testes no
  navegador (Playwright) que gravam o vídeo do fluxo.

### Limitações conhecidas
- A interface roda um runbook em um nó por vez (a API já aceita vários).
- O mapa atualiza por polling.
- O encadeamento da auditoria detecta adulteração, mas quem tem escrita no arquivo **e** no
  banco pode reescrever os dois; falta exportar o último elo para fora do servidor.
- Lista completa em [docs/seguranca.md](https://github.com/froizen/obsmap/blob/main/docs/seguranca.md#limitações-conhecidas-para-resolver-depois).

[0.10.0]: https://github.com/froizen/obsmap/releases/tag/v0.10.0
[0.9.0]: https://github.com/froizen/obsmap/releases/tag/v0.9.0
[0.8.0]: https://github.com/froizen/obsmap/releases/tag/v0.8.0
[0.7.0]: https://github.com/froizen/obsmap/releases/tag/v0.7.0
[0.6.0]: https://github.com/froizen/obsmap/releases/tag/v0.6.0
[0.5.1]: https://github.com/froizen/obsmap/releases/tag/v0.5.1
[0.5.0]: https://github.com/froizen/obsmap/releases/tag/v0.5.0
[0.4.0]: https://github.com/froizen/obsmap/releases/tag/v0.4.0
[0.3.0]: https://github.com/froizen/obsmap/releases/tag/v0.3.0
[0.2.0]: https://github.com/froizen/obsmap/releases/tag/v0.2.0
[0.1.0]: https://github.com/froizen/obsmap/releases/tag/v0.1.0
