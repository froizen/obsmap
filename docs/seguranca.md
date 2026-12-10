# Decisões de segurança

Cada requisito do projeto, onde está implementado e o que ainda é limitação conhecida.

| # | Requisito | Implementação | Testes |
|---|---|---|---|
| 1 | Só alvos do inventário | `Inventory.get` busca por nome exato; a API recebe só nomes; endereço nunca vai ao navegador | `test_catalogs`, `test_manager`, `test_web` |
| 2 | RBAC | Papéis `reader < operator < admin` + permissões por grupo e por ação (`*` = todos). Executar exige papel operador e permissão no grupo **e** na ação | `test_security::test_permissoes`, `test_manager` |
| 3 | HTTPS / cookies | `HTTPSOnlyMiddleware` recusa HTTP fora de loopback; `OBSMAP_PUBLIC_URL` http não-local impede o boot; `serve` recusa escutar na rede sem TLS. Cookie `Secure; HttpOnly; SameSite=Strict`. HSTS em HTTPS. WinRM sempre `https://` | `test_config`, `test_web`, `test_cli` |
| 4 | Sessões no servidor + MFA | SSO opcional por OpenID Connect ([abaixo](#sso-openid-connect)), com as mesmas sessões no servidor. Token aleatório no cookie; banco guarda só o SHA-256. Expira por ociosidade e por tempo absoluto. Logout apaga a linha. Desativar usuário ou mudar papel derruba as sessões. TOTP obrigatório para operador/admin; token rotacionado após o MFA. Contas criadas pela interface recebem **convite de uso único** (24 h, só o SHA-256 no banco, token no fragmento `#` da URL): a pessoa define a própria senha e cadastra o MFA pelo link, e sem ele não cadastra MFA só com a senha | `test_security`, `test_web`, `test_invites`, `test_sso` |
| 5 | Rate limit persistente | Tabela `login_failures` (SQLite), por usuário e por IP, janela deslizante. Vale também para códigos TOTP | `test_security`, `test_web` |
| 6 | Sem senha de servidor no navegador | Credenciais em `credentials.yaml` no servidor, que aponta para arquivos de chave e de senha. Suporta certificado SSH (curta duração). Senha WinRM é lida na hora e não aparece em `repr` nem em log | `test_catalogs` |
| 7 | Auditoria | JSONL com `prev`/`hash` (SHA-256 do JSON canônico), `fsync` a cada linha, arquivo 0600. Último elo também no banco: detecta truncamento. Mascaramento de segredos (chaves sensíveis + padrões em texto). A saída dos comandos não é gravada, só o hash e o tamanho. Paginação lê de trás para frente em blocos. Vários processos gravando (painel + CLI) não bifurcam a cadeia: trava de arquivo entre processos e releitura do último elo do disco a cada gravação | `test_audit`, `test_cli` |
| 8 | Política de risco no servidor | Parâmetros validados e com quoting no servidor (`shlex.quote` / literal PowerShell). Risco `high` sempre exige aprovação, e quem pediu não pode aprovar. O aprovador precisa ter permissão própria. Na aprovação, as permissões do solicitante são conferidas de novo | `test_manager` |
| 9 | Limites | Concorrência global (semáforo) e por usuário, máximo de alvos, timeout por ação limitado ao máximo, saída limitada (SSH encerra o canal ao estourar) | `test_manager`, `test_ssh` |
| 10 | CSP e cabeçalhos | CSP `'self'` sem `unsafe-inline`; nenhum asset externo; Swagger desligado (carregaria CDN). Frontend monta o DOM só com `textContent`. Cabeçalhos `nosniff`, `DENY`, `no-referrer`, COOP/CORP, Permissions-Policy | `test_web` |
| 11 | Supply chain / container | `requirements*.txt` e imagem base com versões exatas; `pip-audit` no CI; imagem roda como UID 10001, sem pip, com as correções de segurança do Debian aplicadas no build. Scan do grype no CI (job `container`) e na publicação. Imagem publicada no GHCR só a partir de commit que passou no CI, com SBOM (SPDX) e proveniência SLSA anexadas, scan do grype (falha com alta/crítica que já tem correção) e assinatura keyless do cosign (quando o repositório é público: o log do Sigstore é público). Dependabot com espera de 14 dias para versões novas | CI, workflow `Imagem` |
| 12 | Host key TOFU | `validate_host_public_key` roda na troca de chaves, antes da autenticação. Chave diferente da registrada derruba a conexão. `~/.ssh/known_hosts`, `~/.ssh/config`, o agente SSH e o GSSAPI não são usados. Para trocar uma chave legitimamente, um admin a esquece via API (ação auditada) | `test_ssh::test_chave_trocada_recusa_antes_de_autenticar` (servidor asyncssh real; confere que a autenticação nem começou) |

## Runbooks (etapa 3)

- `targets` restringe onde um runbook roda e é conferido **no servidor** (o frontend só esconde
  o que não se aplica). Vale também na aprovação, porque ela refaz a validação completa.
- A sugestão de runbook no nó em alerta é só conveniência de interface: executar continua
  exigindo papel, permissão no grupo e na ação, confirmação e, se for risco alto, aprovação.
- A verificação pós-execução usa a mesma fonte de dados e as mesmas consultas fixas do mapa.
  Ela não aceita PromQL do runbook nem do navegador. O resultado (incluindo "não normalizou")
  é gravado na execução e na auditoria (`run.verified`).
- **Comando visível.** Antes de confirmar, o painel mostra o comando exato que vai rodar,
  pedido a `POST /api/runs/preview`. A prévia passa pelas mesmas validações de `POST /api/runs`
  (alvo no inventário, permissão, parâmetros tipados), mas não cria nada. O navegador nunca
  monta nem envia comando: só o id do runbook, o nome do nó e os parâmetros. O comando fica
  gravado na execução **mascarado** (mesmas regras da auditoria), e é o que a tela mostra.
- **Quem acompanha uma execução.** Vê tudo, inclusive a saída, quem poderia executar aquele
  runbook em todos os alvos, além de quem pediu e dos admins. Leitor dos grupos dos alvos vê
  comando, status, exit code, duração e quem pediu e aprovou, mas **não a saída** (stdout,
  stderr, erro): ela pode ter dado sensível. Os parâmetros também passam pelo mascaramento.

## Fonte de dados (Prometheus)

- O navegador **nunca** envia PromQL. As consultas são constantes no servidor, e o casamento com
  o inventário é feito em Python, sem interpolar label em consulta (sem injeção de PromQL).
- O navegador lê só o cache (`/api/health`): uma aba maliciosa não consegue gerar carga no
  Prometheus.
- O cliente HTTP não segue redirects (o token iria para outro host), limita a resposta a 8 MB e
  usa timeout. Token só é aceito com `https://`, e credenciais na URL são recusadas.
- Erros detalhados (URL, exceção) vão para o log do servidor. O navegador recebe só
  "fonte de dados indisponível".
- Nós sem dado recente viram **sem dados** (cinza), nunca "verde velho".

## Kubernetes

Leitura:

- **A leitura não usa acesso novo ao cluster:** tudo vem do Prometheus (kube-state-metrics e
  cAdvisor). Sem `credential` no cluster, o painel não tem token, então não tem como mudar nada.
- **Allowlist de namespaces no inventário**, cada um ligado a um grupo. A consulta já filtra
  por eles, e o resultado é filtrado de novo em Python: um Prometheus que devolva outro
  namespace não faz ele aparecer.
- **Sem injeção de PromQL:** o seletor do cluster e os nomes de namespace são validados no
  inventário (caracteres seguros) e as consultas são fixas no servidor.
- **RBAC pelo grupo do namespace:** o stream leva só os workloads que o usuário vê. O detalhe
  (`GET /api/k8s/{cluster}/{namespace}/{tipo}/{nome}`) exige leitor ou acima, valida cada parte
  do nome e responde 404 igual para "não existe" e "você não vê".
- **Limites:** 500 workloads por cluster e 50 pods por workload (os com problema primeiro), além
  do teto de 8 MB por resposta do Prometheus.
- Dados velhos viram **sem dados**, como nos nós.

Ações (rollout restart, escalar, recriar pod):

- **Três operações fixas**, cada uma uma chamada conhecida à API. Não existe `kubectl`, `exec`
  nem manifesto vindo do navegador. O runbook declara a operação; o navegador manda só o id do
  workload e os parâmetros tipados (réplicas entre `min` e `max`, nome de pod no formato DNS).
- **O alvo é conferido no servidor a cada pedido** (e de novo na aprovação): cluster no
  inventário e com `credential`, namespace na allowlist, workload na última leitura, permissão
  do usuário no grupo do namespace e no runbook, `targets` do runbook. Namespace fora da lista
  nunca recebe ação, mesmo que a ServiceAccount tenha permissão nele.
- **Recriar pod confere o dono na própria API**, não só no Prometheus (que pode estar velho ou
  receber séries forjadas): pod, ReplicaSet e Deployment. Pod solto, de Job ou de outro
  workload é recusado. O DELETE leva pré-condição de UID: se o pod foi trocado no meio, nada é
  apagado.
- **Credencial só no servidor:** token de ServiceAccount lido do arquivo a cada operação (dá
  para usar token de curta duração e renovar o arquivo), nunca em log, auditoria ou navegador.
  O navegador só sabe se o cluster aceita ações, não qual credencial.
- **TLS sempre verificado** (CA do cluster em `ca_file`, ou as do sistema), sem opção de
  desligar, sem seguir redirect, com timeout. Nome de namespace e de workload é validado antes
  de entrar na URL.
- **RBAC mínimo no cluster:** um `Role` por namespace liberado, com só os verbos das três
  operações (tutorial, parte C). A allowlist do obsmap e o RBAC do Kubernetes são duas barreiras
  independentes.
- **Auditoria e aprovação iguais às dos servidores:** o pedido registra o equivalente em
  `kubectl`; risco alto exige segunda pessoa; a verificação acompanha o workload até voltar a
  verde. O resultado guarda só a mensagem curta da API (sem corpo de resposta).

## Descobertos, não gerenciados

Descobrir serve para **mostrar**. Para **agir**, o alvo continua precisando estar declarado.

- **Só admin** vê a lista (`GET /api/discovered`) e gera o trecho (`POST
  /api/discovered/snippet`). Alvo descoberto não tem grupo, então o RBAC por grupo não daria
  a ninguém além do admin.
- **Nada da lista vira alvo:** o executor, "estou vendo", manutenção e links só conhecem o
  inventário. A lista nunca entra nele.
- **O painel não escreve o inventário.** "Promover" devolve um trecho de YAML para uma pessoa
  revisar, colar e reiniciar. Uma sessão de admin roubada, ou uma série forjada no Prometheus
  (alguém que consiga expor um alvo falso), não amplia a allowlist pelo navegador.
- O trecho só aceita instâncias da **última leitura** dos descobertos (até 50), é gerado no
  servidor com `yaml.safe_dump` e validado junto com o inventário atual antes de sair: rótulo
  malicioso não injeta YAML nem quebra o arquivo.
- Rótulos do Prometheus são texto não confiável: instância acima de 200 caracteres é ignorada,
  `job` é cortado, e tudo é exibido como texto. Erro do Prometheus vai para o log; o navegador
  recebe "Prometheus indisponível".
- **Custo limitado:** consulta só quando um admin pede, no máximo a cada 60 s (também depois
  de erro), teto de 500 alvos. `OBSMAP_DISCOVERY=false` desliga.

## Fonte de dados (Zabbix)

- Token de API no cabeçalho `Authorization: Bearer`, nunca no corpo nem na URL. É obrigatório,
  lido de arquivo e só enviado por https (http apenas para um Zabbix em localhost, para
  desenvolvimento). Recomenda-se um usuário Zabbix **só leitura**, restrito aos hosts do mapa.
- Só três métodos de leitura (`host.get`, `item.get`, `trigger.get`), com parâmetros fixos no
  servidor. O inventário entra apenas como **valor** de filtro (nomes de host), nunca como
  método ou expressão.
- Mesmo cliente HTTP do Prometheus: sem redirect, resposta limitada a 8 MB e timeout. Erros da
  API (que podem conter detalhes do Zabbix) vão só para o log do servidor.
- Host desabilitado, inexistente ou com valores de item velhos (mais de 15 min) vira **sem
  dados**, não verde.
- `apiinfo.version` (só no `check-datasource`) é chamado **sem** o token, como a API exige.
- Com Prometheus e Zabbix juntos, o `up` usa o pior caso: basta uma fonte dizer que o nó caiu
  para ele ficar vermelho. Uma fonte fora do ar vira erro parcial e não apaga a outra.

## Demo (docker compose)

- Mesmo na demo, o painel só é acessado por HTTPS (Caddy com CA interna). Ele não publica
  porta, e `OBSMAP_FORWARDED_ALLOW_IPS` aceita só o IP fixo do Caddy: outro container da rede não
  consegue fingir que a requisição veio por https.
- Portas publicadas só em `127.0.0.1`. Containers com `read_only`, `no-new-privileges` e
  `cap_drop: ALL` (o Caddy recebe de volta só `NET_BIND_SERVICE`).
- A porta de métricas do painel (9464) fica só na rede interna.
- Nós da demo: sshd só com chave, só o usuário `obsmap`, sem senha válida, sem root e sem
  encaminhamentos. As capabilities ficam no mínimo do sshd (`NET_BIND_SERVICE`, `SETUID`,
  `SETGID`, `SYS_CHROOT`, `CHOWN`). As chaves são geradas no primeiro `up` em volumes, com a
  chave privada do painel em modo 0600 e dona do UID do painel. Elas nunca entram no
  repositório. As chaves de host são fixas por nó, então recriar um container não quebra o TOFU.
- Demo com Zabbix (`docker-compose.zabbix.yml`): o painel fala com a API por HTTPS, validando o
  certificado contra uma CA da demo cuja chave é descartada logo após assinar. O token é de um
  usuário só leitura, restrito ao grupo de hosts da demo, gravado em 0600 com dono do UID do
  painel. A senha padrão do `Admin` é trocada no primeiro `up` e fica num volume que só o
  `zabbix-setup` monta. O Postgres fica numa rede `internal` só do Zabbix.

## Notificações

- Só avisam, nunca agem: não existe "aprovar pelo chat". Aprovar continua exigindo sessão e MFA
  no painel; um botão no Telegram daria a quem pegasse o celular (ou o bot) o poder de aprovar
  comandos em servidores.
- O texto nasce do registro de auditoria, que já passou pelo mascaramento, e não leva comando,
  parâmetros nem saída. O link aponta para o painel, que exige login.
- Token do bot e URL do webhook ficam em arquivos e só trafegam por https (http só para
  localhost). Erros de rede são registrados só pelo tipo: a mensagem do httpx inclui a URL,
  que no Telegram contém o token.
- Webhook com segredo opcional: assinatura HMAC-SHA256 de `timestamp.corpo`.
- Envio em segundo plano com fila limitada, timeout e até 3 tentativas: um canal fora do ar
  não atrasa execução nem login. Sem redirecionamento HTTP (não levaria o token a outro host).
- Avisos repetidos (o mesmo login bloqueado, a mesma chave recusada) são agrupados por 15 min.

## SSO (OpenID Connect)

- **Fluxo.** Authorization code com PKCE S256. `state`, `nonce` e o verificador do PKCE ficam
  no banco (só o hash do `state`), valem 10 minutos e uma vez só. A tentativa é ligada ao
  navegador que a começou por um cookie próprio (`__Host-obsmap_sso`, `SameSite=Lax` porque o
  retorno vem do site do provedor): um link de retorno que o atacante começou não loga a
  vítima na conta dele (login CSRF). O cookie de sessão continua `Strict`; o retorno devolve
  uma página que leva ao painel, para o cookie `Strict` valer na navegação seguinte.
- **Token.** Só o servidor fala com o provedor (sem seguir redirecionamento, TLS verificado,
  http só em localhost). Configuração pelo discovery, com o `issuer` igual ao configurado.
  `id_token` conferido com as chaves do JWKS, **só algoritmos assimétricos** (nada de `none`
  nem HS256 com o segredo do cliente), `iss`, `aud` (e `azp` com vários públicos), `exp`/`iat`
  com 60 s de folga e o `nonce`. O userinfo só completa claims se o `sub` for o mesmo. Nenhum
  token do provedor é guardado nem vai para a auditoria.
- **Identidade.** A conta do painel é ligada a `issuer + sub`, nunca ao nome. Se o nome já
  existe numa conta local, o login é recusado (seria tomar a conta de alguém). A conta do SSO
  não tem senha utilizável e não entra pelo formulário de senha.
- **Autorização.** Nega por padrão: sem grupo no `sso.yaml`, não entra, e quem já tinha conta
  tem as sessões derrubadas. Com vários grupos, vale o maior papel e a união das permissões.
  Tudo é recalculado a cada login; mudou o papel, as sessões antigas caem. Papel e permissões
  não são editáveis na interface (viriam desfeitos no próximo login). A conta tela (TV) não
  entra por SSO.
- **MFA.** `totp` (padrão): operador e admin confirmam o TOTP do painel depois do SSO. `idp`:
  o token precisa provar o segundo fator (`amr` ou `acr` da lista); sem prova, recusa.
- **Senha só para emergência.** `OBSMAP_LOCAL_LOGIN=admin-only` deixa o login com senha só
  para admin e conta tela; a resposta para as outras contas é a mesma de senha errada.
- **Rate limit e auditoria.** Cada retorno recusado conta no rate limit persistente, por IP.
  Auditoria: `auth.login` com `method: oidc`, `iss` e `sub`; `auth.sso_ok` quando ainda falta
  o TOTP; `auth.sso_denied` com o motivo; `admin.sso_mfa_reset`.

## Papel tela (TV do NOC)

Uma TV na sala de operação precisa ficar logada por dias, sem ninguém digitando senha e
código de MFA toda manhã. Em vez de afrouxar a sessão de todo mundo, existe um papel próprio:

- **Só o mapa.** A tela está abaixo do leitor: toda rota que exige leitor (execuções,
  ações, auditoria, usuários) já a recusa. Só quatro rotas a aceitam, de forma explícita:
  inventário, saúde, histórico de CPU e o stream. O inventário não leva nem a informação de
  "tem credencial", e o stream não avisa mudança de execução.
- **Nunca executa.** O papel não tem nível para executar, e o banco não guarda permissão de
  ação para ele, venha a mudança da interface, da API ou do terminal.
- **Sem MFA, com sessão própria.** A sessão da tela é marcada no banco e tem validade própria:
  `OBSMAP_DISPLAY_IDLE_HOURS` (padrão 72 h parada, cobre a TV desligada no fim de semana) e
  `OBSMAP_DISPLAY_SESSION_DAYS` (padrão 30 dias de idade máxima, depois exige login de novo).
  O cookie ganha `Max-Age` para sobreviver a reinício do navegador da TV; quem decide a
  validade continua sendo o servidor.
- **Sessão e papel precisam combinar.** Uma sessão longa só vale para conta tela, e a conta
  tela só usa sessão longa. Trocar o papel já derruba as sessões; esta regra é uma segunda
  barreira contra um bug futuro que esqueça disso.
- **Revogável.** O admin derruba a sessão da TV na aba Usuários ("Revogar sessões"), como
  qualquer outra.

O risco que sobra: quem pegar o cookie da TV vê o mapa dos grupos liberados para ela, por até
30 dias, ou até a revogação. Por isso a conta tela deve ter só os grupos que a TV precisa mostrar.

## Atualização ao vivo (SSE)

O mapa recebe a saúde por `GET /api/stream` (Server-Sent Events) em vez de perguntar a cada
poucos segundos. Uma conexão aberta por muito tempo pede cuidados próprios:

- A sessão é conferida de novo antes de cada evento e a cada batimento (15 s). Logout,
  revogação pelo admin, conta desativada ou sessão expirada encerram o stream com
  `event: expired`, sem esperar a próxima requisição. Cada batimento renova a ociosidade da
  sessão, como o polling fazia: uma aba aberta continua logada até o limite absoluto.
- Cada stream vive no máximo 10 minutos e o navegador reconecta sozinho, passando de novo
  por autenticação, MFA e permissões.
- O stream só leva a saúde dos grupos que a pessoa pode ver (a mesma regra de `/api/health`)
  e um aviso "execuções mudaram", sem conteúdo: a lista vem de `/api/runs`, que aplica a regra
  de visibilidade num lugar só.
- Limite de 5 streams por usuário e 200 no total (429 acima disso; a interface volta ao
  polling). O desligamento do servidor espera no máximo 5 s pelos streams abertos.
- Proxies: o Caddy não comprime `text/event-stream` (configurado nos dois `Caddyfile`), e a
  resposta leva `X-Accel-Buffering: no` para o nginx não acumular os eventos.

O histórico de CPU dos cartões (`GET /api/history`) segue as mesmas regras das outras
consultas ao Prometheus: PromQL fixo no servidor (o navegador não manda consulta), casamento
com o inventário em Python, resposta limitada, e só os nós dos grupos visíveis. O servidor
consulta no máximo uma vez por minuto, quantas abas estiverem abertas, inclusive quando a
fonte está fora (não martela um Prometheus com problema).

## Saída ao vivo das execuções

Enquanto um runbook roda por SSH, a saída chega ao painel do nó e ao detalhe da execução por
`GET /api/runs/{id}/live` (SSE), em pedaços. Os cuidados:

- **Quem vê:** só quem já vê a saída completa da execução (`output_visible`: admin, quem
  pediu e quem pode executar aquele runbook em todos os alvos). Leitor recebe 403, como na
  saída gravada. A sessão e essa permissão são conferidas de novo a cada 5 s: revogar a sessão
  ou tirar a permissão no meio encerra o stream sem mandar mais nada.
- **Nada novo é gravado:** a saída ao vivo fica só em memória, por execução, alvo e stream, e
  é descartada quando a execução termina. O resultado vai para o banco como antes, e a
  auditoria continua sem a saída (só tamanho e hash).
- **Mesmo teto:** só passa para o buffer o que coube no limite de bytes da execução
  (`OBSMAP_MAX_OUTPUT_BYTES`); o excedente interrompe a execução, como antes.
- **Limites:** o stream entra no mesmo limite de 5 conexões por usuário e 200 no total; os
  pedaços são juntados a cada 0,3 s (no máximo uns 3 eventos por segundo).
- **Executor sem mudança de interface:** o gerenciador entrega o destino da saída por uma
  variável de contexto que vale só dentro da tarefa daquele alvo; executor sem suporte (WinRM,
  que só devolve a saída no fim, e os runbooks de cluster, que não têm saída de comando)
  simplesmente não manda nada ao vivo.

## Modo só leitura

`OBSMAP_READ_ONLY=true` é para o piloto numa empresa: o argumento para aprovar o teste é que
o painel **não consegue** executar nada, não que a opção está escondida.

- Na subida, catálogo de runbooks e credenciais não são lidos, e o gerenciador de execução é
  montado sem executores (sem SSH, sem WinRM).
- `submit` e `approve` recusam com 403 antes de qualquer validação, para qualquer papel.
  Pedidos pendentes de antes da troca de modo não podem ser aprovados; ainda podem ser
  recusados ou cancelados.
- O modo vai na auditoria (`app.started`), no log de início e em `/api/auth/me` (selo na
  interface).

## Estou vendo e manutenção

Marcações de coordenação da equipe sobre um nó (`POST`/`DELETE /api/nodes/{nó}/ack` e
`/api/nodes/{nó}/maintenance`). Não mudam o que a fonte de dados diz: o status real continua
indo para a interface, e a verificação pós-runbook ignora as marcações.

- Só operador e admin, e só nos nós dos grupos que a pessoa enxerga. Nó de outro grupo,
  inexistente ou um IP no lugar do nome dá 404 (não revela se existe). Leitor e tela: 403.
- Toda marcação e todo fim, manual ou automático, vai para a auditoria (`node.ack`,
  `node.ack_released`, `node.maintenance_started`, `node.maintenance_ended`).
- **Manutenção esconde problema**, por isso tem freio: motivo obrigatório, duração de 5 min a
  7 dias, sem "para sempre", e o fim é automático (auditado com `auto: true`). Mesmo em
  manutenção, o painel do nó mostra o que a fonte de dados diz ("fonte de dados: fora do ar").
- "Estou vendo" some sozinho quando o nó volta a ficar ok, mas só com dado fresco da fonte:
  com a fonte fora, nada é concluído.
- Texto livre (motivo, observação): no máximo 200 caracteres, quebras de linha removidas, e a
  interface sempre insere como texto (nunca HTML).

## Atalhos para outras ferramentas

`links:` no inventário vira botões no painel do nó. A URL é montada no servidor: só
`http(s)://`, só os placeholders `{name}`, `{group}` e `{labels.<chave>}` (endereço e
credencial do nó nunca entram), valores codificados. O link abre em outra aba com
`rel="noopener noreferrer"`.

## CSRF

Além do `SameSite=Strict`, toda requisição que altera estado exige o cabeçalho `X-CSRF-Token`
(valor guardado na sessão do servidor, comparado em tempo constante). Se o cabeçalho `Origin`
vier, ele precisa ser a própria origem.

## Revisão de segurança (novembro de 2026)

Revisão do código inteiro com olhar de atacante, depois das etapas 1 a 3, dos convites, do
Zabbix, das notificações e da publicação da imagem. Cada achado foi corrigido e ganhou um teste
de regressão em `tests/test_revisao_seguranca.py`.

| # | Gravidade | Achado | Correção |
|---|---|---|---|
| 1 | Alta (latente) | O workflow `Imagem` usava `workflow_run` filtrando por `branches: [main]`, que olha só o **nome** da branch: um PR de fork com uma branch chamada `main` dispararia a publicação, com permissão de escrita no registry, usando o código do atacante. Não explorável com o repositório privado | Publica só se o CI veio de um `push` **neste** repositório (`workflow_run.event` e `head_repository`) |
| 2 | Média | "Resetar acesso" zerava o MFA e as sessões, mas a senha antiga continuava valendo. Leitor não usa MFA: com a senha vazada, continuava entrando | O reset (interface e `obsmap invite`) troca a senha por uma aleatória; a nova vem só pelo convite |
| 3 | Média | Placeholder dentro de aspas no catálogo (`echo "{x}"`) anula o quoting do servidor: em aspas duplas o shell ainda expande `$(...)` vindo do parâmetro | O catálogo recusa, ao carregar, placeholder dentro de aspas (simples, duplas, crase; aspas tipográficas no PowerShell) |
| 4 | Média | Cada tentativa num IP já bloqueado gravava uma linha de auditoria: sem login, dava para encher o disco | No máximo uma linha por minuto por IP, com a contagem das tentativas suprimidas |
| 5 | Baixa | O aviso de "login bloqueado" era agrupado por usuário: trocando o nome a cada tentativa, dava para inundar o Telegram da equipe | Agrupado por IP, e teto geral de 20 avisos por minuto (excedente contado em `obsmap_notifications_total{result="dropped"}`) |
| 6 | Baixa | Cookie de sessão sem o prefixo `__Host-` | `__Host-obsmap_session`: o navegador só aceita com `Secure`, `Path=/` e sem `Domain`, então um subdomínio não planta sessão |
| 7 | Baixa | Pasta de dados criada com 0755 (os arquivos dentro já eram 0600) | Criada com 0700. Pasta que já existe não é alterada (pode ser um volume compartilhado) |
| 8 | Baixa | Erro ao ler a chave SSH ou a senha WinRM mostrava ao operador o caminho do arquivo no servidor | Mensagem genérica na tela; o detalhe fica só no log do servidor |
| 9 | Baixa | Cursor de paginação da auditoria no meio de uma linha dava erro 500 (só admin) | Erro 400 com mensagem clara |

Conferido e sem problema: CSRF (origem + token em tempo constante), sessões (só o hash no banco,
token novo após o MFA, expiração ociosa e absoluta), Argon2id com hash fictício contra
enumeração de usuários, TOTP sem reuso de código, RBAC em todas as rotas e na visibilidade das
execuções, TOFU antes da autenticação, SSH sem agente/known_hosts/config do usuário, convites
(hash, uso atômico, expiração), frontend sem `innerHTML` e com CSP estrita, e arquivos de dados
com 0600 desde a criação.

## Limitações conhecidas (para resolver depois)

- **SSO, sessões abertas**: desativar a pessoa no provedor não derruba a sessão já aberta no
  painel; ela vale até expirar (30 min parada, 12 h no máximo) ou até o próximo login, que
  confere os grupos de novo. Para cortar na hora, desative a conta na aba Usuários. O logout
  é só do painel (a sessão no provedor continua).
- **SSO, nome de usuário**: o nome no painel é fixado no primeiro login. Se mudar no provedor,
  a conta (ligada ao `sub`) continua com o nome antigo.
- **SSO, autenticação do cliente**: só `client_secret_basic` (segredo em arquivo). Ainda não
  há `private_key_jwt` nem logout pelo provedor (back-channel).
- **Bootstrap pelo terminal**: contas criadas com `obsmap create-user` (o primeiro admin, por
  exemplo) ainda cadastram o MFA no primeiro login com senha, porque quem roda o comando já
  tem acesso ao servidor. Para tirar essa janela, gere o link com `obsmap invite NOME`. Contas
  criadas pela interface já nascem só com convite.
- **Permissões no Windows**: `chmod 0600` só tem efeito real em POSIX. No Windows quem protege
  é a ACL do diretório de dados. O container (Linux) aplica 0600 de verdade.
- **Cancelamento WinRM**: pywinrm é síncrono e roda numa thread. Cancelar (ou estourar o
  prazo ou o limite de saída) é percebido no próximo ciclo de leitura, em até 5 s; só então o
  comando recebe o sinal de encerrar e o shell é fechado. Se a rede cair nesse meio tempo, o
  Windows descarta o shell sozinho quando ele fica ocioso.
- **Saída das execuções** fica no banco (`runs.results_json`), visível para quem pode ver a
  execução. Ela não vai para a auditoria.
- **Auditoria e o próprio servidor**: o encadeamento detecta adulteração do arquivo, mas alguém
  com acesso de escrita ao arquivo **e** ao banco pode reescrever os dois. Próximo passo:
  exportar o elo de tempos em tempos para um lugar externo (syslog remoto ou bucket WORM).
- **Rate limit de login**: um atacante pode bloquear o login de um usuário específico errando a
  senha de propósito. O bloqueio dura só a janela (15 min) e fica registrado na auditoria.
- **Listagem de execuções**: o filtro de visibilidade roda no Python, página a página. Para quem
  não enxerga nenhuma execução, a listagem percorre o histórico inteiro; com histórico muito
  grande, vale mover o filtro para o SQL.
- **WinRM com CredSSP**: o transporte `credssp` entrega a credencial completa ao servidor de
  destino (se ele estiver comprometido, ela pode ser reutilizada). Prefira `kerberos` ou `ntlm`
  sobre HTTPS.
