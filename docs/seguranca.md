# Decisões de segurança

Cada requisito do projeto, onde está implementado e o que ainda é limitação conhecida.

| # | Requisito | Implementação | Testes |
|---|---|---|---|
| 1 | Só alvos do inventário | `Inventory.get` busca por nome exato; a API recebe só nomes; endereço nunca vai ao navegador | `test_catalogs`, `test_manager`, `test_web` |
| 2 | RBAC | Papéis `reader < operator < admin` + permissões por grupo e por ação (`*` = todos). Executar exige papel operador e permissão no grupo **e** na ação | `test_security::test_permissoes`, `test_manager` |
| 3 | HTTPS / cookies | `HTTPSOnlyMiddleware` recusa HTTP fora de loopback; `OBSMAP_PUBLIC_URL` http não-local impede o boot; `serve` recusa escutar na rede sem TLS. Cookie `Secure; HttpOnly; SameSite=Strict`. HSTS em HTTPS. WinRM sempre `https://` | `test_config`, `test_web`, `test_cli` |
| 4 | Sessões no servidor + MFA | Token aleatório no cookie; banco guarda só o SHA-256. Expira por ociosidade e por tempo absoluto. Logout apaga a linha. Desativar usuário ou mudar papel derruba as sessões. TOTP obrigatório para operador/admin; token rotacionado após o MFA. Contas criadas pela interface recebem **convite de uso único** (24 h, só o SHA-256 no banco, token no fragmento `#` da URL): a pessoa define a própria senha e cadastra o MFA pelo link, e sem ele não cadastra MFA só com a senha | `test_security`, `test_web`, `test_invites` |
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

## CSRF

Além do `SameSite=Strict`, toda requisição que altera estado exige o cabeçalho `X-CSRF-Token`
(valor guardado na sessão do servidor, comparado em tempo constante). Se o cabeçalho `Origin`
vier, ele precisa ser a própria origem.

## Limitações conhecidas (para resolver depois)

- **Bootstrap pelo terminal**: contas criadas com `obsmap create-user` (o primeiro admin, por
  exemplo) ainda cadastram o MFA no primeiro login com senha, porque quem roda o comando já
  tem acesso ao servidor. Para tirar essa janela, gere o link com `obsmap invite NOME`. Contas
  criadas pela interface já nascem só com convite.
- **Permissões no Windows**: `chmod 0600` só tem efeito real em POSIX. No Windows quem protege
  é a ACL do diretório de dados. O container (Linux) aplica 0600 de verdade.
- **Cancelamento WinRM**: pywinrm é síncrono. Cancelar marca a execução como cancelada, mas a
  chamada termina sozinha pelo `operation_timeout_sec`.
- **Saída das execuções** fica no banco (`runs.results_json`), visível para quem pode ver a
  execução. Ela não vai para a auditoria.
- **Auditoria e o próprio servidor**: o encadeamento detecta adulteração do arquivo, mas alguém
  com acesso de escrita ao arquivo **e** ao banco pode reescrever os dois. Próximo passo:
  exportar o elo de tempos em tempos para um lugar externo (syslog remoto ou bucket WORM).
- **Rate limit de login**: um atacante pode bloquear o login de um usuário específico errando a
  senha de propósito. O bloqueio dura só a janela (15 min) e fica registrado na auditoria.
