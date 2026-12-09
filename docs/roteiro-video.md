# Roteiro do vídeo (2 minutos)

Objetivo: mostrar o fluxo inteiro, **alerta → nó vermelho → runbook → nó verde**, e deixar
claro por que dá para confiar no painel (permissão, aprovação, auditoria). Tudo roda na
[demo com Docker Compose](tutorial.md#b-demo-com-docker-compose), com SSH e métricas reais.

## Gravação automática (CI)

Sem gravar nada à mão: no GitHub, **Actions → Vídeo da demo → Run workflow** (escolha o tema).
O workflow sobe a demo Docker, roda [`e2e/gravar_demo.py`](../e2e/gravar_demo.py) e publica o
artefato **obsmap-demo-video** (`.mp4` em 1440×900, uns 3 minutos, e um `.gif` curto para o README; guardado por 7 dias).
No mesmo disparo, um segundo job grava o vídeo do **Kubernetes** (artefato **obsmap-k8s-video**, veja abaixo).

- O fluxo é real: o coletor do web-02 é parado no container, o runbook roda por SSH e o verde
  vem do Prometheus. A espera do alerta aparece em tempo real, com legenda.
- Cenas: mapa e colmeia, incidente, "Estou vendo", a parede da TV durante a espera do alerta,
  alerta com runbook sugerido, confirmação, execução e verificação, pedido de risco alto de um
  operador rejeitado pelo admin, auditoria e, no fim, os descobertos, não gerenciados (na demo,
  o próprio painel e o Prometheus, que o Prometheus coleta e o inventário não lista).
- Cada passo tem legenda na tela (vídeo para assistir sem som) e um cursor desenhado, porque a
  gravação do navegador não mostra o cursor de verdade.
- Login e cadastro do MFA acontecem fora da gravação: o segredo TOTP não aparece no vídeo.
- Para narrar, grave a voz por cima do `.mp4`. Para a versão curta, corte as cenas no editor.

Para gravar contra a demo local, com as mesmas variáveis dos testes e2e:
`cd e2e && OBSMAP_E2E_URL=https://localhost:8443 OBSMAP_E2E_USER=... OBSMAP_E2E_PASSWORD=... python gravar_demo.py`
(o usuário precisa ser um admin ainda sem MFA, como nos testes).

### Vídeo do Kubernetes

Uns 1,5 minuto, gravado por [`e2e/gravar_k8s.py`](../e2e/gravar_k8s.py) contra o
[modo local do tutorial](tutorial.md), sem Docker: fontes falsas (Prometheus com
kube-state-metrics e API Kubernetes em HTTPS) e `obsmap serve`.

- Cenas: o cluster no mapa, um container do `checkout` em CrashLoopBackOff (cartão amarelo), a
  parede com o workload em destaque e o resumo do cluster, pods do workload, runbook sugerido
  pelo alerta, confirmação com o equivalente em kubectl, rollout restart pela API, volta ao
  verde verificada e auditoria.
- A falha é provocada no Prometheus falso; o rollout restart vai de verdade, por HTTPS e com
  token, à API falsa, e o verde vem da saúde lida de novo.

Para gravar na sua máquina, com as fontes falsas e o painel do modo local no ar e um admin
ainda sem MFA: `cd e2e && OBSMAP_E2E_URL=http://localhost:8000 OBSMAP_E2E_USER=... OBSMAP_E2E_PASSWORD=... python gravar_k8s.py`
(o Playwright precisa do ffmpeg dele: `python -m playwright install ffmpeg`).

## Antes de gravar à mão

1. Suba a demo do zero e crie as contas:

   ```bash
   cd deploy/demo
   docker compose down -v && docker compose up -d --build
   docker compose exec -it painel obsmap create-user admin --role admin    --groups '*' --actions '*'
   docker compose exec -it painel obsmap create-user bruno --role operator --groups web --actions '*'
   ```

2. Entre como **admin** em https://localhost:8443 e cadastre o MFA. Numa **janela anônima**,
   entre como **bruno** e cadastre o MFA dele.
3. Rode **Status do node_exporter** uma vez em cada nó, fora da gravação. Assim as chaves de
   host já ficam registradas (TOFU) e a primeira execução no vídeo não tem atraso.
4. Tela: navegador em 1440×900 (ou 1920×1080 com zoom de 125%), tema escuro, sem favoritos nem
   abas extras. Deixe um terminal pequeno no canto para o comando que provoca a falha.
5. Confira que os três nós estão verdes e que a lista de execuções está limpa o suficiente.

Tempos da demo, para não ficar esperando em silêncio: o Prometheus coleta a cada 5 s e o painel
atualiza a cada 5 s. O nó fica vermelho de 5 a 10 s depois da falha, e o alerta `InstanceDown`
dispara depois de 15 s com `up=0` (cerca de 20 a 25 s ao todo). A verificação depois do
runbook costuma levar de 10 a 15 s.

## Cenas

| Tempo | Tela | Narração (sugestão) |
|---|---|---|
| 0:00–0:12 | Mapa com tudo verde. Passe o mouse pelos cartões (ícones de tipo e distro). | "Esse é o obsmap, um mapa da infraestrutura com saúde em tempo real vinda do Prometheus. Cada cartão é um servidor do inventário." |
| 0:12–0:20 | Terminal: `docker compose exec -u obsmap web-02 demo-svc stop node_exporter` | "Vou simular um incidente: o coletor de métricas do web-02 caiu." |
| 0:20–0:35 | Mapa: web-02 fica **vermelho**, aparece o aviso "ok → fora do ar". Clique no nó. | "Em poucos segundos o nó fica vermelho. O painel mostra o motivo, `up=0`, e as métricas somem." |
| 0:35–0:50 | O alerta **InstanceDown** aparece no painel do nó, com o bloco **Runbooks sugeridos**. | "O Prometheus disparou o alerta InstanceDown. O catálogo diz quais runbooks resolvem esse alerta, então o painel já sugere o certo." |
| 0:50–1:05 | Clique em **Executar** em *Reiniciar node_exporter*. Mostre o diálogo: risco, verificação. Marque *Entendo o impacto* e confirme. | "Antes de rodar, o painel mostra o risco e o que vai ser verificado. Quem valida permissão, grupo e risco é o servidor, não o navegador. O navegador só manda o nome do nó." |
| 1:05–1:25 | *Execuções recentes neste nó*: **executando → verificando**. Depois, web-02 volta a **verde** e aparece o selo **voltou a verde**. | "O comando rodou por SSH, com a chave de host conferida. Agora o painel reconsulta o Prometheus até o nó normalizar... e voltou a verde. Se não voltasse, ele diria que não normalizou, em vez de fingir que resolveu." |
| 1:25–1:45 | Janela anônima como **bruno**: peça *Parar node_exporter* (risco alto). Volte ao admin, aba **Execuções**: **aguardando aprovação**, aprovar. | "Runbook de risco alto exige uma segunda pessoa. O bruno pede, e só outro usuário aprova. Nem o admin aprova o próprio pedido." |
| 1:45–2:00 | Aba **Auditoria** com `run.requested`, `run.approved`, `run.verified`. Opcional: terminal com `obsmap verify-audit` → íntegra. | "E tudo fica na auditoria, encadeada por hash: se alguém editar uma linha, o `verify-audit` detecta. Código, decisões de segurança e a demo estão no repositório." |

Na cena de 1:25, o pedido do bruno derruba o web-02 de novo depois de aprovado. Se sobrar
tempo, deixe o nó ficar vermelho e corte; se não, termine antes da aprovação e vá direto para
a auditoria.

## Dicas de gravação

- Grave em takes curtos (uma linha da tabela por take) e junte na edição. A espera do alerta
  (0:20–0:35) pode ser acelerada em 2x.
- Fale pouco. A tela já mostra o fluxo; a narração serve para dizer **por que** cada coisa
  está ali.
- Não mostre o arquivo `credentials.demo.yaml` nem os volumes de chave. Mesmo sendo da demo,
  é bom hábito não mostrar credencial em vídeo.
- Legendas ajudam muito em vídeo de apresentação, porque muita gente assiste sem som.
- Se algo falhar ao vivo, `docker compose exec -u obsmap web-02 demo-svc restart node_exporter`
  devolve o nó ao normal.

## Versão curta (30 s, para LinkedIn)

1. Mapa verde (3 s).
2. Comando de falha e nó vermelho (7 s, acelerado).
3. Runbook sugerido, confirmar (8 s).
4. Verificando e voltou a verde (8 s).
5. Auditoria (4 s), com o texto "RBAC, MFA, aprovação em duas pessoas e auditoria com hash".
