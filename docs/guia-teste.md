# Guia para quem vai testar o obsmap

Obrigado por testar! O obsmap é um painel que mostra a sua infraestrutura num mapa, com a saúde
vinda do Prometheus e/ou do Zabbix, e deixa rodar **runbooks aprovados** direto no servidor em
alerta: com permissão por grupo, MFA, aprovação de uma segunda pessoa e auditoria.

O que mais ajuda é a sua opinião sincera de quem opera infraestrutura no dia a dia: o que
serviria, o que atrapalha e o que falta.

## Escolha um caminho

| Caminho | Tempo | O que precisa |
|---|---|---|
| **1. Demo** (recomendado para começar) | 15 a 20 min | Docker com Compose |
| **2. Na sua infra, só observando** | 30 a 60 min | Docker, acesso de leitura ao seu Prometheus ou Zabbix |

Não precisa fazer os dois. Se fizer só a demo, já ajuda muito.

### Caminho 1: demo

Siga a [parte B do tutorial](tutorial.md#b-demo-com-docker-compose). Ela sobe servidores de
mentira (com SSH e métricas de verdade) e o roteiro "derrubar e recuperar um nó".

### Caminho 2: na sua infra, com segurança

Comece **só observando**, sem dar ao painel acesso de execução aos servidores:

1. Siga a [opção A do guia de produção](producao.md#opção-a-docker-compose-recomendado) num
   servidor de testes. Pode usar `tls internal` no `Caddyfile` se não tiver um domínio público.
2. No inventário, liste alguns servidores de **teste ou homologação** e ligue ao seu Prometheus
   (`labels.instance`) ou Zabbix (`labels.zabbix_host`). No Zabbix, use um token de um usuário
   **só leitura** (tutorial, parte C).
3. Deixe o `credentials.yaml` vazio no começo: o mapa funciona sem credencial.
4. Se quiser testar execução, use só runbooks inofensivos (`uptime`, `df -h`), num servidor de
   teste, com um usuário de serviço sem privilégios.

**Não** use servidores de produção nem credenciais com privilégio no teste.

## O que experimentar

- [ ] O mapa: dá para entender a situação da infra num relance? Ícones, cores, filtros, busca.
- [ ] Um nó com problema (na demo, o roteiro; na sua infra, um alerta real ou de teste): o
      runbook sugerido aparece no lugar certo?
- [ ] Rodar um runbook e ver o "voltou a verde" (ou o "não normalizou").
- [ ] Criar um segundo usuário pelo convite e pedir um runbook de risco alto: a aprovação em
      duas pessoas faz sentido no seu dia a dia?
- [ ] A aba Auditoria: ela responderia "quem fez o quê, quando" numa investigação?
- [ ] As visões do mapa: **Cards**, **Colmeia** e **Parede** (a da TV). Qual você usaria no
      dia a dia? E numa TV da sala de operação?
- [ ] Opcional: notificação no Telegram (tutorial, parte C, seção Notificações).

## O que responder

Pode ser curto; tópicos estão ótimos.

1. **Instalação**: travou em algum passo? Qual, e o que aconteceu?
2. **Primeira impressão do mapa**: o que você entendeu em 10 segundos? O que ficou confuso?
3. **Runbooks**: você usaria para quê na sua equipe? O que impediria de usar?
4. **Segurança e controle**: as permissões, a aprovação e o MFA atrapalham, ajudam ou faltam
   coisas? Sua equipe (ou a segurança da sua empresa) aceitaria algo assim?
5. **O que falta** para você usar de verdade? (ex.: outra fonte de dados, rodar em vários nós de
   uma vez, integração com algum sistema)
6. **De 0 a 10**, quanto você recomendaria para um colega de infra? Por quê?
7. Qualquer outra coisa, inclusive bugs (o que fez, o que esperava, o que aconteceu).

Mande as respostas para quem te enviou este guia.

**Privacidade**: não precisa mandar nomes de servidores, IPs nem prints com dados da sua
empresa. Se mandar print, tampe o que for interno.
