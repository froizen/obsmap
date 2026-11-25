#!/bin/sh
# Mini gerenciador de serviço da demo (containers não têm systemd).
#   demo-svc start|stop|restart|status node_exporter|zabbix_agent
# Roda como o usuário obsmap: é o que os runbooks da demo chamam via SSH.
set -eu

action="${1:-}"
svc="${2:-}"
case "$svc" in
  node_exporter) cmd="/usr/local/bin/node_exporter --web.listen-address=:9100" ;;
  zabbix_agent) cmd="/usr/sbin/zabbix_agentd -f -c /etc/zabbix/demo-agent.conf" ;;
  *)
    echo "demo-svc: serviço desconhecido: '$svc' (node_exporter ou zabbix_agent)" >&2
    exit 2
    ;;
esac

# pid do processo que o demo-svc iniciou (o agente Zabbix tem o próprio PidFile, à parte)
pidfile="/tmp/demo-$svc.pid"
# saída do processo; o agente Zabbix escreve o log dele em /tmp/zabbix_agentd.log
outfile="/tmp/$svc.log"

running() {
  [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null
}

start() {
  if running; then
    echo "$svc já está rodando (pid $(cat "$pidfile"))"
    return 0
  fi
  # shellcheck disable=SC2086  # $cmd tem binário + argumentos fixos
  nohup $cmd </dev/null >"$outfile" 2>&1 &
  echo $! >"$pidfile"
  sleep 1
  if running; then
    echo "$svc iniciado (pid $(cat "$pidfile"))"
  else
    echo "$svc não subiu; últimas linhas do log:" >&2
    tail -n 20 "$outfile" /tmp/zabbix_agentd.log 2>/dev/null >&2 || true
    return 1
  fi
}

stop() {
  if ! running; then
    echo "$svc não estava rodando"
    rm -f "$pidfile"
    return 0
  fi
  pid="$(cat "$pidfile")"
  kill "$pid"
  i=0
  while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  rm -f "$pidfile"
  echo "$svc parado"
}

case "$action" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status)
    if running; then
      echo "$svc: rodando (pid $(cat "$pidfile"))"
    else
      echo "$svc: parado"
      exit 3
    fi
    ;;
  *)
    echo "uso: demo-svc start|stop|restart|status node_exporter|zabbix_agent" >&2
    exit 2
    ;;
esac
