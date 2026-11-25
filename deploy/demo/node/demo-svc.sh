#!/bin/sh
# Mini gerenciador de serviço da demo (containers não têm systemd).
#   demo-svc start|stop|restart|status node_exporter
# Roda como o usuário obsmap: é o que os runbooks da demo chamam via SSH.
set -eu

action="${1:-}"
svc="${2:-}"
if [ "$svc" != "node_exporter" ]; then
  echo "demo-svc: serviço desconhecido: '$svc' (só node_exporter)" >&2
  exit 2
fi

pidfile=/tmp/node_exporter.pid
logfile=/tmp/node_exporter.log

running() {
  [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null
}

start() {
  if running; then
    echo "node_exporter já está rodando (pid $(cat "$pidfile"))"
    return 0
  fi
  nohup /usr/local/bin/node_exporter --web.listen-address=:9100 </dev/null >"$logfile" 2>&1 &
  echo $! >"$pidfile"
  sleep 1
  if running; then
    echo "node_exporter iniciado (pid $(cat "$pidfile"))"
  else
    echo "node_exporter não subiu; últimas linhas do log:" >&2
    tail -n 20 "$logfile" >&2
    return 1
  fi
}

stop() {
  if ! running; then
    echo "node_exporter não estava rodando"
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
  echo "node_exporter parado"
}

case "$action" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status)
    if running; then
      echo "node_exporter: rodando (pid $(cat "$pidfile"))"
    else
      echo "node_exporter: parado"
      exit 3
    fi
    ;;
  *)
    echo "uso: demo-svc start|stop|restart|status node_exporter" >&2
    exit 2
    ;;
esac
