#!/bin/sh
# Inicia um nó da demo: instala as chaves geradas pelo serviço `keygen`, sobe o
# node_exporter como usuário obsmap e deixa o sshd em primeiro plano.
set -eu

node="$(hostname)"
hostkey="/hostkeys/$node/ssh_host_ed25519_key"
[ -s "$hostkey" ] || { echo "demo-node: chave de host ausente para $node" >&2; exit 1; }
[ -s /keys/id_ed25519.pub ] || { echo "demo-node: chave pública do painel ausente" >&2; exit 1; }

# Chave de host fixa por nó (vem de volume): recriar o container não muda a chave e o
# TOFU do painel continua valendo.
install -m 600 "$hostkey" /etc/ssh/ssh_host_ed25519_key
install -m 644 "$hostkey.pub" /etc/ssh/ssh_host_ed25519_key.pub
install -d -m 755 /etc/ssh/authorized_keys
install -m 644 /keys/id_ed25519.pub /etc/ssh/authorized_keys/obsmap

rm -f /tmp/node_exporter.pid   # pid antigo de antes de um restart do container
su -s /bin/sh obsmap -c "demo-svc start node_exporter"
exec /usr/sbin/sshd -D -e
