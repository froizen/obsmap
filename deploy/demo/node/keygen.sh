#!/bin/sh
# Gera (uma vez) as chaves da demo em volumes:
#   /keys/id_ed25519       chave do painel (dono 10001 = usuário do container do painel)
#   /hostkeys/<nó>/...     chave de host fixa de cada nó
# Nada disso vai para o git; `docker compose down -v` apaga tudo.
set -eu

if [ ! -s /keys/id_ed25519 ]; then
  ssh-keygen -q -t ed25519 -N "" -C obsmap-demo -f /keys/id_ed25519
  echo "keygen: chave do painel criada"
fi
chown 10001:10001 /keys/id_ed25519
chmod 600 /keys/id_ed25519
chmod 644 /keys/id_ed25519.pub

for node in ${DEMO_NODES:?defina DEMO_NODES}; do
  dir="/hostkeys/$node"
  mkdir -p "$dir"
  if [ ! -s "$dir/ssh_host_ed25519_key" ]; then
    ssh-keygen -q -t ed25519 -N "" -C "$node" -f "$dir/ssh_host_ed25519_key"
    echo "keygen: chave de host de $node criada"
  fi
  chmod 700 "$dir"
  chmod 600 "$dir/ssh_host_ed25519_key"
done
