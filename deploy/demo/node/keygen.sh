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


# Demo com Zabbix (docker-compose.zabbix.yml monta /zbxweb e /zbxca): TLS entre o painel e a
# API do Zabbix. O painel só manda o token por https, e confia apenas nesta CA da demo.
#   /zbxweb/ssl.crt, ssl.key, dhparam.pem   certificado do zabbix-web (nome "zabbix-web")
#   /zbxca/ca.crt                           CA que o painel usa (OBSMAP_ZABBIX_CA_FILE)
# A chave da CA é descartada logo após assinar: ninguém emite outro certificado com ela.
if [ -d /zbxweb ] && [ -d /zbxca ] && [ ! -s /zbxweb/ssl.crt ]; then
  work="$(mktemp -d)"
  # config mínima própria: não depende das extensões padrão do openssl.cnf da distro
  printf '%s\n' "[req]" "distinguished_name=dn" "prompt=no" "[dn]" "CN=obsmap demo CA" \
    "[ca]" "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" \
    "subjectKeyIdentifier=hash" >"$work/ca.cnf"
  openssl req -x509 -new -nodes -days 825 -config "$work/ca.cnf" -extensions ca \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$work/ca.key" -out "$work/ca.crt"
  openssl req -new -nodes -subj "/CN=zabbix-web" \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout /zbxweb/ssl.key -out "$work/web.csr"
  printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" "subjectAltName=DNS:zabbix-web" \
    "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" >"$work/ext"
  openssl x509 -req -in "$work/web.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
    -CAcreateserial -days 825 -extfile "$work/ext" -out /zbxweb/ssl.crt
  # -dsaparam: gera na hora (o dhparam "clássico" de 2048 bits leva minutos)
  openssl dhparam -dsaparam -out /zbxweb/dhparam.pem 2048
  cp "$work/ca.crt" /zbxca/ca.crt
  rm -rf "$work"
  echo "keygen: certificado TLS do zabbix-web criado (CA da demo descartada)"
fi
if [ -d /zbxweb ] && [ -s /zbxweb/ssl.key ]; then
  # o nginx do zabbix-web roda sem root; o volume só é montado nele (e aqui)
  chmod 644 /zbxweb/ssl.key /zbxweb/ssl.crt /zbxweb/dhparam.pem /zbxca/ca.crt
fi
