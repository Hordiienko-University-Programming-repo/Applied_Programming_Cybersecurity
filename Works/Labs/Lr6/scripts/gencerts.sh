#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir certs

openssl req -new -x509 -newkey rsa:3072 -noenc \
  -sha256 -days 365 \
  -subj '/CN=LR6 Lab CA' \
  -keyout certs/ca.key -out certs/ca.crt \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

openssl req -new -newkey rsa:2048 -noenc \
  -subj '/CN=localhost' \
  -keyout certs/server.key -out certs/server.csr

openssl x509 -req -in certs/server.csr \
  -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
  -sha256 -days 90 -out certs/server.crt -extfile /dev/stdin <<'CERT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
CERT
