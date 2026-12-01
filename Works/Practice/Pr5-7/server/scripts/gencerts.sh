#!/usr/bin/env bash
set -euo pipefail

umask 077

SERVER_IP="192.168.247.131"

mkdir -p server/certs
chmod 700 server/certs
cd server/certs

if [[ -e ca.key || -e server.key ]]; then
    echo "Ключі вже існують."
    exit 1
fi

# Створення власного CA
openssl req -x509 -new -newkey rsa:3072 \
    -keyout ca.key \
    -out ca.crt \
    -sha256 \
    -days 365 \
    -subj "/CN=SecureNetApp CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"

# Ключ і запит сертифіката сервера
openssl req -new -newkey rsa:3072 -noenc \
    -keyout server.key \
    -out server.csr \
    -subj "/CN=SecureNetApp"

# Підпис сертифіката власним CA
openssl x509 -req \
    -in server.csr \
    -CA ca.crt \
    -CAkey ca.key \
    -CAcreateserial \
    -out server.crt \
    -days 180 \
    -sha256 \
    -extfile <(printf '%s\n' \
        "basicConstraints=critical,CA:FALSE" \
        "keyUsage=critical,digitalSignature,keyEncipherment" \
        "extendedKeyUsage=serverAuth" \
        "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid,issuer" \
        "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${SERVER_IP}")

chmod 600 ca.key server.key

echo "Сертифікати створено"
