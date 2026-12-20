#!/usr/bin/env sh
set -eu

if ! command -v mkcert >/dev/null 2>&1; then
  echo "Error: install mkcert first." >&2
  echo "macOS: brew install mkcert nss" >&2
  exit 1
fi

mkdir -p certs
mkcert -install
mkcert -key-file certs/key.pem -cert-file certs/cert.pem 127.0.0.1 localhost ::1

echo "Created local certificates in certs/"
echo "Start with:"
echo "HTTPS=true HTTPS_CERT_FILE=certs/cert.pem HTTPS_KEY_FILE=certs/key.pem ./start.sh"
