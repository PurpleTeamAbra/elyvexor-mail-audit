#!/usr/bin/env sh
set -eu

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install -r requirements.txt

host="${HOST:-127.0.0.1}"
port="${PORT:-5001}"
use_https="${HTTPS:-false}"
if [ "$use_https" = "true" ] || [ "$use_https" = "1" ]; then
  cert="${HTTPS_CERT_FILE:-}"
  key="${HTTPS_KEY_FILE:-}"
  if [ -z "$cert" ] || [ -z "$key" ]; then
    echo "HTTPS=true requires HTTPS_CERT_FILE and HTTPS_KEY_FILE" >&2
    exit 1
  fi
  exec .venv/bin/gunicorn --workers 1 --bind "${host}:${port}" \
    --certfile "$cert" --keyfile "$key" app:app
fi

exec .venv/bin/gunicorn --workers 1 --bind "${host}:${port}" app:app
