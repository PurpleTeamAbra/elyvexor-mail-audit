# ELYVEXOR Mail Audit

Maintainer: [PurpleTeamAbra](https://github.com/PurpleTeamAbra).

Copyright (c) 2026 PurpleTeamAbra. All Rights Reserved.

The source code and associated materials may not be copied, modified,
redistributed, sublicensed, or used without prior written permission.

A local-first, name-free CLI and browser dashboard for syntax,
disposable-domain, role-account, MX record, pasted-list, and CSV email
validation. It does not use a paid API or database.

This tool reports validation signals; it does not claim that a mailbox exists.
Results can change as domains and DNS records change.

## Authorized use and responsibility

This software is for lawful, authorized use only. Users must have permission
before validating or processing addresses that belong to others, and must
comply with privacy, anti-spam, and data-protection laws. The project owner
and contributors do not authorize misuse and are not responsible for unlawful
activity or consequences caused by a user's use or deployment of this software.

## Setup

Clone the repository on any supported device:

```bash
git clone https://github.com/PurpleTeamAbra/elyvexor-mail-audit.git
cd elyvexor-mail-audit
```

Requirements:

- Python 3.10 or newer
- Internet access for DNS/MX checks
- Git for cloning
- Docker is optional

Common Linux installations:

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install python3 python3-venv git

# Fedora/RHEL
sudo dnf install python3 python3-pip git
```

### Linux download options

Download and install with Git:

```bash
git clone https://github.com/PurpleTeamAbra/elyvexor-mail-audit.git
cd elyvexor-mail-audit
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
chmod +x start.sh
./start.sh
```

Download a ZIP archive without Git:

```bash
curl -L -o elyvexor-mail-audit.zip \
  https://github.com/PurpleTeamAbra/elyvexor-mail-audit/archive/refs/heads/main.zip
unzip elyvexor-mail-audit.zip
cd elyvexor-mail-audit-main
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
chmod +x start.sh
./start.sh
```

Open `http://127.0.0.1:5001` after the server starts. Stop it with `Ctrl+C`.

## Quick start

macOS/Linux:

```bash
chmod +x start.sh
./start.sh
```

Windows:

```powershell
start.bat
```

## CLI

Show all commands and options:

```bash
python3 email_validator.py --help
```

```bash
python3 email_validator.py person@example.com
python3 email_validator.py person@example.com --json
python3 email_validator.py --csv contacts.csv --output results.csv
python3 email_validator.py --csv addresses.txt --output results.csv
python3 email_validator.py person@example.com --no-mx
python3 email_validator.py one@example.com two@outlook.com three@gmail.com
python3 email_validator.py "one@example.com,two@outlook.com"
```

For CSV input, the first column is used unless a column is named `email`,
`e-mail`, or `email_address`.

CSV reports include syntax, normalized email, original value, domain,
disposable-domain, role-account, MX, duplicate, and row information.

Reports also include free-provider status, domain typo suggestions,
confidence, catch-all status where unavailable, row number, and duplicate
status. DNS MX results are cached in memory for six hours. No database is
used.

## Owner opt-in API

The API provides short-lived, database-free verification primitives:

```text
POST /api/opt-in/create
POST /api/opt-in/verify
```

Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and
`SMTP_FROM` before calling `/api/opt-in/create`. Create sends the 15-minute
token through SMTP and returns only pending status and a hashed email identity.
It never returns the verification token. Verification returns `verified` only
after the matching email and token are provided. The module stores no email
address in plaintext and requests expire automatically.

Mailbox status uses conservative labels:

- `Likely deliverable; mailbox existence unknown` for valid syntax and MX data
- `Likely invalid` for syntax errors, typos, disposable domains, or missing MX
- `Mailbox existence unknown` for cases that cannot be determined
- `Inbox ownership verified` only after an opt-in verification workflow

## Security

Set `EMAIL_VALIDATOR_SESSION_SECRET` to a stable private value in every public
or restartable deployment. The default local setup persists a generated secret
in `.elyvexor.secret`, which is excluded from Git.

Set `RATE_LIMIT_DB` to a writable SQLite path to share rate-limit counters
across workers and processes. The Docker image runs Gunicorn with two workers
and Caddy or another reverse proxy should remain in front of public traffic.

Set `OPT_IN_DB` to a writable SQLite path so verification requests survive
Gunicorn worker routing and container restarts. Set `TRUST_PROXY=true` only
when the application is reached exclusively through Caddy or another trusted
reverse proxy. Set `HTTPS=true` to mark session cookies `Secure`.

To refresh the optional disposable-domain list:

```bash
chmod +x update_disposable_domains.sh
./update_disposable_domains.sh
DISPOSABLE_DOMAINS_FILE=disposable-domains.txt ./start.sh
```

For public HTTPS, keep Flask or Gunicorn bound to `127.0.0.1`, replace
`email-validator.localhost` in `Caddyfile` with a real domain, configure DNS,
and run Caddy on the host. Caddy provisions and renews public certificates.

For public or LAN use, set a strong access token:

```bash
EMAIL_VALIDATOR_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" python3 app.py
```

PowerShell:

```powershell
$env:EMAIL_VALIDATOR_TOKEN=[guid]::NewGuid().ToString("N")
.venv\Scripts\python app.py
```

API clients send `Authorization: Bearer YOUR-TOKEN`.

The dashboard prompts for this token and stores it only in browser session
storage. Keep the token private. Local device-only use needs no token.

Windows:

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python app.py
```

macOS/Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Termux:

```bash
pkg install python
python -m pip install -r requirements.txt
python app.py
```

## Dashboard

```bash
python3 app.py
```

Open `http://127.0.0.1:5001`.

To share the dashboard only on your own device's local network, find the
device IP address and start the server with:

```bash
HOST=0.0.0.0 PORT=5001 python3 app.py
```

Then open `https://YOUR-DEVICE-IP:5001` on another device on the same network.
Windows PowerShell:

```powershell
$env:HOST="0.0.0.0"
$env:PORT="5001"
.venv\Scripts\python app.py
```

For a LAN, ensure the server is allowed through the device firewall and use
the same network connection. This does not route traffic through GitHub or
through the project developer.

Local launches use HTTP on `127.0.0.1` so no certificate warning is required.
For optional device-only HTTPS, set `HTTPS=true`; a generated self-signed
certificate may then show a browser warning. For a trusted local certificate,
generate it on each user's own machine and set only its local paths:

```bash
mkdir -p certs
mkcert -install
mkcert -key-file certs/key.pem -cert-file certs/cert.pem 127.0.0.1 localhost ::1

HTTPS=true HTTPS_CERT_FILE=certs/cert.pem HTTPS_KEY_FILE=certs/key.pem ./start.sh
```

The `certs/` directory, certificates, and private keys are ignored by Git.
They must not be committed or shared publicly. The certificate contains no
account name or personal project information.

## Public HTTPS deployment

The default server is local-only. It does not expose one user's device to
another user's network or to this project's developer.

For a public HTTPS deployment, run Caddy on the host and use the included
`Caddyfile`:

```bash
caddy run --config Caddyfile
```

Replace `email-validator.localhost` with a real domain, and point DNS to the
server. Caddy requests and renews HTTPS certificates automatically. Keep Flask
bound to `127.0.0.1` rather than `0.0.0.0`.

Docker:

```bash
docker compose up --build
```

The container is also bound to localhost. Put Caddy or another HTTPS reverse
proxy on the host for a public domain.
