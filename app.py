import csv
import io
import os
import re
import time
import secrets
import smtplib
import sqlite3
from email.message import EmailMessage
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

from flask import Flask, Response, jsonify, request, render_template_string, session

from email_validator import normalize_email, validate_email
from opt_in import create_verification, verify_token


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS", "false").strip().lower() in {"1", "true", "yes"},
)
SECRET_FILE = os.getenv("EMAIL_VALIDATOR_SECRET_FILE", ".elyvexor.secret")
session_secret = os.getenv("EMAIL_VALIDATOR_SESSION_SECRET", "").strip()
if not session_secret:
    try:
        with open(SECRET_FILE, "x", encoding="ascii") as secret_handle:
            secret_handle.write(secrets.token_hex(32))
        os.chmod(SECRET_FILE, 0o600)
    except FileExistsError:
        pass
    try:
        with open(SECRET_FILE, "r", encoding="ascii") as secret_handle:
            session_secret = secret_handle.read().strip()
    except OSError:
        session_secret = secrets.token_hex(32)
app.secret_key = session_secret
MAX_BATCH_SIZE = 10_000
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))
RATE_LIMIT_DB = os.getenv("RATE_LIMIT_DB", "").strip()
_request_windows: dict[str, list[float]] = defaultdict(list)
ACCESS_TOKEN = os.getenv("EMAIL_VALIDATOR_TOKEN", "").strip()


def get_client_address() -> str:
    if os.getenv("TRUST_PROXY", "false").strip().lower() in {"1", "true", "yes"}:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",", 1)[0].strip()
    return request.remote_addr or "unknown"


def require_auth():
    if not ACCESS_TOKEN:
        return None
    if session.get("email_validator_authorized") is True:
        return None
    supplied = request.headers.get("Authorization", "")
    supplied_token = supplied.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(supplied_token, ACCESS_TOKEN):
        return jsonify(error="Authentication required"), 401
    return None


def rate_limit_allowed(address: str) -> bool:
    now = time.monotonic()
    if not RATE_LIMIT_DB:
        timestamps = _request_windows[address]
        timestamps[:] = [stamp for stamp in timestamps if now - stamp < 60]
        if len(timestamps) >= RATE_LIMIT_PER_MINUTE:
            return False
        timestamps.append(now)
        return True

    try:
        with sqlite3.connect(RATE_LIMIT_DB, timeout=5) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS rate_limits "
                "(address TEXT NOT NULL, timestamp REAL NOT NULL)"
            )
            connection.execute(
                "DELETE FROM rate_limits WHERE timestamp < ?",
                (now - 60,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE address = ?",
                (address,),
            ).fetchone()[0]
            if count >= RATE_LIMIT_PER_MINUTE:
                return False
            connection.execute(
                "INSERT INTO rate_limits(address, timestamp) VALUES (?, ?)",
                (address, now),
            )
            connection.commit()
            return True
    except sqlite3.Error:
        return False


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' blob:; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return response


@app.before_request
def enforce_rate_limit():
    if request.path.startswith("/static"):
        return None
    if request.path == "/api/login":
        address = get_client_address()
        origin = request.headers.get("Origin")
        if origin:
            host = request.host_url.rstrip("/")
            if origin.rstrip("/") != host:
                return jsonify(error="Cross-origin login request rejected"), 403
        if not rate_limit_allowed(address):
            return jsonify(error="Rate limit exceeded"), 429
        return None
    if request.path.startswith("/api/"):
        auth_error = require_auth()
        if auth_error:
            return auth_error
    if request.path.startswith("/static"):
        return None
    address = get_client_address()
    if not rate_limit_allowed(address):
        return jsonify(error="Rate limit exceeded"), 429

PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Email Validator</title>
  <style>
    :root { color-scheme: dark; --bg:#0b1020; --card:#151b2e; --accent:#6d5dfc; --good:#31c48d; --bad:#f87171; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:#eef2ff; }
    main { max-width:760px; margin:48px auto; padding:0 20px; }
    .card { background:var(--card); border:1px solid #26304d; border-radius:16px; padding:24px; box-shadow:0 12px 40px #0004; }
    h1 { margin-top:0; }
    form { display:flex; gap:10px; }
    textarea { width:100%; min-height:140px; box-sizing:border-box; resize:vertical; padding:13px; border-radius:9px; border:1px solid #384568; background:#0d1325; color:white; }
    input { flex:1; min-width:0; padding:13px 14px; border-radius:9px; border:1px solid #384568; background:#0d1325; color:white; }
    button { border:0; border-radius:9px; padding:12px 18px; background:var(--accent); color:white; font-weight:700; cursor:pointer; }
    #result { margin-top:20px; display:none; }
    .status { font-size:1.25rem; font-weight:800; }
    .good { color:var(--good); } .bad { color:var(--bad); }
    .grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; margin-top:14px; }
    .section { margin-top:24px; border-top:1px solid #26304d; padding-top:20px; }
    table { width:100%; border-collapse:collapse; margin-top:12px; font-size:.88rem; }
    th,td { text-align:left; border-bottom:1px solid #26304d; padding:8px; }
    .actions { display:flex; gap:10px; flex-wrap:wrap; margin-top:12px; }
    .secondary { background:#26304d; }
    .error { color:var(--bad); }
    .metric { background:#0d1325; padding:12px; border-radius:8px; }
    .metric b { display:block; margin-bottom:4px; color:#aab4d1; font-size:.82rem; }
    @media(max-width:600px){ form,.grid { grid-template-columns:1fr; display:grid; } }
  </style>
</head>
<body>
<main>
  <div class="card">
    <h1>ELYVEXOR Mail Audit</h1>
    <p>Local, privacy-friendly validation. No database or paid API. "Likely deliverable" is not proof that a mailbox exists.</p>
    <p><strong>Authorized use only.</strong> The user is responsible for obtaining permission, following applicable laws, protecting data, and all consequences of misuse. The project owner and contributors are not responsible for unlawful use.</p>
    <form id="form">
      <input id="email" type="email" placeholder="name@example.com">
      <button type="submit">Validate</button>
    </form>
    <div class="section">
      <h2>Bulk validation</h2>
      <label for="emails">Paste hundreds or thousands of email addresses</label>
      <textarea id="emails" placeholder="one@example.com&#10;two@outlook.com&#10;three@gmail.com"></textarea>
      <div class="actions">
        <button id="pasteButton" type="button" class="secondary">Check pasted emails</button>
        <button id="chooseFile" type="button" class="secondary">Choose CSV</button>
        <input id="csvFile" type="file" accept=".csv,.txt,text/csv,text/plain" hidden>
      </div>
    </div>
    <div id="result">
      <div id="status" class="status"></div>
      <div class="grid" id="metrics"></div>
    </div>
    <div id="bulk" class="section" style="display:none">
      <h2 id="bulkTitle">Bulk report</h2>
      <p id="bulkSummary"></p>
      <div class="actions">
        <button id="downloadCsv" type="button">Download CSV report</button>
      </div>
      <div style="overflow:auto">
        <table>
          <thead><tr><th>Email</th><th>Result</th><th>Mailbox status</th><th>Reason</th><th>Disposable</th><th>Role</th><th>MX</th></tr></thead>
          <tbody id="bulkRows"></tbody>
        </table>
      </div>
    </div>
  </div>
</main>
<script>
let accessToken = sessionStorage.getItem('emailValidatorToken') || '';

function authHeaders(extra = {}) {
  return accessToken ? Object.assign({'Authorization':'Bearer ' + accessToken}, extra) : extra;
}

async function handleAuthError(response) {
  if (response.status !== 401) return false;
  const token = window.prompt('Enter the dashboard access token');
  if (!token) return true;
  accessToken = token.trim();
  sessionStorage.setItem('emailValidatorToken', accessToken);
  alert('Token saved for this browser tab. Retry the action.');
  return true;
}

const form = document.getElementById('form');
const result = document.getElementById('result');
form.addEventListener('submit', async event => {
  event.preventDefault();
  const email = document.getElementById('email').value;
  if (!email.trim()) {
    alert('Enter one email address to validate.');
    return;
  }
  const response = await fetch('/api/validate', {
    method:'POST', headers:authHeaders({'Content-Type':'application/json'}), body:JSON.stringify({email})
  });
  if (response.status === 401) { await handleAuthError(response); return; }
  const data = await response.json();
  result.style.display = 'block';
  const status = document.getElementById('status');
  status.textContent = data.valid ? 'Likely deliverable' : data.reason;
  status.className = 'status ' + (data.valid ? 'good' : 'bad');
  document.getElementById('metrics').innerHTML = [
    ['Syntax', data.syntax_valid ? 'Valid' : 'Invalid'],
    ['Domain', data.domain || '-'],
    ['Disposable', data.disposable ? 'Yes' : 'No'],
    ['Role account', data.role_account ? 'Yes' : 'No'],
    ['Free provider', data.free_provider ? 'Yes' : 'No'],
    ['Domain typo', data.domain_typo_suggestion || '-'],
    ['Confidence', data.confidence],
    ['Mailbox status', data.mailbox_status],
    ['Owner-verified', data.opt_in_verified ? 'Yes' : 'No'],
    ['MX valid', data.mx_valid === null ? 'Not checked' : (data.mx_valid ? 'Yes' : 'No')]
  ].map(([label,value]) => `<div class="metric"><b>${label}</b>${value}</div>`).join('');
  result.scrollIntoView({behavior:'smooth', block:'start'});
});

let lastBulkResults = [];

async function runBulk(emails) {
  if (!emails.length) {
    alert('Paste at least one email address first.');
    return;
  }
  if (emails.length > 10000) {
    alert('Maximum 10,000 addresses per batch.');
    return;
  }
  const pasteButton = document.getElementById('pasteButton');
  pasteButton.disabled = true;
  pasteButton.textContent = 'Checking...';
  try {
    const response = await fetch('/api/validate/bulk', {
      method:'POST',
      headers:authHeaders({'Content-Type':'application/json'}),
      body:JSON.stringify({emails})
    });
    if (response.status === 401) { await handleAuthError(response); return; }
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Validation failed');
    showBulk(data.results);
  } catch (error) {
    alert(error.message);
  } finally {
    pasteButton.disabled = false;
    pasteButton.textContent = 'Check pasted emails';
  }
}

function showBulk(results) {
  lastBulkResults = results;
  document.getElementById('bulk').style.display = 'block';
  document.getElementById('bulkTitle').textContent = `Bulk report - ${results.length} address(es)`;
  const validCount = results.filter(row => row.valid).length;
  document.getElementById('bulkSummary').textContent =
    `${validCount} likely deliverable, ${results.length - validCount} invalid or undetermined`;
  document.getElementById('bulkRows').innerHTML = results.map(row => `
    <tr>
      <td>${escapeHtml(row.email)}</td>
      <td class="${row.valid ? 'good' : 'bad'}">${row.valid ? 'Valid' : 'Invalid'}</td>
      <td>${escapeHtml(row.mailbox_status)}</td>
      <td>${escapeHtml(row.reason)}</td>
      <td>${row.disposable ? 'Yes' : 'No'}</td>
      <td>${row.role_account ? 'Yes' : 'No'}</td>
      <td>${row.mx_valid === null ? '-' : (row.mx_valid ? 'Yes' : 'No')}</td>
    </tr>`).join('');
  document.getElementById('bulk').scrollIntoView({behavior:'smooth'});
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":"&#039;"})[char]);
}

document.getElementById('pasteButton').addEventListener('click', () => {
  const text = document.getElementById('emails').value;
  const emails = text.split(/[\\n,;\\t ]+/).map(value => value.trim()).filter(Boolean);
  runBulk([...new Set(emails)]);
});

document.getElementById('chooseFile').addEventListener('click', () => {
  document.getElementById('csvFile').click();
});

document.getElementById('csvFile').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  const form = new FormData();
  form.append('file', file);
  try {
    const response = await fetch('/api/upload/csv', {method:'POST', headers:authHeaders(), body:form});
    if (response.status === 401) { await handleAuthError(response); return; }
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Upload failed');
    showBulk(data.results);
  } catch (error) {
    alert(error.message);
  } finally {
    event.target.value = '';
  }
});

document.getElementById('downloadCsv').addEventListener('click', () => {
  if (!lastBulkResults.length) return;
  fetch('/api/report/csv', {
    method:'POST',
    headers:authHeaders({'Content-Type':'application/json'}),
    body:JSON.stringify({results:lastBulkResults})
  }).then(async response => {
    if (!response.ok) {
      const data = await response.json();
      throw new Error(data.error || 'Report export failed');
    }
    return response.blob();
  }).then(blob => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'email-validation-report.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }).catch(error => alert(error.message));
});
</script>
</body>
</html>
"""


@app.get("/")
def index():
    if ACCESS_TOKEN and not session.get("email_validator_authorized"):
        return render_template_string(LOGIN_PAGE)
    return render_template_string(PAGE)


LOGIN_PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Protected Email Validator</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0b1020; color:#eef2ff; font-family:system-ui,sans-serif; }
    form { width:min(420px,calc(100% - 40px)); background:#151b2e; border:1px solid #26304d; border-radius:16px; padding:24px; box-sizing:border-box; }
    input,button { width:100%; box-sizing:border-box; margin-top:12px; padding:12px; border-radius:8px; }
    input { border:1px solid #384568; background:#0d1325; color:white; }
    button { border:0; background:#6d5dfc; color:white; font-weight:700; cursor:pointer; }
  </style>
</head>
<body>
  <form id="login">
    <h1>Authorized access</h1>
    <input id="token" type="password" autocomplete="current-password" placeholder="Access token" required>
    <button type="submit">Unlock dashboard</button>
  </form>
  <script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault();
    const response = await fetch('/api/login', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({token:document.getElementById('token').value})
    });
    if (response.ok) location.reload();
    else alert('Invalid access token');
  });
  </script>
</body>
</html>
"""


@app.get("/api/health")
def health():
    return jsonify(status="ok")


@app.post("/api/validate")
def validate():
    payload = request.get_json(silent=True) or {}
    email = payload.get("email", "")
    if not isinstance(email, str):
        return jsonify(error="email must be a string"), 400
    return jsonify(validate_email(email).__dict__)


@app.post("/api/opt-in/create")
def create_opt_in():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip()
    result = validate_email(email, check_mx=True)
    if not result.valid:
        return jsonify(error="Address must pass syntax and MX checks"), 400

    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
    smtp_from = os.getenv("SMTP_FROM", "").strip()
    if not smtp_host or not smtp_from:
        return jsonify(error="SMTP opt-in delivery is not configured"), 503

    token, email_digest = create_verification(email)
    message = EmailMessage()
    message["From"] = smtp_from
    message["To"] = email
    message["Subject"] = "ELYVEXOR Mail Audit verification"
    message.set_content(
        "Your verification code is:\n\n"
        f"{token}\n\n"
        "This code expires in 15 minutes.\n"
        "If you did not request this, ignore this message."
    )

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as smtp:
            if os.getenv("SMTP_STARTTLS", "true").strip().lower() in {"1", "true", "yes"}:
                smtp.starttls()
            if smtp_user:
                smtp.login(smtp_user, smtp_password)
            smtp.send_message(message)
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        return jsonify(error="Verification email could not be delivered"), 503

    return jsonify(
        status="pending",
        email_digest=email_digest,
        expires_in_seconds=900,
    )


@app.post("/api/opt-in/verify")
def complete_opt_in():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip()
    token = str(payload.get("token", "")).strip()
    if not email or not token:
        return jsonify(error="Email and verification token are required"), 400
    if verify_token(token, email):
        return jsonify(status="verified", opt_in_verified=True)
    return jsonify(status="pending_or_expired", opt_in_verified=False), 400


@app.post("/api/login")
def dashboard_login():
    if not ACCESS_TOKEN:
        return jsonify(ok=True)
    payload = request.get_json(silent=True) or {}
    supplied = str(payload.get("token", "")).strip()
    if not secrets.compare_digest(supplied, ACCESS_TOKEN):
        return jsonify(error="Invalid access token"), 401
    session["email_validator_authorized"] = True
    session.permanent = False
    return jsonify(ok=True)


@app.post("/api/logout")
def dashboard_logout():
    session.clear()
    return jsonify(ok=True)


def validate_batch(emails):
    emails = emails[:MAX_BATCH_SIZE]
    with ThreadPoolExecutor(max_workers=16) as executor:
        results = list(executor.map(validate_email, emails))
    seen = set()
    output = []
    for original, result in zip(emails, results):
        item = asdict(result)
        normalized = normalize_email(str(original))
        item["original"] = original
        item["duplicate"] = bool(normalized) and normalized in seen
        seen.add(normalized)
        output.append(item)
    return output


@app.post("/api/validate/bulk")
def validate_bulk():
    payload = request.get_json(silent=True) or {}
    emails = payload.get("emails")
    if not isinstance(emails, list):
        return jsonify(error="emails must be a JSON array"), 400
    if len(emails) > MAX_BATCH_SIZE:
        return jsonify(error="Maximum 10,000 addresses per batch"), 413
    return jsonify(results=validate_batch([str(email) for email in emails]))


@app.post("/api/report/csv")
def export_report_csv():
    payload = request.get_json(silent=True) or {}
    results = payload.get("results")
    if not isinstance(results, list):
        return jsonify(error="results must be a JSON array"), 400
    if len(results) > MAX_BATCH_SIZE:
        return jsonify(error="Maximum 10,000 report rows"), 413

    stream = io.StringIO(newline="")
    fields = list(results[0].keys()) if results else []
    writer = csv.DictWriter(stream, fieldnames=fields)
    if fields:
        writer.writeheader()
        writer.writerows(results)

    return Response(
        stream.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="email-validation-report.csv"'},
    )


@app.post("/api/upload/csv")
def upload_csv():
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify(error="CSV file is required"), 400
    filename = uploaded.filename.lower()
    if not filename.endswith((".csv", ".txt")):
        return jsonify(error="Only .csv and .txt files are accepted"), 400

    try:
        text_stream = io.TextIOWrapper(
            uploaded.stream,
            encoding="utf-8-sig",
            newline="",
        )
        if filename.endswith(".txt"):
            emails = []
            for line in text_stream:
                emails.extend(
                    address
                    for address in re.split(r"[\s,;]+", line)
                    if address.strip()
                )
                if len(emails) >= MAX_BATCH_SIZE:
                    break
            emails = emails[:MAX_BATCH_SIZE]
        else:
            reader = csv.DictReader(text_stream)
            if not reader.fieldnames:
                return jsonify(error="CSV is empty"), 400
            email_column = next(
                (name for name in reader.fieldnames
                 if name and name.strip().lower() in {"email", "e-mail", "email_address"}),
                reader.fieldnames[0],
            )
            emails = []
            for row in reader:
                emails.append(row.get(email_column, ""))
                if len(emails) >= MAX_BATCH_SIZE:
                    break
    except UnicodeDecodeError:
        return jsonify(error="CSV must use UTF-8 encoding"), 400
    if len(emails) > MAX_BATCH_SIZE:
        return jsonify(error="Maximum 10,000 addresses per batch"), 413
    results = validate_batch(emails)
    for index, result in enumerate(results, start=1):
        result["original"] = emails[index - 1]
        result["row_number"] = index + 1
    return jsonify(results=results)


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5001"))
    use_https = os.getenv("HTTPS", "false").strip().lower() in {"1", "true", "yes"}
    run_options = {
        "host": host,
        "port": port,
        "debug": False,
    }
    if use_https:
        cert_file = os.getenv("HTTPS_CERT_FILE", "").strip()
        key_file = os.getenv("HTTPS_KEY_FILE", "").strip()
        if cert_file and key_file:
            if not os.path.isfile(cert_file) or not os.path.isfile(key_file):
                raise SystemExit("HTTPS_CERT_FILE and HTTPS_KEY_FILE must point to existing local files")
            run_options["ssl_context"] = (cert_file, key_file)
        else:
            run_options["ssl_context"] = "adhoc"
    app.run(**run_options)
