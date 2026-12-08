# Broyat SOC

**SOC-as-a-Service for Cambodian SMEs (SIEM + SOAR) — the dashboard.**
One web page where the SOC team (admin, analyst) and each SME owner (client) see what Wazuh detected,
what Shuffle did about it, what is blocked on the client's pfSense firewall and which incidents are open in TheHive.
English + Khmer, dark + light theme.

Built on the Yeam Ops code base (FastAPI + vanilla JS, JWT/argon2 auth, roles, per-user client access).

## Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI["Dashboard /app<br/>vanilla JS, strict CSP"]
  end
  subgraph WazuhServer["Wazuh server (backend runs here)"]
    API["Broyat SOC backend<br/>FastAPI · auth · roles · redaction"]
    DB[("SQLite<br/>users, approvals, audit log")]
    WAPI["Wazuh API :55000"]
    IDX["Wazuh indexer :9200"]
    NOTI["notifier.py<br/>(Telegram, optional)"]
  end
  TH["TheHive 5<br/>172.20.10.12:9000"]
  SH["Shuffle SOAR<br/>172.20.10.12:3001"]
  P2["pfSense P2<br/>172.20.10.9 (REST API v2)"]
  TG["Telegram 'BroyatSOC'"]

  UI -- "HTTPS/JSON + JWT<br/>(only talks to our backend)" --> API
  API --> DB
  API -- "agents, groups, SCA" --> WAPI
  API -- "alerts _search" --> IDX
  API -- "read alerts/cases" --> TH
  API -- "read executions" --> SH
  API -- "pfctl show / delete (admin)" --> P2
  NOTI --> IDX
  NOTI --> TG
  IDX -. "Wazuh integration (existing)" .-> SH
  SH -. "block attacker (existing)" .-> P2
  SH -. "create alert/case (existing)" .-> TH
  SH -. "message (existing)" .-> TG
```

Dotted lines are the existing SOAR automation: the dashboard only **reads** it and never changes a workflow.
The only write action is the admin **unblock** on P2.

## Setup

```bash
cd backend
python3.11 -m venv venv                    # Python 3.11+ (SQLAlchemy, Starlette need it)
venv/bin/pip install -r requirements.txt   # tests: requirements-dev.txt
cp .env.example .env && chmod 600 .env     # fill it in (see below)
venv/bin/python manage.py create-user admin --role admin --generate
venv/bin/python manage.py create-user analyst --role analyst --generate
venv/bin/python manage.py grant analyst client-b
venv/bin/python manage.py create-user clientb --role client --generate
venv/bin/python manage.py grant clientb client-b
venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000/app ; approve machines in Admin (or: manage.py approve client-b 001 002)
```

- **Demo mode** (`DEMO_MODE=true`): every upstream answer comes from `backend/mock/*.json` (raw API format,
  timestamps shifted to now). Nothing contacts the lab. A "DEMO DATA" badge is shown.
- **Check the real systems:** `venv/bin/python check_upstreams.py` (read-only PASS/FAIL per system).
- **Tests:** `venv/bin/pip install -r requirements-dev.txt && venv/bin/python -m pytest` (runs in demo mode).
- **Service:** `infra/broyat-api.service` (dashboard) and `infra/broyat-notify.service` (Telegram notifier).
- Lab-day checklist: [HANDOFF.md](HANDOFF.md).

## Environment variables (`backend/.env`, never committed)

| Variable | Meaning |
|---|---|
| `DEMO_MODE` | `true` = use mocks, `false` = real systems |
| `JWT_SECRET` | 32+ random characters, signs login tokens |
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD` | Wazuh API (default `https://127.0.0.1:55000`) |
| `INDEXER_URL`, `INDEXER_USER`, `INDEXER_PASSWORD` | Wazuh indexer (default `https://127.0.0.1:9200`) |
| `WAZUH_CA_CERT` | optional: Wazuh root CA path to verify TLS |
| `WAZUH_ENROLL_PASSWORD`, `BROYAT_MANAGER_HOST` | agent install commands in the Add-a-client wizard |
| `THEHIVE_URL`, `THEHIVE_API_KEY` | TheHive 5, Bearer API key |
| `THEHIVE_CLIENT_TAGS` | client → TheHive tag map, e.g. `client-b=client-b` |
| `SHUFFLE_URL`, `SHUFFLE_API_KEY` | Shuffle API |
| `SHUFFLE_WORKFLOWS` | `workflow-id=Display name,...` (defaults: the two lab workflows) |
| `SHUFFLE_CLIENT` | client those workflows protect (`client-b`) |
| `SHUFFLE_HELLO_WEBHOOK`, `SHUFFLE_LOOKUP_WEBHOOK`, `SHUFFLE_CALLBACK_SECRET` | IP-reputation round trip (Yeam Ops feature) |
| `PFSENSE_URL`, `PFSENSE_USER`, `PFSENSE_PASSWORD` | P2 REST API, basic auth |
| `PFSENSE_CA_CERT` | optional: P2 certificate path (empty = TLS not verified for P2 only) |
| `PFSENSE_CLIENT`, `PFSENSE_NAME` | client protected by this firewall, display name (`client-b`, `P2`) |
| `TELEGRAM_BOT_TOKEN`, `NOTIFY_MIN_LEVEL` | notifier (does nothing in demo mode) |
| `DB_PATH`, `HTTP_TIMEOUT` | optional: SQLite path, upstream read timeout |
| `MOCK_FAIL` | demo only: simulate an outage, e.g. `thehive,pfsense` |

## Security decisions (and why)

- **The backend proxies everything.** The browser never talks to Wazuh, TheHive, Shuffle or pfSense. Those
  systems hold powerful credentials and see every client's data; only the backend has the keys, and it checks the
  user's role and client access on every request. A client user can't even send a request to TheHive.
- **Client isolation returns 404, not 403.** A user asking for another client gets "Client not found", so names of
  other customers can't be guessed.
- **Allowlist redaction for the client role.** Client users get only the fields listed in `CLIENT_SAFE`
  (`wazuh_client.py`). A new field added later is hidden by default, instead of leaked by default. IP addresses
  are also scrubbed out of free text (Wazuh writes "SSH brute force from 172.20.10.3" into descriptions), out of
  machine data and out of Telegram messages to client chats. The client role only sees level 7+. A test scans
  every client response for any IP address.
- **Strict IP validation for pfctl.** Unblocking sends a shell command to the firewall, so: only two fixed command
  templates exist (`show`, `delete`); the table name is a constant; the IP is parsed with Python's `ipaddress` and
  the **re-serialized** value is inserted (so `1.2.3.4; reboot`, `fe80::1%eth0`, `1.2.3.0/24` are rejected and user
  text never reaches the command line); the IP must already be in the blocklist; admin only; 5 per minute; a custom
  confirm dialog; every attempt goes to the append-only audit log.
- **Strict Content-Security-Policy on `/app`.** `script-src 'self'`, no inline scripts or styles, no CDNs,
  `font-src 'self'` with self-hosted fonts, `frame-ancestors 'none'`. Even if an attacker managed to get text
  (e.g. a malicious alert description) into the page, the browser refuses to run it; all data is inserted with
  `textContent`, never `innerHTML`.
- **Secrets stay out of git and logs.** Everything is in `backend/.env` (git-ignored, `chmod 600`). Errors log only
  the exception *type*, because exception text can contain URLs or tokens. Shuffle's per-execution
  `authorization` value is never returned to the browser. Upstream failures become a clean
  `502 {"detail": "Can't reach TheHive"}` with no internals.
- **Accounts:** argon2 password hashes, constant-time login (no user enumeration by timing), login rate limiting,
  short-lived JWTs re-checked against the database on every request (disabling a user works immediately).
