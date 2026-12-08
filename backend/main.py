import requests
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import auth
import ratelimit
import settings
import wazuh_client as wazuh
from db import User, get_db, init_db
from upstream import UpstreamError

CLIENT_NAME = auth.CLIENT_NAME
AGENT_ID = r"^[0-9]{3,6}$"
CATEGORY = r"^(threats|posture)$"
CLIENT_MIN_LEVEL = 7  # the client role never sees alerts below this level

init_db()
auth.secret()  # refuse to start if there is no signing secret

app = FastAPI(title="Broyat SOC API", version="1.0.0")


@app.exception_handler(requests.HTTPError)
async def wazuh_error(request, exc):
    code = exc.response.status_code if exc.response is not None else "unknown"
    return JSONResponse(
        status_code=502,
        content={"detail": f"Wazuh returned an error (status {code})"},
    )


@app.exception_handler(UpstreamError)
async def upstream_error(request, exc):
    # Clean message with the upstream's name only: never the URL or exception text.
    return JSONResponse(status_code=502, content={"detail": exc.detail})


class NewClient(BaseModel):
    name: str = Field(pattern=CLIENT_NAME, max_length=auth.CLIENT_NAME_MAX)


@app.get("/health")
def health():
    return {"status": "ok", "service": "broyat-soc"}


@app.post("/login")
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    ukey = "u:" + form.username.lower()[:64]
    ikey = "ip:" + (request.client.host if request.client else "unknown")
    wait = ratelimit.retry_after(ukey, ikey)
    if wait:
        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )
    user = auth.authenticate(db, form.username, form.password)
    if user is None:
        ratelimit.record_failure(ukey, ikey)
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    ratelimit.clear(ukey)
    return {
        "access_token": auth.create_token(user.username),
        "token_type": "bearer",
        "role": user.role,
    }


@app.get("/me")
def me(user: User = Depends(auth.current_user)):
    return {
        "username": user.username,
        "role": user.role,
        "clients": sorted(auth.allowed_clients(user)),
    }


@app.get("/agents", dependencies=[Depends(auth.admin_only)])
def agents():
    return wazuh.list_agents()


@app.get("/alerts", dependencies=[Depends(auth.admin_only)])
def alerts(
    limit: int = Query(20, ge=1, le=100),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
):
    return wazuh.latest_alerts(limit, min_level=min_level, category=category)


@app.get("/clients")
def clients(user: User = Depends(auth.current_user)):
    items = wazuh.list_clients()
    if user.role == "admin":
        return items
    allowed = auth.allowed_clients(user)
    return [c for c in items if c["name"] in allowed]


@app.post("/clients", status_code=201, dependencies=[Depends(auth.admin_only)])
def add_client(body: NewClient):
    wazuh.create_client(body.name)
    return {"created": body.name}


@app.get("/clients/{name}/agents")
def client_agents(
    name: str = Depends(auth.client_access),
    user: User = Depends(auth.current_user),
):
    agents = wazuh.client_agents(name)
    if user.role == "client":  # no machine IPs for the client role
        agents = [wazuh.redact_agent_for_client(a) for a in agents]
    return agents


@app.put(
    "/clients/{name}/agents/{agent_id}",
    dependencies=[Depends(auth.admin_only)],
)
def assign_agent(
    name: str = Path(..., pattern=CLIENT_NAME, max_length=auth.CLIENT_NAME_MAX),
    agent_id: str = Path(..., pattern=AGENT_ID),
):
    wazuh.assign_agent(agent_id, name)
    return {"client": name, "agent": agent_id, "assigned": True}


@app.get("/clients/{name}/alerts")
def client_alerts(
    name: str = Depends(auth.client_access),
    limit: int = Query(20, ge=1, le=100),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
    user: User = Depends(auth.current_user),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    if user.role == "client":
        min_level = max(min_level, CLIENT_MIN_LEVEL)
    alerts = wazuh.latest_alerts(limit, agent_ids=ids, min_level=min_level, category=category)
    if user.role == "client":
        alerts = [wazuh.redact_for_client(a) for a in alerts]
    return alerts


# ---- Dashboard (static files) ----
import pathlib

from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


@app.middleware("http")
async def dashboard_headers(request, call_next):
    resp = await call_next(request)
    if request.url.path.startswith("/app"):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/app/")


app.mount(
    "/app",
    StaticFiles(directory=pathlib.Path(__file__).parent / "static", html=True),
    name="app",
)


@app.get("/clients/{name}/summary")
def client_summary(
    name: str = Depends(auth.client_access),
    hours: int = Query(24, ge=1, le=168),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    return wazuh.alert_summary(ids, hours)


@app.get("/clients/{name}/status")
def client_status(name: str = Depends(auth.client_access)):
    return [
        {
            "id": a.get("id"),
            "name": a.get("name"),
            "status": a.get("status"),
            "last_seen": a.get("lastKeepAlive"),
            "os": (a.get("os") or {}).get("name"),
        }
        for a in wazuh.client_agents(name)
    ]


# ---- Respond (Shuffle) ----
import ipaddress
import logging
import time
import uuid
from collections import defaultdict, deque

import shuffle_client

log = logging.getLogger("uvicorn.error")
_recent_calls = defaultdict(deque)


class HelloRequest(BaseModel):
    client: str = Field(pattern=CLIENT_NAME, max_length=auth.CLIENT_NAME_MAX)
    ip: str = Field(max_length=45)


def _responder_access(user, client):
    if user.role == "client":
        raise HTTPException(status_code=403, detail="Not allowed")
    if user.role != "admin" and client not in auth.allowed_clients(user):
        raise HTTPException(status_code=404, detail="Client not found")


def _throttle(username, limit=10, window=60):
    now = time.time()
    q = _recent_calls[username]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests, slow down")
    q.append(now)


@app.post("/respond/hello", status_code=202)
def respond_hello(body: HelloRequest, user: User = Depends(auth.current_user)):
    _responder_access(user, body.client)
    try:
        ip = ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if not ip.is_global:
        raise HTTPException(status_code=422, detail="Only public IP addresses are accepted")
    _throttle(user.username)
    request_id = str(uuid.uuid4())
    try:
        execution_id = shuffle_client.trigger("SHUFFLE_HELLO_WEBHOOK", {
            "request_id": request_id,
            "client": body.client,
            "ip": str(ip),
            "requested_by": user.username,
        })
    except shuffle_client.ShuffleError as e:
        log.warning("shuffle trigger failed: %s", e)
        raise HTTPException(status_code=502, detail="Could not reach the automation engine")
    log.info("respond/hello user=%s client=%s ip=%s request=%s", user.username, body.client, ip, request_id)
    return {"queued": True, "request_id": request_id, "execution_id": execution_id}


# ---- Respond: IP reputation lookup (Shuffle round trip) ----
import hmac

from fastapi import Header

from db import LookupResult


class Callback(BaseModel):
    request_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    score: int = Field(ge=0, le=100)
    country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    reports: int = Field(default=0, ge=0, le=1000000)
    isp: str | None = Field(default=None, max_length=300)
    usage_type: str | None = Field(default=None, max_length=300)
    domain: str | None = Field(default=None, max_length=300)
    reporters: int | None = Field(default=None, ge=0, le=10000000)
    last_reported: str | None = Field(default=None, max_length=60)
    is_tor: str | None = Field(default=None, max_length=10)


@app.post("/respond/lookup", status_code=202)
def respond_lookup(
    body: HelloRequest,
    user: User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    _responder_access(user, body.client)
    try:
        ip = ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if not ip.is_global:
        raise HTTPException(status_code=422, detail="Only public IP addresses are accepted")
    _throttle(user.username)
    request_id = str(uuid.uuid4())
    row = LookupResult(
        request_id=request_id, client=body.client, ip=str(ip),
        requested_by=user.username, status="pending", created=time.time(),
    )
    db.add(row)
    db.commit()
    try:
        shuffle_client.trigger("SHUFFLE_LOOKUP_WEBHOOK", {"request_id": request_id, "ip": str(ip)})
    except shuffle_client.ShuffleError as e:
        db.delete(row)
        db.commit()
        log.warning("shuffle lookup trigger failed: %s", e)
        raise HTTPException(status_code=502, detail="Could not reach the automation engine")
    log.info("respond/lookup user=%s client=%s ip=%s request=%s", user.username, body.client, ip, request_id)
    return {"queued": True, "request_id": request_id}


@app.get("/respond/lookup/{request_id}")
def lookup_status(
    request_id: str = Path(..., pattern=r"^[0-9a-f-]{36}$"),
    user: User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    row = db.get(LookupResult, request_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    _responder_access(user, row.client)
    return {
        "request_id": row.request_id, "client": row.client, "ip": row.ip,
        "status": row.status, "score": row.score,
        "country": row.country, "reports": row.reports,
        **_details(db, row.request_id),
    }


@app.post("/respond/callback")
def respond_callback(
    body: Callback,
    # Header name kept from Yeam Ops on purpose: the existing Shuffle lookup workflow sends it.
    x_yeam_secret: str = Header(default=""),
    db: Session = Depends(get_db),
):
    expected = settings.SHUFFLE_CALLBACK_SECRET
    if len(expected) < 32 or not hmac.compare_digest(x_yeam_secret.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")
    row = db.get(LookupResult, body.request_id)
    if row is None or row.status != "pending" or time.time() - row.created > 600:
        raise HTTPException(status_code=404, detail="Unknown or expired request")
    row.status = "done"
    row.score = body.score
    row.country = body.country.upper() if body.country else None
    row.reports = body.reports
    db.merge(LookupDetail(
        request_id=row.request_id,
        isp=_clean(body.isp, 120), usage_type=_clean(body.usage_type, 60),
        domain=_clean(body.domain, 120), reporters=body.reporters,
        last_reported=_clean(body.last_reported, 40), is_tor=_tor(body.is_tor),
    ))
    db.commit()
    return {"ok": True}


@app.get("/clients/{name}/timeline")
def client_timeline(
    name: str = Depends(auth.client_access),
    hours: int = Query(24, ge=1, le=48),
    user: User = Depends(auth.current_user),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    # the client role only ever sees level 7+, so its chart counts the same alerts
    return wazuh.alert_timeline(ids, hours, CLIENT_MIN_LEVEL if user.role == "client" else 0)


# ---- IP lookup details ----
from db import LookupDetail


def _clean(value, limit):
    if value is None:
        return None
    v = str(value).strip()
    return None if v.lower() in ("", "null", "none") else v[:limit]


def _tor(value):
    if value is None:
        return None
    v = str(value).strip().lower()
    return True if v == "true" else False if v == "false" else None


def _details(db, request_id):
    d = db.get(LookupDetail, request_id)
    return {
        "isp": d.isp if d else None,
        "usage_type": d.usage_type if d else None,
        "domain": d.domain if d else None,
        "reporters": d.reporters if d else None,
        "last_reported": d.last_reported if d else None,
        "is_tor": d.is_tor if d else None,
    }


@app.get("/clients/{name}/machines")
def client_machines(
    name: str = Depends(auth.client_access),
    user: User = Depends(auth.current_user),
):
    return wazuh.machines(name, with_ip=(user.role != "client"))


# ---- Admin API ----
import admin
import audit

audit.ensure()
app.include_router(admin.router)


# ================================================================ Broyat SOC
import pfsense_client
import thehive_client
from timeutil import parse_ts

STAFF = ("admin", "analyst")
_unblock_calls = defaultdict(deque)


def staff_only(user: User = Depends(auth.current_user)):
    """Admin or analyst. The client role (SME owner) never sees IPs or SOAR internals."""
    if user.role not in STAFF:
        raise HTTPException(status_code=403, detail="Not allowed")
    return user


def _can_see(user, client):
    return user.role == "admin" or client in auth.allowed_clients(user)


def _agent_ids(name):
    return [a["id"] for a in wazuh.client_agents(name) if a.get("id")]


@app.get("/config")
def config():
    # Only the demo flag: the UI shows a "DEMO DATA" badge. Nothing else is exposed.
    return {"demo": settings.DEMO_MODE}


@app.get("/health/upstreams", dependencies=[Depends(auth.admin_only)])
def health_upstreams():
    results = {}
    for ping in (wazuh.ping, thehive_client.ping, shuffle_client.ping, pfsense_client.ping):
        results.update(ping())
    if settings.DEMO_MODE:
        results = {k: ("demo" if v == "ok" else "demo: " + v) for k, v in results.items()}
    return {"demo": settings.DEMO_MODE, "systems": results, "firewall": settings.PFSENSE_NAME}


# Order matters: client_access (404 for a wrong client) runs before staff_only (403).
@app.get("/clients/{name}/top-attackers")
def top_attackers(
    name: str = Depends(auth.client_access),
    _: User = Depends(staff_only),
    hours: int = Query(24, ge=1, le=168),
):
    return wazuh.top_attackers(_agent_ids(name), hours)


@app.get("/clients/{name}/mitre")
def client_mitre(
    name: str = Depends(auth.client_access),
    hours: int = Query(24, ge=1, le=168),
    user: User = Depends(auth.current_user),
):
    return wazuh.top_mitre(_agent_ids(name), hours, min_level=CLIENT_MIN_LEVEL if user.role == "client" else 0)


@app.get("/clients/{name}/incidents")
def client_incidents(
    name: str = Depends(auth.client_access),
    _: User = Depends(staff_only),
    type: str = Query("alert", pattern=r"^(alert|case)$"),
    page: int = Query(0, ge=0, le=100),
    size: int = Query(25, ge=1, le=100),
):
    return {"type": type, "page": page, "size": size,
            "items": thehive_client.list_items(name, type, page, size)}


@app.get("/clients/{name}/incidents/summary")
def client_incidents_summary(name: str = Depends(auth.client_access)):
    # Counts only: safe for the client role.
    return thehive_client.counts(name)


@app.get("/soar/executions")
def soar_executions(
    limit: int = Query(20, ge=1, le=50),
    user: User = Depends(staff_only),
):
    if not _can_see(user, settings.SHUFFLE_CLIENT):
        return []
    return [{**e, "client": settings.SHUFFLE_CLIENT} for e in shuffle_client.recent_executions(limit)]


def _firewall_for(name):
    return name == settings.PFSENSE_CLIENT


@app.get("/clients/{name}/blocked")
def client_blocked(
    name: str = Depends(auth.client_access),
    user: User = Depends(auth.current_user),
):
    if not _firewall_for(name):
        return {"client": name, "firewall": None, "configured": False, "count": 0,
                "items": [], "can_unblock": False}
    ips = pfsense_client.blocked_ips()
    staff = user.role in STAFF
    return {
        "client": name, "firewall": settings.PFSENSE_NAME, "configured": True,
        "count": len(ips),
        "items": [{"ip": ip} for ip in ips] if staff else [],  # client role: count only, no IPs
        "can_unblock": user.role == "admin",
    }


@app.delete("/clients/{name}/blocked/{ip}")
def client_unblock(
    ip: str = Path(..., max_length=45),
    name: str = Depends(auth.client_access),
    user: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    _throttle_key(_unblock_calls, user.username, limit=5, window=60)
    if not _firewall_for(name):
        raise HTTPException(status_code=404, detail="No firewall for this client")
    try:
        clean = pfsense_client.clean_ip(ip)
    except pfsense_client.InvalidIP:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if clean not in pfsense_client.blocked_ips():
        raise HTTPException(status_code=404, detail="That IP is not in the blocklist")
    try:
        pfsense_client.unblock(clean)
    except UpstreamError as e:
        audit.record(db, user.username, "firewall.unblock_failed", clean,
                     f"client={name} firewall={settings.PFSENSE_NAME}")
        raise e
    audit.record(db, user.username, "firewall.unblock", clean,
                 f"client={name} firewall={settings.PFSENSE_NAME} table={pfsense_client.TABLE}")
    log.info("unblock user=%s client=%s ip=%s", user.username, name, clean)
    return {"unblocked": clean, "client": name, "firewall": settings.PFSENSE_NAME}


def _throttle_key(store, key, limit, window):
    now = time.time()
    q = store[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests, slow down")
    q.append(now)


# ---- Attack story: one timeline for an attacker IP ----
def _collapse(alerts, gap=1800):
    """Alerts of the same rule on the same machine become one detection event with a count.
    A new event starts after a quiet gap of 30 minutes."""
    events, open_ = [], {}
    for a in alerts:
        key = (a.get("rule_id"), a.get("agent"))
        t = parse_ts(a.get("time"))
        ev = open_.get(key)
        last = parse_ts(ev["time_last"]) if ev else None
        if ev and t and last and (t - last).total_seconds() <= gap:
            ev["count"] += 1
            ev["time_last"] = a.get("time")
            continue
        ev = {
            "type": "detection", "time": a.get("time"), "time_last": a.get("time"), "count": 1,
            "rule_id": a.get("rule_id"), "level": a.get("level"), "description": a.get("description"),
            "mitre": a.get("mitre") or [], "mitre_names": a.get("mitre_names") or [],
            "agent": a.get("agent"), "kind": a.get("kind"),
        }
        open_[key] = ev
        events.append(ev)
    return events


def _step_time(run, *words):
    """End time of the first successful workflow step whose label/app mentions one of the words."""
    for st in run.get("steps") or []:
        text = f"{st.get('label')} {st.get('app')}".lower()
        if any(w in text for w in words) and st.get("status") == "SUCCESS":
            return st.get("ended_at")
    return None


def _sort_key(e):
    d = parse_ts(e.get("time"))
    return (d is None, d.timestamp() if d else 0)


@app.get("/story/{ip}")
def attack_story(
    ip: str = Path(..., max_length=45),
    hours: int = Query(72, ge=1, le=168),
    user: User = Depends(staff_only),
):
    try:
        ip = pfsense_client.clean_ip(ip)
    except pfsense_client.InvalidIP:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    errors, events = {}, []
    admin = user.role == "admin"
    clients = set(settings.THEHIVE_CLIENT_TAGS) if admin else set(auth.allowed_clients(user))

    alerts = []
    try:
        if admin:
            clients |= {c["name"] for c in wazuh.list_clients() if c.get("name") != "default"}
            ids = None
        else:
            ids = sorted({i for c in clients for i in _agent_ids(c)})
        alerts = wazuh.alerts_for_ip(ip, ids, hours)
        events += _collapse(alerts)
    except UpstreamError as e:
        errors[e.system] = e.detail

    runs = []
    if _can_see(user, settings.SHUFFLE_CLIENT):
        try:
            runs = [r for r in shuffle_client.recent_executions(50) if r["ip"] == ip]
            for r in runs:
                events.append({"type": "automation", "time": r["started_at"], "time_end": r["ended_at"],
                               "result": r["result"], "workflow": r["workflow"], "steps": r["steps"],
                               "execution_id": r["id"]})
                if r["result"] == "success":
                    tg = _step_time(r, "telegram")
                    events.append({"type": "notify", "time": tg or r["ended_at"], "channel": "Telegram",
                                   "via": "SOAR workflow", "confirmed": r["notified"]})
        except UpstreamError as e:
            errors[e.system] = e.detail

    blocked = None
    if _can_see(user, settings.PFSENSE_CLIENT):
        try:
            blocked = ip in pfsense_client.blocked_ips()
            if blocked:
                ok = sorted((r for r in runs if r["result"] == "success"), key=lambda r: r["started_at"] or "")
                t_block = (_step_time(ok[0], "block", "pfsense") or ok[0]["ended_at"]) if ok else None
                events.append({"type": "block", "time": t_block,
                               "time_inferred": True, "firewall": settings.PFSENSE_NAME,
                               "table": pfsense_client.TABLE, "blocked_now": True})
        except UpstreamError as e:
            errors[e.system] = e.detail

    seen = set()
    for c in sorted(clients):
        try:
            for it in thehive_client.items_for_ip(c, ip, hours):
                if it["id"] in seen:
                    continue
                seen.add(it["id"])
                events.append({**it, "type": "thehive_" + it["type"], "kind": it["type"],
                               "time": it["created_at"]})
        except UpstreamError as e:
            errors[e.system] = e.detail
            break

    events.sort(key=_sort_key)
    levels = [a.get("level") or 0 for a in alerts]
    return {
        "ip": ip, "hours": hours, "blocked": blocked, "firewall": settings.PFSENSE_NAME,
        "summary": {
            "detections": len(alerts),
            "max_level": max(levels) if levels else None,
            "first_seen": alerts[0].get("time") if alerts else None,
            "last_seen": alerts[-1].get("time") if alerts else None,
            "agents": sorted({a.get("agent") for a in alerts if a.get("agent")}),
            "mitre": sorted({m for a in alerts for m in (a.get("mitre") or [])}),
        },
        "events": events,
        "errors": errors,
    }
