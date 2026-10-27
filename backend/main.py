import requests
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import auth
import ratelimit
import wazuh_client as wazuh
from db import User, get_db, init_db

CLIENT_NAME = auth.CLIENT_NAME
AGENT_ID = r"^[0-9]{3,6}$"
CATEGORY = r"^(threats|posture)$"
CLIENT_MIN_LEVEL = 7  # the client role never sees alerts below this level

init_db()
auth.secret()  # refuse to start if there is no signing secret

app = FastAPI(title="Yeam Ops API", version="0.4.0")


@app.exception_handler(requests.HTTPError)
async def wazuh_error(request, exc):
    code = exc.response.status_code if exc.response is not None else "unknown"
    return JSONResponse(
        status_code=502,
        content={"detail": f"Wazuh returned an error (status {code})"},
    )


class NewClient(BaseModel):
    name: str = Field(pattern=CLIENT_NAME)


@app.get("/health")
def health():
    return {"status": "ok", "service": "yeam-ops"}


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
def client_agents(name: str = Depends(auth.client_access)):
    return wazuh.client_agents(name)


@app.put(
    "/clients/{name}/agents/{agent_id}",
    dependencies=[Depends(auth.admin_only)],
)
def assign_agent(
    name: str = Path(..., pattern=CLIENT_NAME),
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
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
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
