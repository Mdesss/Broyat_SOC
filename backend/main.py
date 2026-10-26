import requests
from fastapi import FastAPI, Path, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import wazuh_client as wazuh

# Strict patterns: names and IDs end up inside Wazuh API URLs,
# so we only accept boring, safe characters.
CLIENT_NAME = r"^[a-z0-9-]{1,40}$"
AGENT_ID = r"^[0-9]{3,6}$"
CATEGORY = r"^(threats|posture)$"

app = FastAPI(title="Yeam Ops API", version="0.3.0")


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


@app.get("/agents")
def agents():
    return wazuh.list_agents()


@app.get("/alerts")
def alerts(
    limit: int = Query(20, ge=1, le=100),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
):
    return wazuh.latest_alerts(limit, min_level=min_level, category=category)


@app.get("/clients")
def clients():
    return wazuh.list_clients()


@app.post("/clients", status_code=201)
def add_client(body: NewClient):
    wazuh.create_client(body.name)
    return {"created": body.name}


@app.get("/clients/{name}/agents")
def client_agents(name: str = Path(..., pattern=CLIENT_NAME)):
    return wazuh.client_agents(name)


@app.put("/clients/{name}/agents/{agent_id}")
def assign_agent(
    name: str = Path(..., pattern=CLIENT_NAME),
    agent_id: str = Path(..., pattern=AGENT_ID),
):
    wazuh.assign_agent(agent_id, name)
    return {"client": name, "agent": agent_id, "assigned": True}


@app.get("/clients/{name}/alerts")
def client_alerts(
    name: str = Path(..., pattern=CLIENT_NAME),
    limit: int = Query(20, ge=1, le=100),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    return wazuh.latest_alerts(limit, agent_ids=ids, min_level=min_level, category=category)
