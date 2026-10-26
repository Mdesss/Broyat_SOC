import os

import requests
import urllib3

# Lab only: Wazuh uses self-signed certs. We'll verify properly on the real server.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_API = "https://localhost:55000"
INDEXER = "https://localhost:9200"


def get_token():
    r = requests.post(
        f"{WAZUH_API}/security/user/authenticate?raw=true",
        auth=(os.environ["WAZUH_API_USER"], os.environ["WAZUH_API_PASSWORD"]),
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return r.text


def _call(method, path, **kwargs):
    r = requests.request(
        method,
        f"{WAZUH_API}{path}",
        headers={"Authorization": f"Bearer {get_token()}"},
        verify=False,
        timeout=10,
        **kwargs,
    )
    r.raise_for_status()
    return r.json()


def list_agents():
    return _call("GET", "/agents")["data"]["affected_items"]


def list_clients():
    items = _call("GET", "/groups")["data"]["affected_items"]
    return [{"name": g["name"], "agents": g.get("count", 0)} for g in items]


def create_client(name):
    return _call("POST", "/groups", json={"group_id": name})


def client_agents(name):
    return _call("GET", f"/groups/{name}/agents")["data"]["affected_items"]


def assign_agent(agent_id, name):
    return _call("PUT", f"/agents/{agent_id}/group/{name}")


def latest_alerts(n=5, agent_ids=None):
    # A client with no agents must return nothing, never everything.
    if agent_ids is not None and not agent_ids:
        return []
    query = (
        {"match_all": {}}
        if agent_ids is None
        else {"terms": {"agent.id": agent_ids}}
    )
    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": query,
    }
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return [h["_source"] for h in r.json()["hits"]["hits"]]
