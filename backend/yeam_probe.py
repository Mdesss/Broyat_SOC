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


def list_agents(token):
    r = requests.get(
        f"{WAZUH_API}/agents",
        headers={"Authorization": f"Bearer {token}"},
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["data"]["affected_items"]


def latest_alerts(n=5):
    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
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


if __name__ == "__main__":
    print("== Agents ==")
    for a in list_agents(get_token()):
        print(f'{a["id"]}  {a["name"]}  {a["status"]}')

    print("\n== Latest alerts ==")
    for al in latest_alerts():
        print(
            al.get("timestamp"),
            "| level", al["rule"]["level"],
            "|", al["agent"]["name"],
            "|", al["rule"]["description"],
        )
