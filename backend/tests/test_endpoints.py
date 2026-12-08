"""Every endpoint answers 200 with the final response shape (DEMO_MODE)."""
import pytest

import settings

C = "/clients/client-b"


def keys(obj, *names):
    missing = [n for n in names if n not in obj]
    assert not missing, f"missing keys {missing} in {sorted(obj)}"


def test_public(client):
    assert client.get("/health").json() == {"status": "ok", "service": "broyat-soc"}
    assert client.get("/config").json() == {"demo": True}
    r = client.get("/app/")
    assert r.status_code == 200
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "font-src 'self'" in csp and "unsafe-inline" not in csp


def test_login_rejects_bad_password(client):
    assert client.post("/login", data={"username": "admin", "password": "nope-nope-nope"}).status_code == 401


def test_requires_token(client):
    for path in ("/me", f"{C}/alerts", "/soar/executions", "/story/172.20.10.3", f"{C}/blocked"):
        assert client.get(path).status_code == 401, path


def test_me_and_clients(as_user):
    me = as_user("admin").get("/me").json()
    assert me["role"] == "admin"
    clients = as_user("admin").get("/clients").json()
    names = {c["name"] for c in clients}
    assert {"client-a", "client-b"} <= names
    b = next(c for c in clients if c["name"] == "client-b")
    keys(b, "name", "agents", "display")
    assert b["agents"] == 3  # 001, 002, 005 approved; 004 is pending


@pytest.mark.parametrize("path", [
    "/agents", "/alerts?limit=5", f"{C}/agents", f"{C}/alerts?limit=5", f"{C}/status",
    f"{C}/machines", f"{C}/timeline?hours=24", "/admin/users", "/admin/audit", "/admin/pending",
])
def test_existing_endpoints_still_work(as_user, path):
    r = as_user("admin").get(path)
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


def test_summary_shape(as_user):
    s = as_user("admin").get(f"{C}/summary?hours=24").json()
    keys(s, "critical", "high", "medium", "low", "hours")
    assert s["critical"] >= 1 and s["high"] >= 1  # level 12 SQLi + level 10 brute force


def test_timeline_shape(as_user):
    t = as_user("admin").get(f"{C}/timeline?hours=24").json()
    assert len(t) == 24 and all(set(x) == {"t", "n"} for x in t)
    assert sum(x["n"] for x in t) > 50


def test_alert_fields(as_user):
    alerts = as_user("admin").get(f"{C}/alerts?limit=100&min_level=10&category=threats").json()
    assert alerts and all(a["level"] >= 10 for a in alerts)
    a = alerts[0]
    keys(a, "id", "time", "agent", "level", "rule_id", "description", "mitre", "mitre_names",
         "srcip", "kind", "groups")
    custom = [x for x in alerts if x["rule_id"] == "100100"]
    assert custom and custom[0]["srcip"] == "172.20.10.3" and custom[0]["mitre"] == ["T1110"]
    assert custom[0]["mitre_names"] == ["Brute Force"]


def test_pending_machine(as_user):
    p = as_user("admin").get("/admin/pending").json()
    assert [m["agent_id"] for m in p] == ["004"]


def test_top_attackers(as_user):
    top = as_user("analyst").get(f"{C}/top-attackers?hours=24").json()
    assert 1 <= len(top) <= 10
    keys(top[0], "ip", "count", "max_level", "last_seen")
    ips = {t["ip"]: t for t in top}
    assert "172.20.10.3" in ips and "203.0.113.45" in ips
    assert ips["203.0.113.45"]["max_level"] == 12
    assert top == sorted(top, key=lambda t: -t["count"])


def test_mitre(as_user):
    m = as_user("analyst").get(f"{C}/mitre?hours=24").json()
    ids = {x["id"]: x for x in m}
    for tid in ("T1110", "T1190", "T1595.003"):
        assert tid in ids
    assert ids["T1110"]["name"] == "Brute Force"
    keys(m[0], "id", "name", "count", "max_level")


@pytest.mark.parametrize("kind", ["alert", "case"])
def test_incidents(as_user, kind):
    r = as_user("analyst").get(f"{C}/incidents?type={kind}")
    assert r.status_code == 200
    body = r.json()
    keys(body, "type", "page", "size", "items")
    assert body["items"]
    it = body["items"][0]
    keys(it, "id", "number", "title", "severity", "severity_label", "status", "tags",
         "created_at", "observables", "link")
    assert all("client-b" in i["tags"] for i in body["items"])
    created = [i["created_at"] for i in body["items"]]
    assert created == sorted(created, reverse=True)  # newest first
    if kind == "case":
        assert it["severity"] == 3 and it["number"] == 12 and it["link"].endswith("/details")


def test_incidents_pagination(as_user):
    p0 = as_user("analyst").get(f"{C}/incidents?type=case&page=0&size=1").json()["items"]
    p1 = as_user("analyst").get(f"{C}/incidents?type=case&page=1&size=1").json()["items"]
    assert len(p0) == 1 and len(p1) == 1 and p0[0]["id"] != p1[0]["id"]


def test_incident_summary(as_user):
    s = as_user("clientb").get(f"{C}/incidents/summary").json()
    assert set(s) == {"alerts_total", "alerts_open", "alerts_24h", "cases_total", "cases_open", "cases_24h"}
    assert s["cases_open"] == 1 and s["cases_total"] == 2


def test_soar_executions(as_user):
    ex = as_user("analyst").get("/soar/executions").json()
    assert len(ex) == 4
    keys(ex[0], "id", "workflow", "status", "result", "started_at", "ended_at", "ip", "steps", "client")
    assert {e["result"] for e in ex} == {"success", "failed"}
    assert {e["workflow"] for e in ex} == {"SSH brute force", "Web attack - 2 layer response"}
    assert any(e["ip"] == "172.20.10.3" and e["result"] == "success" for e in ex)


def test_soar_never_leaks_authorization(as_user):
    text = as_user("admin").get("/soar/executions").text
    assert "authorization" not in text.lower()


def test_blocked(as_user):
    b = as_user("analyst").get(f"{C}/blocked").json()
    keys(b, "client", "firewall", "configured", "count", "items", "can_unblock")
    assert b["firewall"] == "P2" and b["count"] == 3 and b["can_unblock"] is False
    assert {i["ip"] for i in b["items"]} == {"172.20.10.3", "198.51.100.23", "203.0.113.45"}
    assert as_user("admin").get(f"{C}/blocked").json()["can_unblock"] is True


def test_blocked_other_client_has_no_firewall(as_user):
    b = as_user("admin").get("/clients/client-a/blocked").json()
    assert b["configured"] is False and b["items"] == [] and b["count"] == 0


def test_story_ssh(as_user):
    s = as_user("analyst").get("/story/172.20.10.3").json()
    keys(s, "ip", "hours", "blocked", "firewall", "summary", "events", "errors")
    assert s["blocked"] is True and s["errors"] == {}
    types = [e["type"] for e in s["events"]]
    for t in ("detection", "automation", "block", "thehive_alert", "notify"):
        assert t in types, t
    # the story is in time order: detection first, then automation, block, TheHive, Telegram
    order = [types.index(t) for t in ("detection", "automation", "block", "thehive_alert", "notify")]
    assert order == sorted(order)
    rules = [e["rule_id"] for e in s["events"] if e["type"] == "detection"]
    assert "100100" in rules and "5712" in rules
    assert sum(e["count"] for e in s["events"] if e["type"] == "detection") == s["summary"]["detections"]


def test_story_web_ends_in_case(as_user):
    s = as_user("admin").get("/story/203.0.113.45").json()
    types = [e["type"] for e in s["events"]]
    assert "thehive_case" in types and s["blocked"] is True
    case = next(e for e in s["events"] if e["type"] == "thehive_case")
    assert case["severity"] == 3
    assert any(e.get("rule_id") == "100211" and e["level"] == 12 for e in s["events"])


def test_story_failed_automation(as_user):
    s = as_user("admin").get("/story/192.0.2.77").json()
    assert s["blocked"] is False
    assert any(e["type"] == "automation" and e["result"] == "failed" for e in s["events"])
    assert not any(e["type"] in ("block", "notify") for e in s["events"])


def test_story_unknown_ip_is_empty(as_user):
    s = as_user("admin").get("/story/198.18.0.1").json()
    assert s["events"] == [] and s["summary"]["detections"] == 0 and s["blocked"] is False


def test_story_rejects_bad_ip(as_user):
    assert as_user("admin").get("/story/not-an-ip").status_code == 422
    assert as_user("admin").get("/story/1.2.3.4;id").status_code == 422


def test_health_upstreams(as_user):
    h = as_user("admin").get("/health/upstreams").json()
    assert h["demo"] is True
    assert set(h["systems"]) == {"Wazuh", "Wazuh indexer", "TheHive", "Shuffle", "pfSense"}
    assert set(h["systems"].values()) == {"demo"}
    assert h["firewall"] == settings.PFSENSE_NAME  # top-bar label (e.g. "P2")
    assert as_user("analyst").get("/health/upstreams").status_code == 403
