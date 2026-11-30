"""Mocks have the RAW upstream format; parsing tolerates missing fields; outages are clean 502s."""
import datetime as dt

import pytest

import mockapi
import settings
import shuffle_client
import thehive_client
import wazuh_client


def test_mock_formats_are_raw_upstream_shapes():
    idx = mockapi.load("wazuh_indexer_alerts")
    assert idx["hits"]["hits"][0]["_source"]["rule"]["id"]
    assert "@timestamp" in idx["hits"]["hits"][0]["_source"]
    assert mockapi.load("wazuh_api_agents")["data"]["affected_items"][0]["id"] == "000"
    assert isinstance(mockapi.load("thehive_alerts"), list)
    assert mockapi.load("thehive_cases")[0]["_type"] == "Case"
    ex = mockapi.load("shuffle_executions_10e929ab-c4fb-4942-a813-aa67a2a63ac9")
    assert isinstance(ex, list) and ex[0]["status"] in ("FINISHED", "ABORTED")
    pf = mockapi.load("pfsense_blocklist_show")
    assert pf["code"] == 200 and "172.20.10.3" in pf["data"]["output"]


def test_mock_timestamps_are_live():
    """Timestamps are shifted at load time: the newest alert is within the last hour."""
    src = mockapi.load("wazuh_indexer_alerts")["hits"]["hits"]
    newest = max(mockapi.parse_ts(h["_source"]["@timestamp"]) for h in src)
    age = dt.datetime.now(dt.timezone.utc) - newest
    assert dt.timedelta(0) <= age < dt.timedelta(hours=1)
    # Wazuh's own '+0000' form and the syslog date inside full_log were shifted too
    h = src[0]["_source"]
    assert h["timestamp"].endswith("+0000")


def test_attack_story_times_match_across_systems():
    alert = next(h["_source"] for h in mockapi.load("wazuh_indexer_alerts")["hits"]["hits"]
                 if h["_source"]["rule"]["id"] == "100100" and h["_source"]["data"]["srcip"] == "172.20.10.3")
    ex = shuffle_client.executions("10e929ab-c4fb-4942-a813-aa67a2a63ac9")
    run = next(e for e in ex if e["ip"] == "172.20.10.3")
    t_alert = mockapi.parse_ts(alert["timestamp"])
    t_run = mockapi.parse_ts(run["started_at"])
    assert dt.timedelta(0) < t_run - t_alert < dt.timedelta(seconds=10)


def test_tolerant_parsing_on_empty_documents():
    assert wazuh_client._slim({})["level"] is None
    assert wazuh_client._slim({"rule": None, "data": None, "agent": None})["mitre"] == []
    assert thehive_client._slim("case", {})["tags"] == []
    assert shuffle_client._slim({}, "x")["result"] == "unknown"
    assert wazuh_client._items({}) == [] and wazuh_client._hits({"hits": None}) == []


@pytest.mark.parametrize("arg,ip", [
    ('{"all_fields": {"data": {"srcip": "172.20.10.3"}}}', "172.20.10.3"),
    ('{"data": {"srcip": "203.0.113.45"}}', "203.0.113.45"),
    ('{"srcip": "2001:db8::1"}', "2001:db8::1"),
    ("plain text from 192.0.2.77 here", "192.0.2.77"),
    ('{"all_fields": {"data": {"srcip": "evil; rm -rf"}}}', None),
    ("", None), (None, None),
])
def test_attacker_ip_from_execution_argument(arg, ip):
    assert shuffle_client.attacker_ip(arg) == ip


def test_shuffle_v2_shape_is_accepted(monkeypatch):
    raw = mockapi.load("shuffle_executions_10e929ab-c4fb-4942-a813-aa67a2a63ac9")
    monkeypatch.setattr(mockapi, "load", lambda name: {"executions": raw, "cursor": ""})
    assert len(shuffle_client.executions("10e929ab-c4fb-4942-a813-aa67a2a63ac9")) == len(raw)


@pytest.mark.parametrize("system,path,name", [
    ("thehive", "/clients/client-b/incidents?type=alert", "TheHive"),
    ("shuffle", "/soar/executions", "Shuffle"),
    ("pfsense", "/clients/client-b/blocked", "pfSense"),
    ("indexer", "/clients/client-b/summary", "Wazuh indexer"),
    ("wazuh", "/clients/client-b/status", "Wazuh"),
])
def test_upstream_outage_is_clean_502(as_user, monkeypatch, system, path, name):
    monkeypatch.setattr(settings, "MOCK_FAIL", {system})
    wazuh_client._tok["v"] = None  # force a fresh Wazuh login
    r = as_user("admin").get(path)
    assert r.status_code == 502
    assert r.json() == {"detail": f"Can't reach {name}"}


def test_one_outage_does_not_break_other_widgets(as_user, monkeypatch):
    monkeypatch.setattr(settings, "MOCK_FAIL", {"thehive"})
    admin = as_user("admin")
    assert admin.get("/clients/client-b/incidents/summary").status_code == 502
    for p in ("/clients/client-b/summary", "/clients/client-b/blocked", "/soar/executions"):
        assert admin.get(p).status_code == 200, p
    story = admin.get("/story/172.20.10.3").json()  # partial story, with the error named
    assert story["errors"] == {"TheHive": "Can't reach TheHive"}
    assert any(e["type"] == "detection" for e in story["events"])


def test_health_shows_simulated_outage(as_user, monkeypatch):
    monkeypatch.setattr(settings, "MOCK_FAIL", {"pfsense"})
    h = as_user("admin").get("/health/upstreams").json()
    assert h["systems"]["pfSense"] == "demo: Can't reach pfSense"
    assert h["systems"]["TheHive"] == "demo"


def test_upstream_http_error_status(monkeypatch, as_user):
    monkeypatch.setattr(mockapi, "thehive", lambda *a, **k: mockapi.MockResponse(401, {"type": "AuthenticationError"}))
    r = as_user("admin").get("/clients/client-b/incidents?type=case")
    assert r.status_code == 502 and r.json() == {"detail": "TheHive returned an error (status 401)"}


def test_upstream_bad_json(monkeypatch, as_user):
    monkeypatch.setattr(mockapi, "thehive", lambda *a, **k: mockapi.MockResponse(200, text="<html>login</html>"))
    r = as_user("admin").get("/clients/client-b/incidents?type=case")
    assert r.status_code == 502 and "could not read" in r.json()["detail"]


def test_notifier_does_nothing_in_demo(monkeypatch):
    import notifier
    import requests

    def boom(*a, **k):
        raise AssertionError("network call in demo mode")

    monkeypatch.setattr(requests, "post", boom)
    assert notifier.tg("sendMessage", chat_id=1, text="x") is None


def test_notifier_hides_ips_for_client_chats():
    import notifier
    a = {"level": 10, "agent": "ubuntu", "description": "SSH brute force from 172.20.10.3"}
    assert "172.20.10.3" in notifier.fmt(a, {"client-b"}, staff=True)
    assert "172.20.10.3" not in notifier.fmt(a, {"client-b"}, staff=False)
    assert notifier.fmt(a, {"client-b"}).startswith("🟠 Broyat SOC alert")


def test_respond_endpoints_still_guarded(client, as_user):
    # webhooks are not configured in tests: a clean 502, never a crash
    r = as_user("analyst").post("/respond/lookup", json={"client": "client-b", "ip": "8.8.8.8"})
    assert r.status_code == 502
    assert as_user("clientb").post("/respond/lookup", json={"client": "client-b", "ip": "8.8.8.8"}).status_code == 403
    r = client.post("/respond/callback", json={"request_id": "0" * 36, "score": 1})
    assert r.status_code == 401
