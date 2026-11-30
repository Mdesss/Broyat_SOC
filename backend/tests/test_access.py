"""Client access isolation and client-role redaction."""
import ipaddress
import re

import pytest

import wazuh_client

CLIENT_PATHS = [  # every per-client GET path
    "/agents", "/alerts", "/summary", "/status", "/timeline", "/machines", "/top-attackers",
    "/mitre", "/incidents?type=alert", "/incidents/summary", "/blocked",
]


@pytest.mark.parametrize("user", ["clientb", "analyst"])
@pytest.mark.parametrize("path", CLIENT_PATHS)
def test_other_client_is_404(as_user, user, path):
    """A client-b user can't read client-a, and gets 404 (not 403) so names can't be probed."""
    r = as_user(user).get("/clients/client-a" + path)
    assert r.status_code == 404, (user, path, r.status_code)
    r = as_user(user).get("/clients/does-not-exist" + path)
    assert r.status_code == 404


def test_unblock_other_client_is_404_before_role_check(as_user):
    assert as_user("clientb").delete("/clients/client-a/blocked/172.20.10.3").status_code == 404


def test_client_list_only_own(as_user):
    assert [c["name"] for c in as_user("clientb").get("/clients").json()] == ["client-b"]
    assert [c["name"] for c in as_user("analyst-a").get("/clients").json()] == ["client-a"]


def test_alerts_only_own_machines(as_user):
    b = as_user("analyst").get("/clients/client-b/alerts?limit=100&min_level=0").json()
    a = as_user("analyst-a").get("/clients/client-a/alerts?limit=100&min_level=0").json()
    assert b and a
    assert {x["agent"] for x in b} <= {"DESKTOP-CLIENTB", "ubuntu", "clientb-fileserver"}
    assert {x["agent"] for x in a} == {"clienta-pos"}


def test_analyst_of_other_client_sees_no_client_b_soar_or_firewall(as_user):
    assert as_user("analyst-a").get("/soar/executions").json() == []
    s = as_user("analyst-a").get("/story/172.20.10.3").json()
    assert s["events"] == [] and s["blocked"] is None


@pytest.mark.parametrize("path", [
    "/clients/client-b/top-attackers", "/clients/client-b/incidents?type=alert",
    "/clients/client-b/incidents?type=case", "/soar/executions", "/story/172.20.10.3",
    "/agents", "/alerts", "/admin/users", "/health/upstreams",
])
def test_client_role_forbidden(as_user, path):
    assert as_user("clientb").get(path).status_code in (403,), path


def test_client_role_cannot_unblock(as_user):
    assert as_user("clientb").delete("/clients/client-b/blocked/172.20.10.3").status_code == 403
    assert as_user("analyst").delete("/clients/client-b/blocked/172.20.10.3").status_code == 403
    assert len(as_user("admin").get("/clients/client-b/blocked").json()["items"]) == 3


def test_client_alerts_are_allowlisted(as_user):
    alerts = as_user("clientb").get("/clients/client-b/alerts?limit=100&min_level=0").json()
    assert alerts
    for a in alerts:
        assert set(a) <= set(wazuh_client.CLIENT_SAFE), set(a) - set(wazuh_client.CLIENT_SAFE)
        assert "srcip" not in a and "rule_id" not in a and "log" not in a
        assert a["level"] >= 7  # client role never sees below level 7


def test_client_blocked_is_count_only(as_user):
    b = as_user("clientb").get("/clients/client-b/blocked").json()
    assert b["count"] == 3 and b["items"] == [] and b["can_unblock"] is False


def test_client_machines_have_no_ip(as_user):
    for m in as_user("clientb").get("/clients/client-b/machines").json():
        assert "ip" not in m and "agent_version" not in m
    for a in as_user("clientb").get("/clients/client-b/agents").json():
        assert "ip" not in a and "registerIP" not in a


_IP = re.compile(r"[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*")


def _ips_in(text):
    found = set()
    for tok in _IP.findall(text):
        for core in (tok, tok.strip(".:")):
            try:
                ip = ipaddress.ip_address(core)
            except ValueError:
                continue
            found.add(str(ip))
            break
    return found


def test_no_ip_anywhere_in_client_responses(as_user):
    """Scan the raw JSON of every page a client user can open: no IP address at all."""
    u = as_user("clientb")
    paths = ["/me", "/clients"] + ["/clients/client-b" + p for p in (
        "/agents", "/alerts?limit=100&min_level=0", "/alerts?limit=100&category=posture",
        "/summary", "/status", "/timeline", "/machines", "/mitre", "/incidents/summary", "/blocked")]
    for p in paths:
        r = u.get(p)
        assert r.status_code == 200, p
        assert not _ips_in(r.text), (p, _ips_in(r.text))


def test_hide_ips():
    assert wazuh_client.hide_ips("SSH brute force from 172.20.10.3") == "SSH brute force from [hidden]"
    assert wazuh_client.hide_ips("from 2001:db8::1, ok") == "from [hidden], ok"
    assert wazuh_client.hide_ips("at 10:20:30 on Windows 10.0.19045") == "at 10:20:30 on Windows 10.0.19045"
    assert wazuh_client.hide_ips(None) is None


def test_client_chart_and_mitre_use_level_7(as_user):
    """The client's chart and MITRE list count the same level 7+ alerts as its KPI."""
    s = as_user("clientb").get("/clients/client-b/summary").json()
    tl = as_user("clientb").get("/clients/client-b/timeline?hours=24").json()
    assert sum(x["n"] for x in tl) <= s["critical"] + s["high"] + s["medium"]
    staff_tl = as_user("analyst").get("/clients/client-b/timeline?hours=24").json()
    assert sum(x["n"] for x in staff_tl) > sum(x["n"] for x in tl)
    ids = {m["id"] for m in as_user("clientb").get("/clients/client-b/mitre").json()}
    assert "T1110.001" not in ids  # only on level-5 alerts
    assert "T1110" in ids and "T1190" in ids
