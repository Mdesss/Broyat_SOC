"""pfSense: IP validation, command template safety, unblock flow, throttling, audit."""
import pytest

import pfsense_client as pf
from db import AuditLog, SessionLocal

C = "/clients/client-b/blocked"


def test_show_template_is_fixed():
    assert pf.build_command("show") == "pfctl -t wazuh_blocklist -T show"


@pytest.mark.parametrize("raw,canonical", [
    ("172.20.10.3", "172.20.10.3"),
    (" 203.0.113.45 ", "203.0.113.45"),
    ("2001:DB8::0001", "2001:db8::1"),
    ("::ffff:10.0.0.1", "::ffff:10.0.0.1"),
])
def test_delete_template_uses_reserialized_ip(raw, canonical):
    assert pf.build_command("delete", raw) == f"pfctl -t wazuh_blocklist -T delete {canonical}"


@pytest.mark.parametrize("raw", [
    "", " ", "abc", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4",
    "1.2.3.4; reboot", "1.2.3.4 && pfctl -d", "1.2.3.4|sh", "$(id)", "`id`", "1.2.3.4\n-T flush",
    "1.2.3.0/24", "fe80::1%eth0", "fe80::1%25eth0", "-T flush", "1.2.3.4 -T flush",
    "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1", "x" * 100, None, 1234,
])
def test_invalid_ips_refused(raw):
    with pytest.raises(pf.InvalidIP):
        pf.clean_ip(raw)
    with pytest.raises(ValueError):
        pf.build_command("delete", raw)


@pytest.mark.parametrize("action", ["add", "flush", "kill", "show; reboot", "", None, "DELETE"])
def test_no_other_commands(action):
    with pytest.raises(ValueError):
        pf.build_command(action, "1.2.3.4")


def test_admin_unblock_flow_and_audit(as_user):
    admin = as_user("admin")
    r = admin.delete(C + "/172.20.10.3")
    assert r.status_code == 200, r.text
    assert r.json() == {"unblocked": "172.20.10.3", "client": "client-b", "firewall": "P2"}
    assert "172.20.10.3" not in {i["ip"] for i in admin.get(C).json()["items"]}
    with SessionLocal() as db:
        row = db.query(AuditLog).filter_by(action="firewall.unblock").order_by(AuditLog.id.desc()).first()
    assert row is not None and row.actor == "admin" and row.target == "172.20.10.3"
    assert "client=client-b" in row.detail
    # and the admin audit page shows it
    assert any(a["action"] == "firewall.unblock" for a in admin.get("/admin/audit").json())


@pytest.mark.parametrize("bad", ["1.2.3.4;reboot", "fe80::1%eth0", "not-an-ip", "0.0.0.0", "127.0.0.1"])
def test_unblock_invalid_ip_422(as_user, bad):
    assert as_user("admin").delete(C + "/" + bad).status_code == 422


def test_unblock_ip_not_in_list_404(as_user):
    assert as_user("admin").delete(C + "/198.18.0.9").status_code == 404


def test_unblock_client_without_firewall_404(as_user):
    assert as_user("admin").delete("/clients/client-a/blocked/172.20.10.3").status_code == 404


def test_unblock_throttled(as_user):
    admin = as_user("admin")
    codes = [admin.delete(C + "/198.18.0.9").status_code for _ in range(6)]
    assert codes[:5] == [404] * 5 and codes[5] == 429


def test_blocklist_parsing_ignores_junk(monkeypatch):
    monkeypatch.setattr(pf, "_run", lambda cmd: "   1.2.3.4\nNo ALTQ support in kernel\n   10.0.0.0/8\n   2001:db8::1\n\n")
    assert pf.blocked_ips() == ["1.2.3.4", "2001:db8::1"]


def test_unblock_failure_is_audited_and_502(as_user, monkeypatch):
    import settings
    admin = as_user("admin")
    real = pf.blocked_ips

    def flaky_unblock(ip):
        settings.MOCK_FAIL = {"pfsense"}
        return pf._run(pf.build_command("delete", ip))

    monkeypatch.setattr(pf, "blocked_ips", real)
    monkeypatch.setattr(pf, "unblock", flaky_unblock)
    r = admin.delete(C + "/203.0.113.45")
    assert r.status_code == 502 and r.json() == {"detail": "Can't reach pfSense"}
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(action="firewall.unblock_failed", target="203.0.113.45").count() == 1
