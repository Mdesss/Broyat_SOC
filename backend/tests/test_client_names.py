"""Client names = real Wazuh group names (e.g. "Client_Bunna"), not only "client-b" style."""
import argparse
import json
import time

import pytest

import auth
import manage
import mockapi
import settings
from db import ApprovedAgent, SessionLocal, User, UserClient

REAL = "Client_Bunna"  # same shape as the lab's real Wazuh group (capital letters + "_")


@pytest.mark.parametrize("name", ["Client_Bunna", "ClientBunna", "client-b", "client.b", "B", "a" * 40, ".hidden"])
def test_valid_client_names(name):
    assert auth.valid_client_name(name)


@pytest.mark.parametrize("name", ["", ".", "..", "...", "a" * 41, "Client Bunna", "a/b", "a%2Fb", "ក", None])
def test_invalid_client_names(name):
    assert not auth.valid_client_name(name)


def test_route_accepts_real_style_name(as_user):
    # Passes validation (no 422), then the normal "not your client" 404.
    assert as_user("analyst").get(f"/clients/{REAL}/alerts").status_code == 404


@pytest.mark.parametrize("bad", ["Client%20Bunna", "a" * 41, "a%2Fb"])
def test_route_rejects_bad_names(as_user, bad):
    assert as_user("admin").get(f"/clients/{bad}/alerts").status_code in (404, 422)
    assert as_user("analyst").get(f"/clients/{bad}/alerts").status_code in (404, 422)


def test_manage_grant_checks_name():
    with pytest.raises(SystemExit):
        manage.grant(argparse.Namespace(username="analyst", client=".."))


@pytest.fixture()
def real_group(monkeypatch, client):
    """Rename the mock Wazuh group client-b -> Client_Bunna and point the maps at it."""
    orig = mockapi.load

    def load(name):
        data = orig(name)
        if name.startswith("wazuh_api_"):
            data = json.loads(json.dumps(data).replace('"client-b"', json.dumps(REAL)))
        return data

    monkeypatch.setattr(mockapi, "load", load)
    monkeypatch.setattr(settings, "THEHIVE_CLIENT_TAGS", {REAL: "client-b", "client-a": "client-a"})
    monkeypatch.setattr(settings, "PFSENSE_CLIENT", REAL)
    monkeypatch.setattr(settings, "SHUFFLE_CLIENT", REAL)

    from conftest import PASSWORD
    with SessionLocal() as db:
        for uname, role in (("bunna-owner", "client"), ("bunna-analyst", "analyst")):
            if not db.query(User).filter_by(username=uname).first():
                db.add(User(username=uname, password_hash=auth.hash_password(PASSWORD), role=role))
        for agent_id in ("001", "002", "005"):
            if not db.get(ApprovedAgent, (agent_id, REAL)):
                db.add(ApprovedAgent(agent_id=agent_id, client=REAL, approved_by="test", ts=time.time()))
        db.commit()
    for uname in ("bunna-owner", "bunna-analyst"):
        manage.grant(argparse.Namespace(username=uname, client=REAL))  # the real CLI path

    def as_(uname):
        tok = client.post("/login", data={"username": uname, "password": PASSWORD}).json()["access_token"]
        h = {"Authorization": "Bearer " + tok}
        return lambda path: client.get(path, headers=h)

    return as_


def test_real_group_end_to_end(real_group):
    owner, analyst = real_group("bunna-owner"), real_group("bunna-analyst")
    assert [c["name"] for c in owner("/clients").json()] == [REAL]

    r = analyst(f"/clients/{REAL}/machines")
    assert r.status_code == 200 and r.json(), r.text

    r = analyst(f"/clients/{REAL}/incidents?type=alert")  # TheHive tag map: Client_Bunna -> client-b
    assert r.status_code == 200, r.text

    assert analyst(f"/clients/{REAL}/blocked").status_code == 200  # P2 belongs to this client
    assert owner(f"/clients/{REAL}/blocked").status_code == 200
    assert analyst("/clients/client-b/alerts").status_code == 404  # no access to the old name


@pytest.mark.parametrize("label", ["Block_ip_firewall", "block_ip_p2", "Block IP on pfSense P2"])
def test_block_step_found_by_real_labels(label):
    """Real Shuffle step names (SSH: Block_ip_firewall, web: block_ip_p2) give the block time."""
    import main
    run = {"steps": [{"label": "thehive_alert", "app": "http", "status": "SUCCESS", "ended_at": "t1"},
                     {"label": label, "app": "http", "status": "SUCCESS", "ended_at": "t2"}]}
    assert main._step_time(run, "block", "pfsense") == "t2"
