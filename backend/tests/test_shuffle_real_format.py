"""The real Wazuh -> Shuffle message (seen on the lab server 2026-12-08): all_fields is Python-style text."""
import json

import shuffle_client as sc

ALERT = {"timestamp": "2026-11-30T07:39:37.051+0000",
         "rule": {"level": 10, "description": "SSH brute force from 172.20.10.3", "id": "100100"},
         "agent": {"id": "002", "name": "ubuntu", "ip": "100.100.100.112"},
         "data": {"srcip": "172.20.10.3", "srcuser": "admin"}}


def real_arg(alert=ALERT, title="SSH brute force from 172.20.10.3: repeated logins with non-existent user"):
    return json.dumps({"severity": "3", "pretext": "WAZUH Alert", "title": title,
                       "text": "Failed password for invalid user admin from 172.20.10.3 port 45956 ssh2",
                       "rule_id": "100100", "timestamp": alert["timestamp"], "id": "1796024377.3516813",
                       "all_fields": str(alert)})  # str(dict) = Python style, exactly like the real server


def test_ip_comes_from_the_alert_field():
    assert sc.attacker_ip(real_arg()) == "172.20.10.3"


def test_ip_not_fooled_by_another_ip_first_in_the_title():
    # The victim's IP appears first in the text; the real field still wins.
    assert sc.attacker_ip(real_arg(title="Alert on 100.100.100.112 from 172.20.10.3")) == "172.20.10.3"


def test_rule_read_from_real_message():
    assert sc._rule(real_arg()) == {"id": "100100", "level": 10, "description": "SSH brute force from 172.20.10.3"}


def test_booby_trapped_all_fields_is_never_run():
    arg = json.dumps({"rule_id": "1", "title": "x 203.0.113.9", "all_fields": "__import__('os').system('touch /tmp/pwned')"})
    assert sc._rule(arg) == {"id": "1", "level": None, "description": "x 203.0.113.9"}
    assert sc.attacker_ip(arg) == "203.0.113.9"  # falls back to the text, nothing executed


def test_slim_does_not_crash_on_real_message():
    ex = {"execution_id": "e1", "status": "FINISHED", "started_at": 1796024391, "completed_at": 1796024399,
          "execution_argument": real_arg(), "results": [
              {"action": {"label": "Block_ip_firewall", "app_name": "http"}, "status": "SUCCESS", "completed_at": 1796024393}]}
    s = sc._slim(ex, "10e929ab-c4fb-4942-a813-aa67a2a63ac9")
    assert s["ip"] == "172.20.10.3" and s["rule"]["id"] == "100100" and s["result"] == "success"
    assert "authorization" not in json.dumps(s)
