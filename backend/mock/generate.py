"""Generate backend/mock/*.json: realistic RAW upstream responses for DEMO MODE.

Run from backend/:  venv/bin/python mock/generate.py
Output is deterministic (fixed seed). Timestamps are written relative to
mockapi.MOCK_BASE; mockapi shifts them to "now" when it loads the files.

Two complete attack stories (times match across all systems):
  1. SSH brute force from 172.20.10.3 (Kali): sshd alerts -> 5712/5763 -> custom 100100
     -> Shuffle "SSH brute force" run (success) -> IP in P2 wazuh_blocklist
     -> TheHive alert.                                   (about 2h10m ago)
  2. Web attack from 203.0.113.45: gobuster 404s -> 31151 + custom 100210
     -> SQL injection 31103 -> 31152 + custom 100211 (level 12)
     -> Shuffle "Web attack - 2 layer response" run (success) -> blocked on P2
     -> TheHive case, severity 3.                        (about 5h30m ago)
Plus an older SSH story (198.51.100.23, 18h ago), a FAILED automation run
(192.0.2.77, 9h ago, not blocked), normal low-level events, SCA posture checks,
and a second client (client-a) so client isolation can be tested.

Field names follow the Wazuh 4.x alert schema, the Wazuh API, TheHive 5 API v1,
the Shuffle executions API and pfSense REST API v2. Where we are not sure,
mockapi/connectors carry a "VERIFY TOMORROW" note.
"""
import datetime as dt
import json
import random
import string
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mockapi import MOCK_BASE  # noqa: E402

OUT = Path(__file__).resolve().parent
rnd = random.Random(20261130)
B = MOCK_BASE

KALI = "172.20.10.3"
WEB_ATTACKER = "203.0.113.45"
OLD_ATTACKER = "198.51.100.23"
FAILED_ATTACKER = "192.0.2.77"
WF_SSH = "10e929ab-c4fb-4942-a813-aa67a2a63ac9"
WF_WEB = "17cffba6-0a1e-4192-8400-dba7181b2333"

AGENTS = {
    "000": {"id": "000", "name": "wazuh-server", "ip": "127.0.0.1"},
    "001": {"id": "001", "name": "DESKTOP-CLIENTB", "ip": "100.100.100.115"},
    "002": {"id": "002", "name": "ubuntu", "ip": "100.100.100.112"},
    "003": {"id": "003", "name": "clienta-pos", "ip": "10.10.20.31"},
    "005": {"id": "005", "name": "clientb-fileserver", "ip": "100.100.100.120"},
}

M = {  # MITRE blocks as Wazuh writes them into rule.mitre
    "T1110": (["T1110"], ["Credential Access"], ["Brute Force"]),
    "T1110.001": (["T1110.001", "T1021.004"], ["Credential Access", "Lateral Movement"],
                  ["Password Guessing", "SSH"]),
    "T1595.002": (["T1595.002"], ["Reconnaissance"], ["Vulnerability Scanning"]),
    "T1595.003": (["T1595.003"], ["Reconnaissance"], ["Wordlist Scanning"]),
    "T1190": (["T1190"], ["Initial Access"], ["Exploit Public-Facing Application"]),
    "T1078": (["T1078"], ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
              ["Valid Accounts"]),
    "T1548.003": (["T1548.003"], ["Privilege Escalation", "Defense Evasion"], ["Sudo and Sudo Caching"]),
    "T1565.001": (["T1565.001"], ["Impact"], ["Stored Data Manipulation"]),
    "T1098": (["T1098"], ["Persistence", "Privilege Escalation"], ["Account Manipulation"]),
}

RULES = {
    "5710": (5, "sshd: Attempt to login using a non-existent user", ["syslog", "sshd", "authentication_failed", "invalid_login"], "T1110.001"),
    "5760": (5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"], "T1110.001"),
    "5712": (10, "sshd: brute force trying to get access to the system. Non existent user.", ["syslog", "sshd", "authentication_failures"], "T1110"),
    "5763": (10, "sshd: brute force trying to get access to the system. Authentication failed.", ["syslog", "sshd", "authentication_failures"], "T1110"),
    "100100": (10, "SSH brute force from {srcip}", ["local", "syslog", "sshd", "brute_force"], "T1110"),
    "31101": (5, "Web server 400 error code.", ["web", "accesslog", "attack"], None),
    "31103": (7, "SQL injection attempt.", ["web", "accesslog", "attack", "sql_injection"], "T1190"),
    "31151": (10, "Multiple web server 400 error codes from same source ip.", ["web", "accesslog", "web_scan", "recon"], "T1595.002"),
    "31152": (10, "Multiple SQL injection attempts from same source ip.", ["web", "accesslog", "attack", "sql_injection"], "T1190"),
    "100210": (10, "Gobuster directory brute force from {srcip}", ["local", "web", "accesslog", "web_scan"], "T1595.003"),
    "100211": (12, "Multiple SQL injection attempts from {srcip}", ["local", "web", "accesslog", "attack", "sql_injection"], "T1190"),
    "5501": (3, "PAM: Login session opened.", ["pam", "syslog", "authentication_success"], "T1078"),
    "5502": (3, "PAM: Login session closed.", ["pam", "syslog"], None),
    "5402": (3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], "T1548.003"),
    "550": (7, "Integrity checksum changed.", ["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"], "T1565.001"),
    "502": (3, "Wazuh server started.", ["ossec"], None),
    "60106": (3, "Windows Logon Success", ["windows", "windows_security", "authentication_success"], "T1078"),
    "60122": (5, "Logon Failure - Unknown user or bad password", ["windows", "windows_security", "win_authentication_failed"], None),
    "60110": (8, "User account changed", ["windows", "windows_security", "account_changed"], "T1098"),
    "60204": (10, "Multiple Windows Logon Failures", ["windows", "windows_security", "authentication_failures"], "T1110"),
    "19007": (7, "{policy}: {title}", ["sca"], None),
    "19008": (3, "{policy}: {title}", ["sca"], None),
}

_counter = [0]
docs = []


def at(seconds_before_base):
    return B - dt.timedelta(seconds=seconds_before_base)


def wz_ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}+0000"


def alert(t, agent_id, rule_id, data=None, full_log=None, location="/var/log/auth.log",
          decoder="sshd", fmt=None):
    level, desc, groups, mitre = RULES[rule_id]
    _counter[0] += 1
    t = t + dt.timedelta(milliseconds=rnd.randint(0, 999))
    rule = {"level": level, "description": desc.format(**(fmt or {}), srcip=(data or {}).get("srcip", "")),
            "id": rule_id, "firedtimes": rnd.randint(1, 40), "mail": level >= 12, "groups": groups}
    if mitre:
        ids, tactics, techniques = M[mitre]
        rule["mitre"] = {"id": ids, "tactic": tactics, "technique": techniques}
    doc = {
        "timestamp": wz_ts(t),
        "rule": rule,
        "agent": dict(AGENTS[agent_id]),
        "manager": {"name": "wazuh-server"},
        "id": f"{int(t.timestamp())}.{1000000 + _counter[0] * 137}",
        "decoder": {"name": decoder},
        "location": location,
        "input": {"type": "log"},
        "@timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z",
    }
    if data:
        doc["data"] = data
    if full_log:
        doc["full_log"] = full_log
    docs.append(doc)
    return doc


def syslog(t, host, prog, msg):
    return t.strftime("%b ") + f"{t.day:>2}" + t.strftime(" %H:%M:%S") + f" {host} {prog}: {msg}"


def apache(t, ip, method, url, code, size, ua):
    return f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{method} {url} HTTP/1.1" {code} {size} "-" "{ua}"'


USERS = ["admin", "root", "test", "oracle", "ubuntu", "pi", "user", "guest", "ftp", "postgres"]


def ssh_attack(start, ip, n, with_custom=True):
    """Hydra-style burst on agent 002; returns the time of the custom 100100 alert."""
    for i in range(n):
        t = at(start - i * 1.5)
        user = USERS[i % len(USERS)]
        port = str(40000 + rnd.randint(0, 20000))
        pid = 24000 + i
        if user in ("root", "ubuntu"):
            alert(t, "002", "5760", {"srcip": ip, "srcport": port, "dstuser": user},
                  syslog(t, "ubuntu", f"sshd[{pid}]", f"Failed password for {user} from {ip} port {port} ssh2"))
        else:
            alert(t, "002", "5710", {"srcip": ip, "srcport": port, "srcuser": user},
                  syslog(t, "ubuntu", f"sshd[{pid}]", f"Invalid user {user} from {ip} port {port}"))
    for off, rid in ((40, "5712"), (55, "5763"), (70, "5712"), (85, "5763")):
        if off < n * 1.5:
            t = at(start - off)
            alert(t, "002", rid, {"srcip": ip, "srcport": str(40000 + rnd.randint(0, 20000)), "srcuser": "admin"},
                  syslog(t, "ubuntu", f"sshd[{24100 + off}]", f"Invalid user admin from {ip} port 5{off:04d}"))
    t_custom = at(start - 90)
    if with_custom:
        alert(t_custom, "002", "100100", {"srcip": ip, "srcport": "51290", "srcuser": "admin"},
              syslog(t_custom, "ubuntu", "sshd[24190]", f"Invalid user admin from {ip} port 51290"))
    return t_custom


WORDS = ["admin", "backup", "config", "login", "uploads", "phpmyadmin", ".git", "server-status", "test",
         "old", "db", "api", "private", "secret", "wp-admin", "includes", "cgi-bin", "logs", "tmp", "dev"]


def web_scan(start, ip, n):
    for i in range(n):
        t = at(start - i * 0.75)
        url = "/dvwa/" + WORDS[i % len(WORDS)] + ("" if i < len(WORDS) else str(i))
        alert(t, "002", "31101", {"protocol": "GET", "srcip": ip, "id": "404", "url": url},
              apache(t, ip, "GET", url, 404, 437, "gobuster/3.6"), "/var/log/apache2/access.log", "web-accesslog")
    for off in (20, 50):
        t = at(start - off)
        alert(t, "002", "31151", {"protocol": "GET", "srcip": ip, "id": "404", "url": "/dvwa/private"},
              apache(t, ip, "GET", "/dvwa/private", 404, 437, "gobuster/3.6"), "/var/log/apache2/access.log", "web-accesslog")
    t = at(start - 30)
    alert(t, "002", "100210", {"protocol": "GET", "srcip": ip, "id": "404", "url": "/dvwa/secret"},
          apache(t, ip, "GET", "/dvwa/secret", 404, 437, "gobuster/3.6"), "/var/log/apache2/access.log", "web-accesslog")


# ---------------------------------------------------------------- the stories
# Story 1: SSH brute force from Kali, ~2h10m ago
S1 = 2 * 3600 + 10 * 60
t_s1 = ssh_attack(S1, KALI, 58)  # burst ends just before rule 100100 fires

# Story 2: web attack, ~5h30m ago
S2 = 5 * 3600 + 30 * 60
web_scan(S2, WEB_ATTACKER, 80)
SQLI = ["/dvwa/vulnerabilities/sqli/?id=1'+OR+'1'='1&Submit=Submit",
        "/dvwa/vulnerabilities/sqli/?id=1'+UNION+SELECT+user,password+FROM+users--+&Submit=Submit",
        "/dvwa/vulnerabilities/sqli/?id=1'+AND+SLEEP(5)--+&Submit=Submit"]
for i in range(8):
    t = at(S2 - 180 - i * 2)
    u = SQLI[i % 3]
    alert(t, "002", "31103", {"protocol": "GET", "srcip": WEB_ATTACKER, "id": "200", "url": u},
          apache(t, WEB_ATTACKER, "GET", u, 200, 1673, "sqlmap/1.8.11#stable (https://sqlmap.org)"),
          "/var/log/apache2/access.log", "web-accesslog")
t = at(S2 - 200)
alert(t, "002", "31152", {"protocol": "GET", "srcip": WEB_ATTACKER, "id": "200", "url": SQLI[1]},
      apache(t, WEB_ATTACKER, "GET", SQLI[1], 200, 1673, "sqlmap/1.8.11#stable (https://sqlmap.org)"),
      "/var/log/apache2/access.log", "web-accesslog")
t_s2 = at(S2 - 205)
alert(t_s2, "002", "100211", {"protocol": "GET", "srcip": WEB_ATTACKER, "id": "200", "url": SQLI[2]},
      apache(t_s2, WEB_ATTACKER, "GET", SQLI[2], 200, 1673, "sqlmap/1.8.11#stable (https://sqlmap.org)"),
      "/var/log/apache2/access.log", "web-accesslog")

# Story 3 (older): SSH brute force from 198.51.100.23, ~18h20m ago, blocked
S3 = 18 * 3600 + 20 * 60
t_s3 = ssh_attack(S3, OLD_ATTACKER, 30)

# Story 4: gobuster from 192.0.2.77, ~9h ago; the automation FAILED (not blocked)
S4 = 9 * 3600
web_scan(S4, FAILED_ATTACKER, 25)
t_s4 = at(S4 - 30)

# ---------------------------------------------------------------- a normal day
for h in range(0, 26, 2):  # admin logins on the Ubuntu web server
    t = at(h * 3600 + rnd.randint(60, 3000))
    alert(t, "002", "5501", {"dstuser": "sysadmin", "uid": "1000"},
          syslog(t, "ubuntu", "sshd[1802]", "pam_unix(sshd:session): session opened for user sysadmin(uid=1000) by (uid=0)"),
          decoder="pam")
    t2 = t + dt.timedelta(minutes=rnd.randint(5, 40))
    if t2 < B:
        alert(t2, "002", "5502", {"dstuser": "sysadmin"},
              syslog(t2, "ubuntu", "sshd[1802]", "pam_unix(sshd:session): session closed for user sysadmin"),
              decoder="pam")
for _ in range(6):
    t = at(rnd.randint(300, 25 * 3600))
    alert(t, "002", "5402", {"srcuser": "sysadmin", "dstuser": "root", "tty": "pts/0", "pwd": "/home/sysadmin",
                             "command": "/usr/bin/systemctl reload apache2"},
          syslog(t, "ubuntu", "sudo", "sysadmin : TTY=pts/0 ; PWD=/home/sysadmin ; USER=root ; COMMAND=/usr/bin/systemctl reload apache2"),
          decoder="sudo")
for path_, ago in (("/etc/apache2/apache2.conf", 7 * 3600 + 120), ("/var/www/html/dvwa/config/config.inc.php", 21 * 3600)):
    t = at(ago)
    d = alert(t, "002", "550", None, f"File '{path_}' modified\nMode: realtime\nChanged attributes: size,mtime,md5,sha1,sha256\n",
              "syscheck", "syscheck_integrity_changed")
    d["syscheck"] = {"path": path_, "mode": "realtime", "event": "modified", "size_after": "7230",
                     "md5_after": "".join(rnd.choice("0123456789abcdef") for _ in range(32))}
NOISE_WEB = ["192.0.2.10", "198.51.100.140", "203.0.113.200"]
for _ in range(18):
    t = at(rnd.randint(200, 25 * 3600))
    ip = rnd.choice(NOISE_WEB)
    url = rnd.choice(["/.env", "/wp-login.php", "/robots.txt", "/admin", "/favicon.ico"])
    alert(t, "002", "31101", {"protocol": "GET", "srcip": ip, "id": "404", "url": url},
          apache(t, ip, "GET", url, 404, 437, "Mozilla/5.0 zgrab/0.x"), "/var/log/apache2/access.log", "web-accesslog")
for _ in range(7):
    t = at(rnd.randint(200, 25 * 3600))
    ip = "198.51.100.140"
    alert(t, "002", "5710", {"srcip": ip, "srcport": str(rnd.randint(30000, 60000)), "srcuser": "support"},
          syslog(t, "ubuntu", "sshd[3001]", f"Invalid user support from {ip} port 4411"))

WIN_USERS = ["sokha", "dara", "vanna"]


def win(t, agent_id, rule_id, event_id, user, ip, logon, msg):
    host = AGENTS[agent_id]["name"]
    return alert(t, agent_id, rule_id, {"win": {
        "system": {"providerName": "Microsoft-Windows-Security-Auditing", "eventID": event_id,
                   "computer": host, "channel": "Security",
                   "severityValue": "AUDIT_SUCCESS" if event_id == "4624" else "AUDIT_FAILURE",
                   "message": msg},
        "eventdata": {"targetUserName": user, "subjectUserName": host + "$", "ipAddress": ip,
                      "logonType": logon}}}, location="EventChannel", decoder="windows_eventchannel")


for _ in range(22):
    t = at(rnd.randint(100, 25 * 3600))
    u = rnd.choice(WIN_USERS)
    win(t, "001", "60106", "4624", u, "100.100.100.50", "3", "\"An account was successfully logged on.\"")
for _ in range(5):
    t = at(rnd.randint(100, 25 * 3600))
    win(t, "001", "60122", "4625", "administrator", "100.100.100.50", "3", "\"An account failed to log on.\"")
t = at(11 * 3600 + 400)
win(t, "001", "60110", "4738", "dara", "-", "-", "\"A user account was changed.\"")
for _ in range(12):  # client-a: a different client, must never leak to client-b users
    t = at(rnd.randint(100, 25 * 3600))
    win(t, "003", "60106", "4624", "cashier01", "10.10.20.5", "2", "\"An account was successfully logged on.\"")
for i in range(4):
    t = at(4 * 3600 + i * 20)
    win(t, "003", "60122", "4625", "administrator", "198.51.100.99", "10", "\"An account failed to log on.\"")
win(at(4 * 3600 - 90), "003", "60204", "4625", "administrator", "198.51.100.99", "10", "\"An account failed to log on.\"")
alert(at(25 * 3600), "000", "502", None, "ossec: Manager started.", "wazuh-monitord", "ossec")

SCA = {
    "002": ("CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0.", "cis_ubuntu22-04", [
        ("28500", "Ensure separate partition exists for /tmp.", "failed"),
        ("28520", "Ensure AIDE is installed.", "failed"),
        ("28534", "Ensure permissions on bootloader config are configured.", "failed"),
        ("28571", "Ensure SSH root login is disabled.", "failed"),
        ("28572", "Ensure SSH MaxAuthTries is set to 4 or less.", "failed"),
        ("28590", "Ensure password expiration is 365 days or less.", "failed"),
        ("28601", "Ensure ufw is installed.", "passed"),
        ("28610", "Ensure auditd is installed.", "failed"),
        ("28620", "Ensure rsyslog is installed.", "passed"),
        ("28640", "Ensure SSH Protocol is not set to 1.", "passed"),
        ("28650", "Ensure permissions on /etc/passwd are configured.", "passed"),
        ("28660", "Ensure no world writable files exist.", "failed"),
    ]),
    "001": ("CIS Microsoft Windows 10 Enterprise Benchmark v1.12.0", "cis_win10_enterprise", [
        ("15500", "Ensure 'Enforce password history' is set to '24 or more password(s)'.", "failed"),
        ("15502", "Ensure 'Minimum password length' is set to '14 or more character(s)'.", "failed"),
        ("15510", "Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s)'.", "failed"),
        ("15600", "Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On'.", "passed"),
        ("15700", "Ensure 'Turn off Autoplay' is set to 'Enabled: All drives'.", "failed"),
        ("15710", "Ensure 'Microsoft Defender Antivirus' real-time protection is on.", "passed"),
    ]),
}
for aid, (policy, pid, checks) in SCA.items():
    for i, (cid, title, result) in enumerate(checks):
        t = at(6 * 3600 - i * 2)
        rid = "19007" if result == "failed" else "19008"
        d = alert(t, aid, rid, {"sca": {"type": "check", "scan_id": "1543213617",
                                        "policy": policy,
                                        "check": {"id": cid, "title": title, "result": result,
                                                  "compliance": {"cis": "5.2." + str(i)}}}},
                  None, "sca", "sca", fmt={"policy": policy, "title": title})

docs.sort(key=lambda d: d["@timestamp"], reverse=True)


def rid(n=20):
    return "".join(rnd.choice(string.ascii_letters + string.digits + "-_") for _ in range(n))


search = {
    "took": 12, "timed_out": False,
    "_shards": {"total": 3, "successful": 3, "skipped": 0, "failed": 0},
    "hits": {"total": {"value": len(docs), "relation": "eq"}, "max_score": None,
             "hits": [{"_index": "wazuh-alerts-4.x-" + d["@timestamp"][:10].replace("-", "."),
                       "_id": rid(), "_score": None, "_source": d} for d in docs]},
}


# ---------------------------------------------------------------- Wazuh API
def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def os_block(kind):
    return {
        "ubuntu22": {"arch": "x86_64", "codename": "Jammy Jellyfish", "major": "22", "minor": "04",
                     "name": "Ubuntu", "platform": "ubuntu", "uname": "Linux |ubuntu |5.15.0-126-generic |#136-Ubuntu SMP |x86_64",
                     "version": "22.04.5 LTS"},
        "ubuntu20": {"arch": "x86_64", "codename": "Focal Fossa", "major": "20", "minor": "04",
                     "name": "Ubuntu", "platform": "ubuntu", "uname": "Linux |clientb-fileserver |5.4.0-200-generic |#220-Ubuntu SMP |x86_64",
                     "version": "20.04.6 LTS"},
        "ubuntu24": {"arch": "x86_64", "codename": "Noble Numbat", "major": "24", "minor": "04",
                     "name": "Ubuntu", "platform": "ubuntu", "uname": "Linux |wazuh-server |6.8.0-49-generic |#49-Ubuntu SMP |x86_64",
                     "version": "24.04.1 LTS"},
        "win10": {"build": "19045", "major": "10", "minor": "0", "name": "Microsoft Windows 10 Pro",
                  "platform": "windows", "uname": "Microsoft Windows 10 Pro", "version": "10.0.19045.5131"},
        "win11": {"build": "22631", "major": "10", "minor": "0", "name": "Microsoft Windows 11 Pro",
                  "platform": "windows", "uname": "Microsoft Windows 11 Pro", "version": "10.0.22631.4460"},
    }[kind]


def agent(aid, name, ip, status, os_kind, groups, keepalive, added):
    a = {"id": aid, "name": name, "ip": ip, "registerIP": "any", "status": status,
         "status_code": {"active": 0, "disconnected": 1, "pending": 2, "never_connected": 4}[status],
         "node_name": "node01", "dateAdd": iso(added), "manager": "wazuh-server"}
    if groups:
        a["group"] = groups
        a["group_config_status"] = "synced" if status == "active" else "not synced"
    if status != "never_connected":
        a.update({"version": "Wazuh v4.14.6", "os": os_block(os_kind), "lastKeepAlive": keepalive,
                  "configSum": "ab73af41699f13fdd81903b5f23d8d00", "mergedSum": "8a3e1b54bb3c0f4c84a6c8b5ee9b6c4b"})
    return a


agents = [
    agent("000", "wazuh-server", "127.0.0.1", "active", "ubuntu24", None, "9999-12-31T23:59:59+00:00", at(60 * 86400)),
    agent("001", "DESKTOP-CLIENTB", "100.100.100.115", "active", "win10", ["client-b"], iso(at(18)), at(20 * 86400)),
    agent("002", "ubuntu", "100.100.100.112", "active", "ubuntu22", ["client-b"], iso(at(7)), at(21 * 86400)),
    agent("003", "clienta-pos", "10.10.20.31", "active", "win11", ["client-a"], iso(at(25)), at(14 * 86400)),
    agent("004", "clientb-laptop", "any", "never_connected", None, ["client-b"], None, at(3600)),
    agent("005", "clientb-fileserver", "100.100.100.120", "disconnected", "ubuntu20", ["client-b"],
          iso(at(5 * 3600 + 610)), at(18 * 86400)),
]
agents[0]["ip"] = "127.0.0.1"


def wazuh_list(items, message):
    return {"data": {"affected_items": items, "total_affected_items": len(items),
                     "total_failed_items": 0, "failed_items": []},
            "message": message, "error": 0}


groups = [
    {"name": "client-a", "count": 1, "mergedSum": "1f8a2b3c4d5e6f708192a3b4c5d6e7f8", "configSum": "ab73af41699f13fdd81903b5f23d8d00"},
    {"name": "client-b", "count": 4, "mergedSum": "8a3e1b54bb3c0f4c84a6c8b5ee9b6c4b", "configSum": "ab73af41699f13fdd81903b5f23d8d00"},
    {"name": "default", "count": 0, "mergedSum": "ef6e3b3f1d5c4f2b8b2c1d0e9f8a7b6c", "configSum": "ab73af41699f13fdd81903b5f23d8d00"},
]


def sca(name, pid, ok, bad, invalid):
    total = ok + bad + invalid
    return wazuh_list([{
        "name": name, "policy_id": pid, "description": "This document provides prescriptive guidance for "
        "establishing a secure configuration posture.", "references": "https://www.cisecurity.org/cis-benchmarks/",
        "pass": ok, "fail": bad, "invalid": invalid, "total_checks": total,
        "score": round(ok * 100 / (ok + bad)), "start_scan": iso(at(6 * 3600 + 40)), "end_scan": iso(at(6 * 3600)),
        "hash_file": "".join(rnd.choice("0123456789abcdef") for _ in range(64)),
    }], "All selected sca information was returned")


# ---------------------------------------------------------------- Shuffle
def ms(t):
    return int(t.timestamp() * 1000)


def secs(t):
    return int(t.timestamp())


def shuffle_exec(wf_id, wf_name, ip, alert_doc, t_start, ok, actions):
    # Same shape as the real Wazuh -> Shuffle message (checked 2026-12-08): all_fields is Python-style text.
    arg = {"severity": "3", "pretext": "WAZUH Alert", "title": alert_doc["rule"]["description"],
           "text": alert_doc.get("full_log", ""), "rule_id": alert_doc["rule"]["id"],
           "timestamp": alert_doc["timestamp"], "id": alert_doc["id"], "all_fields": str(alert_doc)}
    results, t = [], t_start
    for i, (label, app) in enumerate(actions):
        t2 = t + dt.timedelta(seconds=rnd.randint(1, 3))
        failed = (not ok) and i == len(actions) - 1
        results.append({"action": {"label": label, "app_name": app, "id": str(uuid.UUID(int=rnd.getrandbits(128)))},
                        "execution_id": "", "result": json.dumps({"success": not failed,
                                                                  "reason": "Timeout connecting to 172.20.10.9:443" if failed else ""}),
                        "started_at": secs(t), "completed_at": secs(t2), "status": "FAILURE" if failed else "SUCCESS"})
        t = t2
        if failed:
            break
    eid = str(uuid.UUID(int=rnd.getrandbits(128)))
    for r in results:
        r["execution_id"] = eid
    return {
        "type": "workflow", "status": "FINISHED" if ok else "ABORTED", "start": results[0]["action"]["id"],
        "execution_argument": json.dumps(arg), "execution_id": eid, "execution_source": "webhook",
        "execution_org": "shuffle", "workflow_id": wf_id,
        "workflow": {"id": wf_id, "name": wf_name, "description": "", "org_id": "shuffle"},
        "last_node": results[-1]["action"]["id"],
        "authorization": str(uuid.UUID(int=rnd.getrandbits(128))),  # secret: must never reach the browser
        "result": results[-1]["result"], "started_at": secs(t_start), "completed_at": secs(t),
        "project_id": "shuffle", "results": results,
    }


def find(rule_id, ip):
    return next(d for d in docs if d["rule"]["id"] == rule_id and d.get("data", {}).get("srcip") == ip)


# Real step labels of the lab workflows (checked 2026-12-08).
SSH_ACTIONS = [("Block_ip_firewall", "http"), ("thehive_alert", "TheHive"), ("telegram_notify", "Telegram")]
WEB_ACTIONS = [("block_ip_p2", "http"), ("thehive_case", "TheHive"), ("telegram_notify", "Telegram")]

ex1 = shuffle_exec(WF_SSH, "SSH brute force", KALI, find("100100", KALI), t_s1 + dt.timedelta(seconds=2), True, SSH_ACTIONS)
ex3 = shuffle_exec(WF_SSH, "SSH brute force", OLD_ATTACKER, find("100100", OLD_ATTACKER), t_s3 + dt.timedelta(seconds=2), True, SSH_ACTIONS)
ex2 = shuffle_exec(WF_WEB, "Web attack - 2 layer response", WEB_ATTACKER, find("100211", WEB_ATTACKER), t_s2 + dt.timedelta(seconds=2), True, WEB_ACTIONS)
ex4 = shuffle_exec(WF_WEB, "Web attack - 2 layer response", FAILED_ATTACKER, find("100210", FAILED_ATTACKER), t_s4 + dt.timedelta(seconds=2), False, WEB_ACTIONS[:1])  # the block step fails


# ---------------------------------------------------------------- TheHive
def th_common(t, kind):
    return {"_id": "~" + str(rnd.randint(40960000, 41999999)), "_type": kind, "_createdBy": "shuffle@broyat.local",
            "_createdAt": ms(t), "tlp": 2, "tlpLabel": "AMBER", "pap": 2, "papLabel": "AMBER", "customFields": []}


SEV = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def th_alert(t, ip, title, desc, tags, status="New"):
    a = th_common(t, "Alert")
    a.update({"type": "wazuh", "source": "Shuffle", "sourceRef": "wazuh-" + rid(10), "externalLink": None,
              "title": title, "description": desc, "severity": 2, "severityLabel": SEV[2], "date": ms(t),
              "tags": tags, "follow": True, "observableCount": 1, "status": status,
              "stage": "New" if status == "New" else "Closed", "extraData": {}, "newDate": ms(t), "timeToDetect": 0})
    return a


def th_case(t, number, title, desc, tags, sev, status, stage, end=None):
    c = th_common(t, "Case")
    c.update({"number": number, "title": title, "description": desc, "severity": sev, "severityLabel": SEV[sev],
              "startDate": ms(t), "tags": tags, "flag": False, "status": status, "stage": stage,
              "assignee": "analyst@broyat.local", "summary": None, "impactStatus": None,
              "extraData": {"observableStats": {"total": 1}}, "newDate": ms(t)})
    if end:
        c["endDate"] = ms(end)
    return c


def step_done(ex, word):
    """Time the workflow step mentioning word finished: TheHive items are created at that moment."""
    r = next(r for r in ex["results"] if word in r["action"]["label"].lower())
    return dt.datetime.fromtimestamp(r["completed_at"], dt.timezone.utc)


t1 = step_done(ex1, "thehive")
t3 = step_done(ex3, "thehive")
alerts_th = [
    th_alert(t1, KALI, f"SSH brute force from {KALI} on ubuntu",
             f"Wazuh rule 100100 (level 10) fired on agent 002 (ubuntu).\nAttacker IP: {KALI}\n"
             f"Action: IP added to pfSense P2 table wazuh_blocklist and states killed.",
             ["client-b", "ssh", "brute-force", "T1110", "auto-blocked"]),
    th_alert(t3, OLD_ATTACKER, f"SSH brute force from {OLD_ATTACKER} on ubuntu",
             f"Wazuh rule 100100 (level 10) fired on agent 002 (ubuntu).\nAttacker IP: {OLD_ATTACKER}\n"
             f"Action: IP added to pfSense P2 table wazuh_blocklist and states killed.",
             ["client-b", "ssh", "brute-force", "T1110", "auto-blocked"], status="Ignored"),
    th_alert(at(4 * 3600 - 60), "198.51.100.99", "Multiple Windows logon failures on clienta-pos",
             "Wazuh rule 60204 fired on agent 003.", ["client-a", "windows", "T1110"]),
]
t2 = step_done(ex2, "thehive")
cases_th = [
    th_case(t2, 12, f"Web attack on ubuntu (DVWA) from {WEB_ATTACKER}",
            f"Gobuster directory brute force (rule 100210) followed by multiple SQL injection attempts "
            f"(rule 100211, level 12) against DVWA on agent 002.\nAttacker IP: {WEB_ATTACKER}\n"
            f"Layer 1: IP blocked on pfSense P2. Layer 2: this case.",
            ["client-b", "web-attack", "T1190", "T1595", "auto-blocked"], 3, "New", "New"),
    th_case(at(3 * 86400), 9, "Web attack on ubuntu (DVWA) from 192.0.2.150",
            "SQL injection attempts against DVWA. Confirmed, attacker blocked, DVWA patched.",
            ["client-b", "web-attack", "T1190", "auto-blocked"], 3, "TruePositive", "Closed", end=at(2 * 86400)),
    th_case(at(2 * 86400), 4, "Suspicious POS logons (client-a)", "Investigate repeated logon failures.",
            ["client-a", "windows"], 2, "InProgress", "InProgress"),
]
alerts_th.sort(key=lambda x: -x["_createdAt"])
cases_th.sort(key=lambda x: -x["_createdAt"])

thehive_status = {"versions": {"Scalligraph": "5.2.16-1", "TheHive": "5.2.16-1", "Play": "2.8.x"},
                  "config": {"protectDownloadsWith": "malware", "authType": ["session", "local", "key"],
                             "capabilities": ["changePassword", "setPassword", "authByKey", "mfa"],
                             "ssoAutoLogin": False}}

# ---------------------------------------------------------------- pfSense
blocked = [KALI, OLD_ATTACKER, WEB_ATTACKER]
pf_show = {"code": 200, "status": "ok", "response_id": "SUCCESS", "message": "",
           "data": {"command": "pfctl -t wazuh_blocklist -T show",
                    "output": "".join(f"   {ip}\n" for ip in sorted(blocked))},
           "_links": []}
pf_delete = {"code": 200, "status": "ok", "response_id": "SUCCESS", "message": "",
             "data": {"command": "pfctl -t wazuh_blocklist -T delete 0.0.0.0", "output": "1/1 addresses deleted.\n"},
             "_links": []}


def write(name, obj):
    (OUT / f"{name}.json").write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


write("wazuh_indexer_alerts", search)
write("wazuh_api_agents", wazuh_list(agents, "All selected agents information was returned"))
write("wazuh_api_groups", wazuh_list(groups, "All selected groups information was returned"))
write("wazuh_api_sca_001", sca("CIS Microsoft Windows 10 Enterprise Benchmark v1.12.0", "cis_win10_enterprise", 158, 226, 8))
write("wazuh_api_sca_002", sca("CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0.", "cis_ubuntu22-04", 98, 79, 14))
write("wazuh_api_sca_003", sca("CIS Microsoft Windows 11 Enterprise Benchmark v1.0.0", "cis_win11_enterprise", 241, 148, 6))
write("wazuh_api_sca_005", sca("CIS Ubuntu Linux 20.04 LTS Benchmark v1.1.0", "cis_ubuntu20-04", 85, 92, 11))
write(f"shuffle_executions_{WF_SSH}", sorted([ex1, ex3], key=lambda e: -e["started_at"]))
write(f"shuffle_executions_{WF_WEB}", sorted([ex2, ex4], key=lambda e: -e["started_at"]))
write("thehive_alerts", alerts_th)
write("thehive_cases", cases_th)
write("thehive_status", thehive_status)
write("pfsense_blocklist_show", pf_show)
write("pfsense_blocklist_delete", pf_delete)
print(f"wrote {len(docs)} alerts and the API mocks to {OUT}")
