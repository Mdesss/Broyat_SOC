"""Tomorrow at the lab: check every REAL upstream with read-only calls.

    cd backend && venv/bin/python check_upstreams.py

It ignores DEMO_MODE and always contacts the real systems listed in .env.
Read-only: Wazuh login + GET, indexer _search, TheHive status + query, Shuffle
executions (GET), pfSense "pfctl -t wazuh_blocklist -T show" (the safe show command).
For each system it prints PASS/FAIL and the first raw fields it got back, so you can
compare them with backend/mock/*.json. It never prints passwords, tokens or keys.
"""
import json
import re
import sys

import requests
import urllib3

import pfsense_client
import settings
import shuffle_client

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
T = settings.HTTP_TIMEOUT
SECRET_KEY = re.compile(r"(token|authori[sz]ation|password|passwd|secret|api_?key|cookie|session)", re.I)
results = []


def mask(obj, depth=0):
    """Copy of obj with secret-looking keys masked and long values shortened."""
    if depth > 4:
        return "…"
    if isinstance(obj, dict):
        return {k: ("***" if SECRET_KEY.search(str(k)) else mask(v, depth + 1)) for k, v in list(obj.items())[:25]}
    if isinstance(obj, list):
        return [mask(v, depth + 1) for v in obj[:3]] + (["… %d more" % (len(obj) - 3)] if len(obj) > 3 else [])
    if isinstance(obj, str) and len(obj) > 160:
        return obj[:160] + "…"
    return obj


def show(label, obj):
    print(f"      {label}: " + json.dumps(mask(obj), ensure_ascii=False, default=str)[:1500])


def report(system, ok, note=""):
    results.append((system, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {system}" + (f" — {note}" if note else ""))


def attempt(system, fn):
    try:
        fn()
    except requests.RequestException as e:
        # Only the type: exception text can contain URLs with credentials.
        report(system, False, f"network error: {type(e).__name__} (check route/firewall/IP from this server)")
    except Exception as e:  # parsing problems: show the type, keep going
        report(system, False, f"unexpected: {type(e).__name__}")


def need(*names):
    missing = [n for n in names if not getattr(settings, n)]
    return missing


# ---------------------------------------------------------------- Wazuh
def wazuh():
    if need("WAZUH_API_USER", "WAZUH_API_PASSWORD"):
        return report("Wazuh API", False, "missing in .env: " + ", ".join(need("WAZUH_API_USER", "WAZUH_API_PASSWORD")))
    r = requests.post(f"{settings.WAZUH_API_URL}/security/user/authenticate?raw=true",
                      auth=(settings.WAZUH_API_USER, settings.WAZUH_API_PASSWORD),
                      verify=settings.wazuh_verify(), timeout=T)
    if r.status_code != 200:
        return report("Wazuh API login", False, f"HTTP {r.status_code} (wrong user/password?)")
    token = r.text.strip()
    report("Wazuh API login", True, f"token received ({len(token)} chars, not shown)")
    h = {"Authorization": f"Bearer {token}"}
    for path in ("/agents?limit=3", "/groups"):
        r = requests.get(settings.WAZUH_API_URL + path, headers=h, verify=settings.wazuh_verify(), timeout=T)
        ok = r.status_code == 200
        report(f"Wazuh API GET {path}", ok, f"HTTP {r.status_code}")
        if ok:
            items = (r.json().get("data") or {}).get("affected_items") or []
            print(f"      {len(items)} item(s); first item keys: {sorted(items[0]) if items else '-'}")
            show("first item", items[0] if items else None)


def indexer():
    if need("INDEXER_USER", "INDEXER_PASSWORD"):
        return report("Wazuh indexer", False, "missing in .env: INDEXER_USER / INDEXER_PASSWORD")
    auth = (settings.INDEXER_USER, settings.INDEXER_PASSWORD)
    body = {"size": 1, "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}]}}}
    r = requests.post(f"{settings.INDEXER_URL}/wazuh-alerts-*/_search", json=body, auth=auth,
                      verify=settings.wazuh_verify(), timeout=T)
    if r.status_code != 200:
        return report("Wazuh indexer _search", False, f"HTTP {r.status_code}")
    d = r.json()
    hits = (d.get("hits") or {}).get("hits") or []
    report("Wazuh indexer _search", True, f"{(d.get('hits') or {}).get('total')} alerts in 24h")
    if hits:
        src = hits[0].get("_source") or {}
        print(f"      _source keys: {sorted(src)}")
        show("rule", src.get("rule"))
        show("agent", src.get("agent"))
        show("data", src.get("data"))
    # Is data.srcip aggregatable (keyword)? The top-attackers widget needs it.
    agg = {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
           "aggs": {"ips": {"terms": {"field": "data.srcip", "size": 3}},
                    "mitre": {"terms": {"field": "rule.mitre.id", "size": 3}}}}
    r = requests.post(f"{settings.INDEXER_URL}/wazuh-alerts-*/_search", json=agg, auth=auth,
                      verify=settings.wazuh_verify(), timeout=T)
    ok = r.status_code == 200
    report("Indexer aggregation on data.srcip / rule.mitre.id", ok,
           "" if ok else f"HTTP {r.status_code}: field may need '.keyword' (see HANDOFF)")
    if ok:
        show("top srcip buckets", (r.json().get("aggregations") or {}).get("ips", {}).get("buckets"))


# ---------------------------------------------------------------- TheHive
def thehive():
    r = requests.get(f"{settings.THEHIVE_URL}/api/status", timeout=T)
    report("TheHive /api/status", r.status_code == 200, f"HTTP {r.status_code}")
    if r.status_code == 200:
        show("versions", r.json().get("versions"))
    if need("THEHIVE_API_KEY"):
        return report("TheHive query", False, "missing in .env: THEHIVE_API_KEY")
    h = {"Authorization": f"Bearer {settings.THEHIVE_API_KEY}"}
    for kind, extra in (("listAlert", {}), ("listCase", {"extraData": ["observableStats"]})):
        q = {"query": [{"_name": kind}, {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
                       {"_name": "page", "from": 0, "to": 1, **extra}]}
        r = requests.post(f"{settings.THEHIVE_URL}/api/v1/query", json=q, headers=h, timeout=T)
        ok = r.status_code == 200
        report(f"TheHive query {kind}", ok, f"HTTP {r.status_code}" + ("" if ok else " (API key? org? permissions?)"))
        if ok:
            items = r.json() if isinstance(r.json(), list) else []
            print(f"      first item keys: {sorted(items[0]) if items else '- (no items yet)'}")
            if items:
                show("first item", {k: items[0].get(k) for k in ("_id", "number", "title", "severity", "status",
                                                                 "stage", "tags", "observableCount", "extraData",
                                                                 "_createdAt")})


# ---------------------------------------------------------------- Shuffle
def shuffle():
    if need("SHUFFLE_API_KEY"):
        return report("Shuffle", False, "missing in .env: SHUFFLE_API_KEY")
    h = {"Authorization": f"Bearer {settings.SHUFFLE_API_KEY}"}
    for wf_id, name in settings.SHUFFLE_WORKFLOWS.items():
        url = f"{settings.SHUFFLE_URL}/api/v1/workflows/{wf_id}/executions"
        r = requests.get(url, headers=h, timeout=T)
        ok = r.status_code == 200
        report(f"Shuffle executions: {name}", ok, f"HTTP {r.status_code}")
        if not ok:
            continue
        d = r.json()
        items = d if isinstance(d, list) else (d.get("executions") or d.get("data") or [])
        print(f"      response type: {type(d).__name__}"
              + ("" if isinstance(d, list) else f", keys: {sorted(d)}") + f", {len(items)} execution(s)")
        if items:
            e = items[0]
            print(f"      first execution keys: {sorted(e)}")
            show("first execution", {k: e.get(k) for k in ("execution_id", "status", "started_at", "completed_at",
                                                           "execution_source")})
            print(f"      execution_argument starts: {str(e.get('execution_argument'))[:200]!r}")
            print(f"      attacker IP we would extract: {shuffle_client.attacker_ip(e.get('execution_argument'))}")
            show("step labels", [((x.get('action') or {}).get('label'), x.get('status')) for x in (e.get('results') or [])])


# ---------------------------------------------------------------- pfSense
def pfsense():
    if need("PFSENSE_USER", "PFSENSE_PASSWORD"):
        return report("pfSense", False, "missing in .env: PFSENSE_USER / PFSENSE_PASSWORD")
    cmd = pfsense_client.build_command("show")  # read-only
    r = requests.post(f"{settings.PFSENSE_URL}/api/v2/diagnostics/command_prompt", json={"command": cmd},
                      auth=(settings.PFSENSE_USER, settings.PFSENSE_PASSWORD),
                      verify=settings.PFSENSE_CA_CERT or False, timeout=T)
    ok = r.status_code == 200
    report(f"pfSense '{cmd}'", ok, f"HTTP {r.status_code}" + ("" if ok else " (user needs REST API + command_prompt privilege)"))
    try:
        d = r.json()
    except ValueError:
        return print("      response is not JSON")
    show("response (top level)", {k: d.get(k) for k in ("code", "status", "response_id", "message")})
    data = d.get("data")
    print(f"      data type: {type(data).__name__}" + (f", keys: {sorted(data)}" if isinstance(data, dict) else ""))
    out = data.get("output") if isinstance(data, dict) else data
    print(f"      first lines: {str(out).splitlines()[:5]}")


if __name__ == "__main__":
    if settings.DEMO_MODE:
        print("Note: DEMO_MODE=true in .env. This checker ignores it and contacts the REAL systems.\n")
    print(f"Wazuh API {settings.WAZUH_API_URL} | indexer {settings.INDEXER_URL} | TheHive {settings.THEHIVE_URL}"
          f" | Shuffle {settings.SHUFFLE_URL} | pfSense {settings.PFSENSE_URL}\n")
    for system, fn in (("Wazuh API", wazuh), ("Wazuh indexer", indexer), ("TheHive", thehive),
                       ("Shuffle", shuffle), ("pfSense", pfsense)):
        print(f"--- {system}")
        attempt(system, fn)
        print()
    failed = [s for s, ok in results if not ok]
    print("=" * 60)
    print("ALL PASS" if not failed else f"{len(failed)} check(s) FAILED: " + "; ".join(failed))
    sys.exit(1 if failed else 0)
