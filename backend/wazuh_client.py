"""Wazuh connector: Wazuh API (agents, groups, SCA) + Wazuh indexer (alerts).

Every HTTP call goes through _http(). In DEMO_MODE it is answered by mockapi
with the same raw JSON the real servers return, so everything below runs the
same code path on fake and real data.
"""
import ipaddress
import re
import time

import requests
import urllib3

import mockapi
import settings
from upstream import UpstreamError, as_json, call, check

# Lab only: Wazuh uses self-signed certs. Set WAZUH_CA_CERT in .env to verify them.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API = "Wazuh"
IDX = "Wazuh indexer"

# Only fetch the fields a dashboard needs, not the whole alert document.
ALERT_FIELDS = [
    "id", "timestamp", "full_log",
    "agent.id", "agent.name",
    "rule.id", "rule.level", "rule.description", "rule.groups",
    "rule.mitre.id", "rule.mitre.technique",
    "data.srcip",
    "data.sca.check.result", "data.sca.check.title",
    "data.win.system.eventID", "data.win.system.message",
    "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName",
    "data.win.eventdata.ipAddress", "data.win.eventdata.logonType",
]

LEVEL_BANDS = [
    {"key": "low", "to": 7},
    {"key": "medium", "from": 7, "to": 9},
    {"key": "high", "from": 9, "to": 12},
    {"key": "critical", "from": 12},
]


# ---------------------------------------------------------------- HTTP
def _http(method, base, path, **kwargs):
    """The only place that talks to Wazuh. base is 'api' or 'indexer'."""
    if settings.DEMO_MODE:
        fake = mockapi.wazuh_api if base == "api" else mockapi.indexer
        url = (settings.WAZUH_API_URL if base == "api" else settings.INDEXER_URL) + path
        return call(API if base == "api" else IDX, lambda: fake(method, url, **kwargs))
    if base == "api":
        url, name = settings.WAZUH_API_URL + path, API
    else:
        url, name = settings.INDEXER_URL + path, IDX
        kwargs.setdefault("auth", (settings.INDEXER_USER, settings.INDEXER_PASSWORD))
    return call(name, lambda: requests.request(
        method, url, verify=settings.wazuh_verify(), timeout=settings.HTTP_TIMEOUT, **kwargs))


def get_token():
    r = _http("POST", "api", "/security/user/authenticate?raw=true",
              auth=(settings.WAZUH_API_USER, settings.WAZUH_API_PASSWORD))
    check(API, r)
    return r.text.strip()


_tok = {"v": None, "t": 0.0}


def _api(method, path, **kwargs):
    """Wazuh API call, reusing one login token for about 10 minutes."""
    def login():
        _tok["v"], _tok["t"] = get_token(), time.time()

    def fetch():
        return _http(method, "api", path, headers={"Authorization": f"Bearer {_tok['v']}"}, **kwargs)

    if _tok["v"] is None or time.time() - _tok["t"] > 600:
        login()
    r = fetch()
    if r.status_code == 401:
        login()
        r = fetch()
    check(API, r)
    return as_json(API, r)


def _cached_get(path):  # kept for compatibility with older callers
    return _api("GET", path)


def _items(resp):
    return ((resp or {}).get("data") or {}).get("affected_items") or []


def _search(body):
    r = _http("POST", "indexer", "/wazuh-alerts-*/_search", json=body)
    check(IDX, r)
    return as_json(IDX, r)


def _hits(resp):
    return [h.get("_source") or {} for h in ((resp or {}).get("hits") or {}).get("hits") or []]


def _aggs(resp, name):
    return ((resp or {}).get("aggregations") or {}).get(name) or {}


# ---------------------------------------------------------------- Wazuh API
def list_agents():
    return _items(_api("GET", "/agents"))


def _raw_list_clients():
    return [{"name": g.get("name"), "agents": g.get("count", 0)}
            for g in _items(_api("GET", "/groups")) if g.get("name")]


def create_client(name):
    return _api("POST", "/groups", json={"group_id": name})


def _raw_client_agents(name):
    return _items(_api("GET", f"/groups/{name}/agents"))


def assign_agent(agent_id, name):
    return _api("PUT", f"/agents/{agent_id}/group/{name}")


def agent_posture(agent_id):
    try:
        items = _items(_api("GET", f"/sca/{agent_id}"))
    except Exception:
        return None
    if not items:
        return None
    p = max(items, key=lambda x: x.get("total_checks") or 0)
    return {
        "policy": p.get("name"),
        "score": p.get("score"),
        "passed": p.get("pass"),
        "failed": p.get("fail"),
        "total": p.get("total_checks"),
        "last_scan": p.get("end_scan"),
    }


# ---------------------------------------------------------------- alerts
def _kind(rule_id, groups, mitre):
    """A plain-language category, safe to show to the client role."""
    g = set(groups or [])
    m = set(mitre or [])
    if "sca" in g:
        return "posture"
    if "sql_injection" in g or "T1190" in m:
        return "web_attack"
    if "web_scan" in g or any(x.startswith("T1595") for x in m):
        return "web_scan"
    if "sshd" in g and ("authentication_failures" in g or "brute_force" in g):
        return "password_guessing"
    if "authentication_failures" in g or "T1110" in m:
        return "password_guessing"
    if "authentication_failed" in g or "win_authentication_failed" in g or "invalid_login" in g:
        return "login_failed"
    if "syscheck" in g:
        return "file_changed"
    if "account_changed" in g or "T1098" in m:
        return "account_changed"
    if "authentication_success" in g:
        return "login_ok"
    return "other"


def _slim(src):
    rule = src.get("rule") or {}
    agent = src.get("agent") or {}
    data = src.get("data") or {}
    check_ = (data.get("sca") or {}).get("check") or {}
    win = data.get("win") or {}
    wsys = win.get("system") or {}
    wdata = win.get("eventdata") or {}
    mitre = rule.get("mitre") or {}
    groups = rule.get("groups") or []
    return {
        "id": src.get("id"),
        "time": src.get("timestamp"),
        "agent_id": agent.get("id"),
        "agent": agent.get("name"),
        "level": rule.get("level"),
        "rule_id": rule.get("id"),
        "description": rule.get("description"),
        "groups": groups,
        "mitre": mitre.get("id") or [],
        "mitre_names": mitre.get("technique") or [],
        "kind": _kind(rule.get("id"), groups, mitre.get("id")),
        "srcip": data.get("srcip"),
        "log": (src.get("full_log") or "")[:300],
        "check_result": check_.get("result"),
        "check_title": check_.get("title"),
        "win_event_id": wsys.get("eventID"),
        "win_message": (wsys.get("message") or "")[:300] or None,
        "win_target_user": wdata.get("targetUserName"),
        "win_subject_user": wdata.get("subjectUserName"),
        "win_source_ip": wdata.get("ipAddress"),
        "win_logon_type": wdata.get("logonType"),
    }


def _min_level(n):
    return [{"range": {"rule.level": {"gte": n}}}] if n else []


def _base_query(agent_ids, hours=None, threats_only=True, extra=None):
    filters = []
    if agent_ids is not None:
        filters.append({"terms": {"agent.id": agent_ids}})
    if hours:
        filters.append({"range": {"@timestamp": {"gte": f"now-{hours}h"}}})
    filters += extra or []
    must_not = [{"term": {"rule.groups": "sca"}}] if threats_only else []
    return {"bool": {"filter": filters, "must_not": must_not}}


def latest_alerts(n=5, agent_ids=None, min_level=0, category=None, srcip=None):
    # A client with no agents must return nothing, never everything.
    if agent_ids is not None and not agent_ids:
        return []

    filters, must_not = [], []
    if agent_ids is not None:
        filters.append({"terms": {"agent.id": agent_ids}})
    if min_level:
        filters.append({"range": {"rule.level": {"gte": min_level}}})
    if srcip:
        filters.append({"term": {"data.srcip": srcip}})
    if category == "posture":
        filters.append({"term": {"rule.groups": "sca"}})
    elif category == "threats":
        must_not.append({"term": {"rule.groups": "sca"}})

    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ALERT_FIELDS,
        "query": {"bool": {"filter": filters, "must_not": must_not}},
    }
    return [_slim(s) for s in _hits(_search(body))]


def alert_summary(agent_ids, hours=24):
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "hours": hours}
    if not agent_ids:
        return out
    body = {
        "size": 0,
        "query": _base_query(agent_ids, hours),
        "aggs": {"bands": {"range": {"field": "rule.level", "keyed": True, "ranges": LEVEL_BANDS}}},
    }
    buckets = _aggs(_search(body), "bands").get("buckets") or {}
    for k in ("critical", "high", "medium", "low"):
        out[k] = (buckets.get(k) or {}).get("doc_count", 0)
    return out


# Allowlist, not blocklist: anything not listed here is hidden from the client role.
# (srcip, rule_id, logs, Windows user names and IPs are deliberately NOT here.)
CLIENT_SAFE = (
    "id", "time", "agent", "level", "description",
    "groups", "mitre", "mitre_names", "kind", "check_result", "check_title",
)


_IP_CANDIDATE = re.compile(r"[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*")


def hide_ips(text):
    """Remove IP addresses from free text (e.g. rule 100100 'SSH brute force from <ip>')."""
    if not isinstance(text, str):
        return text

    def repl(m):
        tok = m.group(0)
        for core in (tok, tok.rstrip(".:"), tok.strip(".:")):
            try:
                ipaddress.ip_address(core)
            except ValueError:
                continue
            return tok.replace(core, "[hidden]", 1)
        return tok

    return _IP_CANDIDATE.sub(repl, text)


def redact_for_client(alert):
    out = {k: alert.get(k) for k in CLIENT_SAFE}
    out["description"] = hide_ips(out.get("description"))
    out["check_title"] = hide_ips(out.get("check_title"))
    return out


AGENT_CLIENT_SAFE = ("id", "name", "status", "os", "lastKeepAlive", "dateAdd", "group")


def redact_agent_for_client(agent):
    a = {k: agent.get(k) for k in AGENT_CLIENT_SAFE if k in agent}
    if isinstance(a.get("os"), dict):
        a["os"] = {k: a["os"].get(k) for k in ("name", "version", "platform") if k in a["os"]}
    return a


def alerts_since(ts, min_level, n=50):
    """New non-posture alerts after timestamp ts, oldest first (used by the notifier)."""
    body = {
        "size": n,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "_source": ["@timestamp", "agent.id", "agent.name", "rule.level", "rule.description"],
        "query": _base_query(None, extra=[
            {"range": {"@timestamp": {"gt": ts}}},
            {"range": {"rule.level": {"gte": min_level}}},
        ]),
    }
    out = []
    for s in _hits(_search(body)):
        if not s.get("@timestamp"):
            continue
        out.append({
            "ts": s["@timestamp"],
            "agent_id": (s.get("agent") or {}).get("id"),
            "agent": (s.get("agent") or {}).get("name"),
            "level": (s.get("rule") or {}).get("level", 0),
            "description": (s.get("rule") or {}).get("description", ""),
        })
    return out


def alert_timeline(agent_ids, hours=24, min_level=0):
    """Alerts per hour for the last N hours (posture checks excluded), oldest first."""
    now_h = int(time.time() // 3600) * 3600
    slots = [now_h - 3600 * i for i in range(hours - 1, -1, -1)]
    counts = {s: 0 for s in slots}
    if agent_ids:
        body = {
            "size": 0,
            "query": _base_query(agent_ids, hours, extra=_min_level(min_level)),
            "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}},
        }
        for b in _aggs(_search(body), "h").get("buckets") or []:
            try:
                k = int(b.get("key")) // 1000
            except (TypeError, ValueError):
                continue
            if k in counts:
                counts[k] = b.get("doc_count", 0)
    return [{"t": s * 1000, "n": counts[s]} for s in slots]


def alert_counts_by_agent(agent_ids, hours=24):
    out = {i: {"critical": 0, "high": 0, "medium": 0, "low": 0} for i in agent_ids}
    if not agent_ids:
        return out
    body = {
        "size": 0,
        "query": _base_query(agent_ids, hours),
        "aggs": {"a": {
            "terms": {"field": "agent.id", "size": 200},
            "aggs": {"bands": {"range": {"field": "rule.level", "keyed": True, "ranges": LEVEL_BANDS}}},
        }},
    }
    for b in _aggs(_search(body), "a").get("buckets") or []:
        key = str(b.get("key"))
        if key in out:
            bands = (b.get("bands") or {}).get("buckets") or {}
            for k in out[key]:
                out[key][k] = (bands.get(k) or {}).get("doc_count", 0)
    return out


def _num(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def top_attackers(agent_ids, hours=24, size=10):
    """Top source IPs (data.srcip) with alert count, highest level and last time seen."""
    if not agent_ids:
        return []
    body = {
        "size": 0,
        "query": _base_query(agent_ids, hours),
        "aggs": {"ips": {
            # VERIFY TOMORROW: data.srcip must be a keyword field in the wazuh-alerts template
            # (it is in the stock Wazuh 4.x template). If the indexer answers 400, use "data.srcip.keyword".
            "terms": {"field": "data.srcip", "size": size},
            "aggs": {"max_level": {"max": {"field": "rule.level"}},
                     "last_seen": {"max": {"field": "@timestamp"}}},
        }},
    }
    out = []
    for b in _aggs(_search(body), "ips").get("buckets") or []:
        last = b.get("last_seen") or {}
        out.append({
            "ip": str(b.get("key")),
            "count": b.get("doc_count", 0),
            "max_level": _num((b.get("max_level") or {}).get("value")),
            "last_seen": last.get("value_as_string"),
        })
    return out


def top_mitre(agent_ids, hours=24, size=10, min_level=0):
    """Top MITRE technique IDs with their names."""
    if not agent_ids:
        return []
    body = {
        "size": 0,
        "query": _base_query(agent_ids, hours, extra=_min_level(min_level)),
        "aggs": {"t": {
            "terms": {"field": "rule.mitre.id", "size": size},
            "aggs": {"max_level": {"max": {"field": "rule.level"}}},
        }},
    }
    buckets = _aggs(_search(body), "t").get("buckets") or []
    if not buckets:
        return []
    # Names: rule.mitre.id and rule.mitre.technique are parallel arrays, so read a few
    # alerts per technique and pair them up by position.
    names = {}
    sample = {"size": 300, "_source": ["rule.mitre.id", "rule.mitre.technique"],
              "query": _base_query(agent_ids, hours, extra=_min_level(min_level) + [
                  {"terms": {"rule.mitre.id": [str(b.get("key")) for b in buckets]}}])}
    for s in _hits(_search(sample)):
        m = (s.get("rule") or {}).get("mitre") or {}
        for tid, name in zip(m.get("id") or [], m.get("technique") or []):
            names.setdefault(tid, name)
    return [{"id": str(b.get("key")), "name": names.get(str(b.get("key"))),
             "count": b.get("doc_count", 0),
             "max_level": _num((b.get("max_level") or {}).get("value"))} for b in buckets]


def alerts_for_ip(ip, agent_ids=None, hours=72, n=500):
    """All non-posture alerts with data.srcip == ip, oldest first (for the attack story)."""
    if agent_ids is not None and not agent_ids:
        return []
    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "asc"}}],
        "_source": ALERT_FIELDS,
        "query": _base_query(agent_ids, hours, extra=[{"term": {"data.srcip": ip}}]),
    }
    return [_slim(s) for s in _hits(_search(body))]


def ping():
    """Health check: one cheap call to each Wazuh service."""
    out = {}
    for name, fn in ((API, lambda: _api("GET", "/agents?limit=1")),
                     (IDX, lambda: _search({"size": 0, "query": {"match_all": {}}}))):
        try:
            fn()
            out[name] = "ok"
        except UpstreamError as e:
            out[name] = e.detail
    return out


# ---------------------------------------------------------------- approval layer
# Only machines an admin approved count for a client (table ApprovedAgent).
def _approved_ids(client):
    from db import ApprovedAgent, SessionLocal

    with SessionLocal() as db:
        return {r.agent_id for r in db.query(ApprovedAgent).filter_by(client=client)}


def client_agents(name):
    """Approved machines of a client."""
    ok = _approved_ids(name)
    return [a for a in _raw_client_agents(name) if a.get("id") in ok]


def pending_agents(name):
    ok = _approved_ids(name)
    return [a for a in _raw_client_agents(name) if a.get("id") not in ok]


def approved_groups():
    """agent id -> set of client names it is approved for."""
    from db import ApprovedAgent, SessionLocal

    out = {}
    with SessionLocal() as db:
        for r in db.query(ApprovedAgent):
            out.setdefault(r.agent_id, set()).add(r.client)
    return out


def list_clients():
    """Clients (Wazuh groups) with display names and approved-machine counts."""
    from db import ClientProfile, SessionLocal

    with SessionLocal() as db:
        display = {r.client: r.display_name for r in db.query(ClientProfile)}
    out = []
    for c in _raw_list_clients():
        c = dict(c)
        c["display"] = display.get(c["name"])
        if c["name"] != "default":
            c["agents"] = len(_approved_ids(c["name"]))
        out.append(c)
    return out


def machines(name, with_ip=False):
    agents = client_agents(name)[:100]
    ids = [a.get("id") for a in agents if a.get("id")]
    counts = alert_counts_by_agent(ids)
    out = []
    for a in agents:
        os_ = a.get("os") or {}
        m = {
            "id": a.get("id"),
            "name": a.get("name"),
            "status": a.get("status"),
            "os": os_.get("name"),
            "os_version": os_.get("version"),
            "last_seen": a.get("lastKeepAlive"),
            "date_added": a.get("dateAdd"),
            "alerts": counts.get(a.get("id")),
            "posture": agent_posture(a.get("id")),
        }
        if with_ip:
            m["ip"] = a.get("ip")
            m["agent_version"] = a.get("version")
        out.append(m)
    return out
