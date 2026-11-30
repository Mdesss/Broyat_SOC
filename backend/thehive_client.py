"""TheHive 5 connector (API v1, Bearer API key). Read-only.

Alerts and cases are filtered per client by tag (settings.THEHIVE_CLIENT_TAGS,
default: the client name itself, e.g. "client-b").
"""
import datetime as dt

import requests

import mockapi
import settings
from upstream import UpstreamError, as_json, call, check

NAME = "TheHive"
SEVERITY = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def _http(method, path, **kwargs):
    """The only place that talks to TheHive."""
    url = settings.THEHIVE_URL + path
    if settings.DEMO_MODE:
        return call(NAME, lambda: mockapi.thehive(method, url, **kwargs))
    headers = {"Authorization": f"Bearer {settings.THEHIVE_API_KEY}"}
    return call(NAME, lambda: requests.request(
        method, url, headers=headers, timeout=settings.HTTP_TIMEOUT, **kwargs))


def _query(steps):
    r = _http("POST", "/api/v1/query", json={"query": steps})
    check(NAME, r)
    data = as_json(NAME, r)
    return data if isinstance(data, list) else []


def tag_for(client):
    return settings.THEHIVE_CLIENT_TAGS.get(client, client)


def _iso(ms):
    try:
        return dt.datetime.fromtimestamp(int(ms) / 1000, dt.timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _link(kind, _id):
    # VERIFY TOMORROW: TheHive 5 UI links. Seen as /alerts/<id>/details and /cases/<id>/details.
    if not _id:
        return None
    return f"{settings.THEHIVE_URL}/{'alerts' if kind == 'alert' else 'cases'}/{_id}/details"


def _observables(item):
    # VERIFY TOMORROW: alerts carry "observableCount"; for cases we ask for
    # extraData "observableStats" ({"total": n}). Either may be missing in your version.
    if isinstance(item.get("observableCount"), int):
        return item["observableCount"]
    stats = (item.get("extraData") or {}).get("observableStats") or {}
    return stats.get("total") if isinstance(stats.get("total"), int) else None


def _slim(kind, it):
    sev = it.get("severity")
    return {
        "id": it.get("_id"),
        "type": kind,
        "number": it.get("number"),  # cases only; alerts have no number
        "title": it.get("title") or "",
        "description": (it.get("description") or "")[:500],
        "severity": sev if isinstance(sev, int) else None,
        "severity_label": SEVERITY.get(sev, "unknown"),
        "status": it.get("status"),
        "stage": it.get("stage"),
        "tags": [t for t in (it.get("tags") or []) if isinstance(t, str)],
        "created_at": _iso(it.get("_createdAt")),
        "observables": _observables(it),
        "assignee": it.get("assignee"),
        "link": _link(kind, it.get("_id")),
    }


def _steps(kind, tag, start=0, size=25, since_ms=None):
    # VERIFY TOMORROW: TheHive 5 query syntax: {"_name":"filter","_eq":{"_field":"tags","_value":...}},
    # {"_name":"sort","_fields":[{"_createdAt":"desc"}]}, {"_name":"page","from":0,"to":25,"extraData":[...]}.
    flt = {"_eq": {"_field": "tags", "_value": tag}}
    if since_ms is not None:
        flt = {"_and": [flt, {"_gte": {"_field": "_createdAt", "_value": since_ms}}]}
    page = {"_name": "page", "from": start, "to": start + size}
    if kind == "case":
        page["extraData"] = ["observableStats"]
    return [
        {"_name": "listAlert" if kind == "alert" else "listCase"},
        {"_name": "filter", **flt},
        {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
        page,
    ]


def list_items(client, kind, page=0, size=25):
    """Newest first. kind is 'alert' or 'case'."""
    items = _query(_steps(kind, tag_for(client), page * size, size))
    return [_slim(kind, it) for it in items if isinstance(it, dict)]


def _open(item):
    # VERIFY TOMORROW: TheHive 5 "stage" is New / InProgress / Closed; older items may only have "status".
    stage = (item.get("stage") or "").lower()
    status = (item.get("status") or "").lower()
    if stage:
        return stage != "closed"
    return status in ("new", "inprogress", "updated", "open")


def counts(client):
    """Counts only (safe for the client role). Looks at the newest 200 of each."""
    alerts = list_items(client, "alert", 0, 200)
    cases = list_items(client, "case", 0, 200)
    day_ago = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)

    def recent(x):
        try:
            return dt.datetime.fromisoformat(x["created_at"]) >= day_ago
        except (TypeError, ValueError):
            return False

    return {
        "alerts_total": len(alerts),
        "alerts_open": sum(1 for a in alerts if _open(a)),
        "alerts_24h": sum(1 for a in alerts if recent(a)),
        "cases_total": len(cases),
        "cases_open": sum(1 for c in cases if _open(c)),
        "cases_24h": sum(1 for c in cases if recent(c)),
    }


def items_for_ip(client, ip, hours=72):
    """Alerts and cases of a client that mention this IP (title, description or tags).

    VERIFY TOMORROW: this assumes the Shuffle workflows write the attacker IP into the
    alert/case title or description (ours do: "SSH brute force from <ip>"). If they only
    add it as an observable, switch to a listObservable query.
    """
    since = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)).timestamp() * 1000)
    out = []
    for kind in ("alert", "case"):
        for it in _query(_steps(kind, tag_for(client), 0, 100, since)):
            if not isinstance(it, dict):
                continue
            text = " ".join([it.get("title") or "", it.get("description") or "",
                             it.get("sourceRef") or "", " ".join(map(str, it.get("tags") or []))])
            if _contains_ip(text, ip):
                out.append(_slim(kind, it))
    return out


def _contains_ip(text, ip):
    import re
    return re.search(r"(?<![\d.:a-fA-F])" + re.escape(ip) + r"(?![\d.:a-fA-F])", text) is not None


def ping():
    try:
        check(NAME, _http("GET", "/api/status"))
        return {NAME: "ok"}
    except UpstreamError as e:
        return {NAME: e.detail}
