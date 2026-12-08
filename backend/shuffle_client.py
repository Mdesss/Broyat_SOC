"""Shuffle SOAR connector: webhook triggers (unchanged) + reading recent executions.

Read-only towards Shuffle: we never change a workflow.
"""
import ast
import datetime as dt
import ipaddress
import json
import re

import requests

import mockapi
import settings
from upstream import UpstreamError, as_json, call, check

NAME = "Shuffle"


class ShuffleError(Exception):
    pass


def _http(method, url, **kwargs):
    """The only place that talks to Shuffle (API calls and webhooks)."""
    if settings.DEMO_MODE:
        return call(NAME, lambda: mockapi.shuffle(method, url, **kwargs))
    return call(NAME, lambda: requests.request(method, url, timeout=settings.HTTP_TIMEOUT, **kwargs))


def trigger(env_name, payload):
    """POST payload to the webhook stored in setting env_name; returns the execution id."""
    url = getattr(settings, env_name, "")
    if not url:
        raise ShuffleError("webhook not configured")
    try:
        r = _http("POST", url, json=payload)
        r.raise_for_status()
        return r.json().get("execution_id")
    except Exception as e:
        # Only the exception type: its text can contain the webhook URL, which is a secret.
        raise ShuffleError(type(e).__name__) from None


# ---------------------------------------------------------------- executions
# Shuffle status names (FINISHED verified on the real server). A workflow can be
# FINISHED even when one step failed; that shows up in "steps" (status FAILURE), not in the result.
STATUS = {  # Shuffle execution status -> our result
    "FINISHED": "success",
    "ABORTED": "failed",
    "FAILURE": "failed",
    "EXECUTING": "running",
    "WAITING": "running",
}
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _iso(seconds):
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return None
    if s <= 0:
        return None
    if s > 10 ** 11:  # milliseconds
        s //= 1000
    return dt.datetime.fromtimestamp(s, dt.timezone.utc).isoformat()


def _ip_ok(v):
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _argument(argument):
    """The execution argument as a dict, with all_fields as a dict too (or {}).

    Verified on the real server: Wazuh's integration sends {"severity", "pretext", "title", "text",
    "rule_id", "timestamp", "id", "all_fields"}, and all_fields arrives as TEXT in Python style
    ("{'rule': {'level': 10, ...}}"), not as JSON. ast.literal_eval only reads plain values
    (dicts, strings, numbers), it never runs code, so it is safe on this untrusted text.
    """
    obj = argument
    if isinstance(argument, str):
        try:
            obj = json.loads(argument)
        except ValueError:
            return None
    if not isinstance(obj, dict):
        return None
    af = obj.get("all_fields")
    if isinstance(af, str) and len(af) < 200_000:
        try:
            af = json.loads(af)
        except ValueError:
            try:
                af = ast.literal_eval(af)
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                af = None
    return {**obj, "all_fields": af if isinstance(af, dict) else {}}


def attacker_ip(argument):
    """Find the attacker IP in an execution argument (the alert Wazuh sent to the webhook).

    First all_fields.data.srcip (the real alert field), then data.srcip / srcip at the top level,
    and only as a last resort the first IPv4 address in the text.
    """
    if not argument:
        return None
    obj = _argument(argument)
    if isinstance(obj, dict):
        for path in (("all_fields", "data", "srcip"), ("data", "srcip"), ("srcip",), ("ip",),
                     ("all_fields", "data", "win", "eventdata", "ipAddress")):
            cur = obj
            for p in path:
                cur = cur.get(p) if isinstance(cur, dict) else None
            if cur and _ip_ok(cur):
                return _ip_ok(cur)
    m = _IPV4.search(argument if isinstance(argument, str) else json.dumps(argument))
    return _ip_ok(m.group(0)) if m else None


def _rule(argument):
    obj = _argument(argument)
    if not obj:
        return None
    rule = obj["all_fields"].get("rule")
    rule = rule if isinstance(rule, dict) else {}
    return {"id": str(rule.get("id") or obj.get("rule_id") or "") or None,
            "level": rule.get("level"), "description": rule.get("description") or obj.get("title")}


def _slim(ex, wf_id):
    results = ex.get("results") or []
    steps = []
    for r in results if isinstance(results, list) else []:
        action = r.get("action") or {}
        steps.append({"label": action.get("label") or action.get("name") or "step",
                      "app": action.get("app_name"), "status": r.get("status"),
                      "ended_at": _iso(r.get("completed_at"))})
    argument = ex.get("execution_argument")
    status = (ex.get("status") or "").upper()
    return {
        # Never copy "authorization" or full results: they can hold secrets.
        "id": ex.get("execution_id"),
        "workflow_id": ex.get("workflow_id") or wf_id,
        "workflow": settings.SHUFFLE_WORKFLOWS.get(wf_id) or (ex.get("workflow") or {}).get("name"),
        "status": status or None,
        "result": STATUS.get(status, "unknown"),
        "started_at": _iso(ex.get("started_at")),
        "ended_at": _iso(ex.get("completed_at")),
        "ip": attacker_ip(argument),
        "rule": _rule(argument),
        "steps": steps,
        "notified": any("telegram" in f"{s['label']} {s['app']}".lower() and s["status"] == "SUCCESS"
                        for s in steps),
    }


def executions(wf_id, limit=20):
    # VERIFY TOMORROW: endpoint and shape. Shuffle 1.x: GET /api/v1/workflows/<id>/executions
    # returns a JSON list. Newer builds may return {"executions": [...]} (handled) or use
    # /api/v2/workflows/<id>/executions.
    r = _http("GET", f"{settings.SHUFFLE_URL}/api/v1/workflows/{wf_id}/executions",
              headers={"Authorization": f"Bearer {settings.SHUFFLE_API_KEY}"})
    check(NAME, r)
    data = as_json(NAME, r)
    if isinstance(data, dict):
        data = data.get("executions") or data.get("data") or []
    items = [_slim(e, wf_id) for e in data if isinstance(e, dict)] if isinstance(data, list) else []
    items.sort(key=lambda e: e["started_at"] or "", reverse=True)
    return items[:limit]


def recent_executions(limit=20):
    out = []
    for wf_id in settings.SHUFFLE_WORKFLOWS:
        out += executions(wf_id, limit)
    out.sort(key=lambda e: e["started_at"] or "", reverse=True)
    return out[:limit]


def ping():
    try:
        recent_executions(1)
        return {NAME: "ok"}
    except UpstreamError as e:
        return {NAME: e.detail}
