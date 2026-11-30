"""pfSense P2 connector (pfSense 2.7.2 + REST API package v2, basic auth).

SECURITY: this sends shell commands to the firewall through
POST /api/v2/diagnostics/command_prompt. Rules:
  * only two commands exist, built from fixed templates (show, delete);
  * the table name is a constant;
  * the IP is parsed with ipaddress and the *re-serialized* value is inserted,
    so text typed by a user never reaches the command line;
  * no other command can be built (ValueError).
"""
import ipaddress
import logging
import re

import requests
import urllib3

import mockapi
import settings
from upstream import UpstreamError, as_json, call, check

NAME = "pfSense"
TABLE = "wazuh_blocklist"  # fixed: the pf table Shuffle adds attackers to
_TEMPLATES = {
    "show": "pfctl -t {table} -T show",
    "delete": "pfctl -t {table} -T delete {ip}",
}
_SAFE_IP_TEXT = re.compile(r"^[0-9a-fA-F:.]{2,45}$")
log = logging.getLogger("uvicorn.error")

if not settings.PFSENSE_CA_CERT:
    # VERIFY TOMORROW: P2 uses a self-signed certificate. Without PFSENSE_CA_CERT we skip TLS
    # verification for this host only (verify=False is passed on pfSense calls, nowhere else).
    # Risk: someone on the 172.20.10.x network could impersonate P2 and read the basic-auth
    # password. Fix: export P2's cert (System > Cert Manager) and set PFSENSE_CA_CERT=/path/p2.pem.
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class InvalidIP(ValueError):
    pass


def clean_ip(raw):
    """Return the canonical text of one IP address, or raise InvalidIP.

    Refuses networks (1.2.3.0/24), IPv6 zone ids (fe80::1%eth0), anything with spaces or
    shell characters, and addresses that make no sense in a blocklist.
    """
    if not isinstance(raw, str) or len(raw) > 45 or "%" in raw or "/" in raw:
        raise InvalidIP("not a single IP address")
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        raise InvalidIP("not an IP address") from None
    if getattr(ip, "scope_id", None):
        raise InvalidIP("zone ids are not allowed")
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        raise InvalidIP("this address cannot be in the blocklist")
    text = str(ip)  # re-serialized: only digits, a-f, '.' and ':'
    if not _SAFE_IP_TEXT.fullmatch(text):
        raise InvalidIP("unexpected characters")
    return text


def build_command(action, ip=None):
    """The ONLY way a firewall command is made."""
    if action not in _TEMPLATES:
        raise ValueError("command not allowed")
    if action == "show":
        return _TEMPLATES["show"].format(table=TABLE)
    return _TEMPLATES["delete"].format(table=TABLE, ip=clean_ip(ip))


def _http(method, path, **kwargs):
    """The only place that talks to pfSense."""
    url = settings.PFSENSE_URL + path
    if settings.DEMO_MODE:
        return call(NAME, lambda: mockapi.pfsense(method, url, **kwargs))
    return call(NAME, lambda: requests.request(
        method, url, auth=(settings.PFSENSE_USER, settings.PFSENSE_PASSWORD),
        verify=settings.PFSENSE_CA_CERT or False, timeout=settings.HTTP_TIMEOUT, **kwargs))


def _run(command):
    r = _http("POST", "/api/v2/diagnostics/command_prompt", json={"command": command})
    check(NAME, r)
    body = as_json(NAME, r)
    # VERIFY TOMORROW: REST API v2 answers {"code":200,"status":"ok","response_id":"SUCCESS",
    # "message":"","data":{"command":..., "output":...}}. The field name "output" is our best
    # reading of the docs; we also accept "result"/"stdout" or a plain string in data.
    if not isinstance(body, dict):
        raise UpstreamError(NAME, "bad-response")
    data = body.get("data")
    if isinstance(data, str):
        return data
    if isinstance(data, dict):
        for k in ("output", "result", "stdout"):
            if isinstance(data.get(k), str):
                return data[k]
        return ""
    return ""


def blocked_ips():
    """IPs currently in the pf table, sorted."""
    out = _run(build_command("show"))
    ips = set()
    for line in out.splitlines():
        try:
            ips.add(clean_ip(line.strip()))
        except InvalidIP:
            continue  # ignore headers, errors, networks
    return sorted(ips, key=lambda s: (":" in s, ipaddress.ip_address(s)))


def unblock(ip):
    """Remove one IP from the pf table. Returns the canonical IP that was removed."""
    command = build_command("delete", ip)
    output = _run(command)
    # pfctl prints "1/1 addresses deleted." (VERIFY TOMORROW: the REST API may return stderr
    # separately or not at all, so an empty output is not treated as a failure).
    if re.search(r"\b0/1 addresses deleted", output):
        raise UpstreamError(NAME, "not-in-table")
    return command.rsplit(" ", 1)[1]


def ping():
    try:
        blocked_ips()
        return {NAME: "ok"}
    except UpstreamError as e:
        return {NAME: e.detail}
