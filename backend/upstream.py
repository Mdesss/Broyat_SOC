"""One error type for every upstream system (Wazuh, indexer, TheHive, Shuffle, pfSense).

main.py turns it into a clean HTTP 502 such as {"detail": "Can't reach TheHive"}.
Only the exception *type* is ever logged: exception text can contain URLs or tokens.
"""
import logging

import requests

log = logging.getLogger("uvicorn.error")


class UpstreamError(Exception):
    def __init__(self, system, status=None):
        self.system = system
        self.status = status
        super().__init__(system)

    @property
    def detail(self):
        if self.status is None:
            return f"Can't reach {self.system}"
        if self.status == "bad-response":
            return f"{self.system} sent a response we could not read"
        return f"{self.system} returned an error (status {self.status})"


def call(system, fn):
    """Run fn() (one HTTP call); turn network errors into UpstreamError."""
    try:
        return fn()
    except requests.RequestException as e:
        log.warning("%s request failed: %s", system, type(e).__name__)
        raise UpstreamError(system) from None


def check(system, r):
    """Raise UpstreamError for a non-2xx response."""
    if r.status_code >= 400:
        log.warning("%s returned status %s", system, r.status_code)
        raise UpstreamError(system, r.status_code)
    return r


def as_json(system, r):
    try:
        return r.json()
    except ValueError:
        raise UpstreamError(system, "bad-response") from None
