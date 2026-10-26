import threading
import time
from collections import deque

WINDOW = 15 * 60  # seconds
MAX_USER = 5
MAX_IP = 20
MAX_KEYS = 10000

_lock = threading.Lock()
_fails = {}  # key -> deque of failure timestamps


def _recent(key, now):
    q = _fails.get(key)
    if q is None:
        return 0
    while q and now - q[0] > WINDOW:
        q.popleft()
    if not q:
        del _fails[key]
        return 0
    return len(q)


def retry_after(user_key, ip_key):
    """Seconds the caller must wait, or 0 if allowed."""
    now = time.time()
    wait = 0
    with _lock:
        for key, limit in ((user_key, MAX_USER), (ip_key, MAX_IP)):
            if _recent(key, now) >= limit:
                wait = max(wait, int(WINDOW - (now - _fails[key][0])) + 1)
    return wait


def record_failure(*keys):
    now = time.time()
    with _lock:
        for key in keys:
            _fails.setdefault(key, deque()).append(now)
        while len(_fails) > MAX_KEYS:  # memory cap: drop the oldest key
            _fails.pop(next(iter(_fails)))


def clear(key):
    with _lock:
        _fails.pop(key, None)
