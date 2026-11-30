"""Tolerant timestamp parsing (Wazuh writes '+0000', the indexer 'Z', others '+00:00')."""
import datetime as dt
import re


def parse_ts(s):
    """ISO-8601 text -> timezone-aware datetime, or None if it can't be read."""
    if not isinstance(s, str) or not s.strip():
        return None
    v = s.strip().replace(" ", "T", 1)
    v = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", v)
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        d = dt.datetime.fromisoformat(v)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
