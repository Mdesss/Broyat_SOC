import os

import requests


class ShuffleError(Exception):
    pass


def trigger(env_name, payload):
    """POST payload to the webhook stored in the env var env_name; returns the execution id."""
    url = os.environ.get(env_name)
    if not url:
        raise ShuffleError("webhook not configured")
    try:
        r = requests.post(url, json=payload, timeout=10)
        r.raise_for_status()
        return r.json().get("execution_id")
    except Exception as e:
        # Only the exception type: its text can contain the webhook URL, which is a secret.
        raise ShuffleError(type(e).__name__) from None
