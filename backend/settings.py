"""All configuration in one place, read from environment variables.

backend/.env is loaded with python-dotenv. Variables that are already set in the
environment (systemd EnvironmentFile, tests) win over the file.
DEMO_MODE is read here and nowhere else: each connector's _http() asks settings.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).parent
load_dotenv(BASE_DIR / ".env", override=False)


def _str(name, default=""):
    return (os.environ.get(name) or default).strip()


def _url(name, default):
    return _str(name, default).rstrip("/")


def _bool(name, default=False):
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _map(name, default=""):
    """'a=b,c=d' -> {'a': 'b', 'c': 'd'}"""
    out = {}
    for part in _str(name, default).split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() and v.strip():
                out[k.strip()] = v.strip()
    return out


# ---- Mode ----
DEMO_MODE = _bool("DEMO_MODE", False)
# Demo only: make one mock upstream fail on purpose, to show the error states
# (comma list of: wazuh, indexer, thehive, shuffle, pfsense).
MOCK_FAIL = {s.strip().lower() for s in _str("MOCK_FAIL").split(",") if s.strip()}

# ---- App ----
JWT_SECRET = _str("JWT_SECRET")
DB_PATH = Path(_str("DB_PATH", str(BASE_DIR / "broyat.db")))
HTTP_TIMEOUT = (5, _int("HTTP_TIMEOUT", 15))  # (connect, read) seconds

# ---- Wazuh ----  (127.0.0.1, never localhost: localhost can resolve to ::1 and hang)
WAZUH_API_URL = _url("WAZUH_API_URL", "https://127.0.0.1:55000")
WAZUH_API_USER = _str("WAZUH_API_USER")
WAZUH_API_PASSWORD = _str("WAZUH_API_PASSWORD")
INDEXER_URL = _url("INDEXER_URL", "https://127.0.0.1:9200")
INDEXER_USER = _str("INDEXER_USER")
INDEXER_PASSWORD = _str("INDEXER_PASSWORD")
# Path to the Wazuh root CA. Empty = no verification (lab self-signed certs, same as Yeam Ops).
WAZUH_CA_CERT = _str("WAZUH_CA_CERT")
WAZUH_ENROLL_PASSWORD = _str("WAZUH_ENROLL_PASSWORD")
MANAGER_HOST = _str("BROYAT_MANAGER_HOST") or _str("YEAM_MANAGER_HOST")

# ---- TheHive ----
THEHIVE_URL = _url("THEHIVE_URL", "http://172.20.10.12:9000")
THEHIVE_API_KEY = _str("THEHIVE_API_KEY")
# Client (Wazuh group) -> TheHive tag. A client not listed uses its own name as the tag.
THEHIVE_CLIENT_TAGS = _map("THEHIVE_CLIENT_TAGS", "client-b=client-b")

# ---- Shuffle ----
SHUFFLE_URL = _url("SHUFFLE_URL", "http://172.20.10.12:3001")
SHUFFLE_API_KEY = _str("SHUFFLE_API_KEY")
# workflow id -> display name
SHUFFLE_WORKFLOWS = _map(
    "SHUFFLE_WORKFLOWS",
    "10e929ab-c4fb-4942-a813-aa67a2a63ac9=SSH brute force,"
    "17cffba6-0a1e-4192-8400-dba7181b2333=Web attack - 2 layer response",
)
SHUFFLE_CLIENT = _str("SHUFFLE_CLIENT", "client-b")  # the client these workflows protect
SHUFFLE_HELLO_WEBHOOK = _str("SHUFFLE_HELLO_WEBHOOK")
SHUFFLE_LOOKUP_WEBHOOK = _str("SHUFFLE_LOOKUP_WEBHOOK")
SHUFFLE_CALLBACK_SECRET = _str("SHUFFLE_CALLBACK_SECRET")

# ---- pfSense (Client B firewall "P2") ----
PFSENSE_URL = _url("PFSENSE_URL", "https://172.20.10.9")
PFSENSE_USER = _str("PFSENSE_USER")
PFSENSE_PASSWORD = _str("PFSENSE_PASSWORD")
PFSENSE_CA_CERT = _str("PFSENSE_CA_CERT")
PFSENSE_CLIENT = _str("PFSENSE_CLIENT", "client-b")  # the client this firewall protects
PFSENSE_NAME = _str("PFSENSE_NAME", "P2")

# ---- Telegram ----
TELEGRAM_BOT_TOKEN = _str("TELEGRAM_BOT_TOKEN")
NOTIFY_MIN_LEVEL = _int("NOTIFY_MIN_LEVEL", 10)


def wazuh_verify():
    return WAZUH_CA_CERT or False
