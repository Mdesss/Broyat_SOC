import datetime as dt
import hashlib
import sys
import time
from collections import defaultdict, deque

import requests

import settings
import wazuh_client as wazuh
from db import KV, LinkCode, SessionLocal, TelegramLink, User, init_db

TOKEN = settings.TELEGRAM_BOT_TOKEN
MIN_LEVEL = settings.NOTIFY_MIN_LEVEL
POLL_SECONDS = 20
DIGEST_AFTER = 5      # more alerts than this in one check -> a single summary message
MAX_PER_MINUTE = 10   # hard cap per chat
API = f"https://api.telegram.org/bot{TOKEN}"

bad_codes = defaultdict(deque)  # chat_id -> times of wrong link codes
sent = defaultdict(deque)       # chat_id -> times of messages sent


def tg(method, **params):
    """The only place that talks to Telegram (the notifier's _http). Does nothing in demo mode."""
    if settings.DEMO_MODE:
        return None
    try:
        r = requests.post(f"{API}/{method}", json=params, timeout=15)
        data = r.json()
    except Exception as e:  # never print e: its text can contain the URL (and the token)
        print(f"telegram {method} failed: {type(e).__name__}", flush=True)
        return None
    if not data.get("ok"):
        print(f"telegram {method} error code: {data.get('error_code')}", flush=True)
        return None
    return data["result"]


def kv_get(db, key, default=None):
    row = db.get(KV, key)
    return row.value if row else default


def kv_set(db, key, value):
    row = db.get(KV, key)
    if row:
        row.value = value
    else:
        db.add(KV(key=key, value=value))
    db.commit()


def handle_message(db, msg):
    chat = msg.get("chat", {})
    if chat.get("type") != "private":
        return
    chat_id = chat["id"]
    text = (msg.get("text") or "").strip()

    if text.startswith("/stop"):
        for link in db.query(TelegramLink).filter_by(chat_id=chat_id).all():
            db.delete(link)
        db.commit()
        tg("sendMessage", chat_id=chat_id, text="Alerts stopped. Send /start CODE to link again.")
        return

    if not text.startswith("/start"):
        return
    parts = text.split()
    if len(parts) != 2:
        tg("sendMessage", chat_id=chat_id, text="Send /start followed by your Broyat SOC link code.")
        return

    now = time.time()
    q = bad_codes[chat_id]
    while q and now - q[0] > 900:
        q.popleft()
    if len(q) >= 5:
        return  # too many wrong codes from this chat: ignore silently

    row = db.get(LinkCode, hashlib.sha256(parts[1].encode()).hexdigest())
    if row is None or row.expires < now:
        q.append(now)
        tg("sendMessage", chat_id=chat_id, text="That code is invalid or expired.")
        return

    user = db.get(User, row.user_id)
    link = db.get(TelegramLink, row.user_id)
    if link:
        link.chat_id = chat_id
    else:
        db.add(TelegramLink(user_id=row.user_id, chat_id=chat_id))
    db.delete(row)
    db.commit()
    tg("sendMessage", chat_id=chat_id,
       text=f"Linked to Broyat SOC account '{user.username}'. You will get level {MIN_LEVEL}+ alerts "
            f"for your clients. Send /stop to unlink.")


def recipients(db, groups):
    """chat_id -> True if the user is staff (admin/analyst). Client users get no IPs."""
    out = {}
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u is None or not u.active:
            continue
        if u.role == "admin" or groups & {c.client_name for c in u.clients}:
            out[link.chat_id] = u.role != "client"
    return out


def allowed(chat_id):
    now = time.time()
    q = sent[chat_id]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= MAX_PER_MINUTE:
        return False
    q.append(now)
    return True


def fmt(alert, groups, n=1, staff=True):
    icon = "🔴" if alert["level"] >= 12 else "🟠"
    client = ", ".join(sorted(groups)) or "unassigned"
    desc = alert["description"] or ""
    if not staff:
        desc = wazuh.hide_ips(desc)
    desc = desc[:200] + (f" (×{n})" if n > 1 else "")
    return f"{icon} Broyat SOC alert\nClient: {client}\nLevel {alert['level']} · {alert['agent']}\n{desc}"


def send(chat_id, items, staff=True):
    if len(items) > DIGEST_AFTER:
        worst = max(a["level"] for a, _ in items)
        if allowed(chat_id):
            tg("sendMessage", chat_id=chat_id,
               text=f"🔴 Broyat SOC: {len(items)} alerts at level {MIN_LEVEL}+ (highest: {worst}). "
                    f"Open the dashboard for details.")
        return
    grouped = {}
    for alert, groups in items:
        key = (alert["agent"], alert["description"], alert["level"], tuple(sorted(groups)))
        if key in grouped:
            grouped[key][2] += 1
        else:
            grouped[key] = [alert, groups, 1]
    for alert, groups, n in grouped.values():
        if allowed(chat_id):
            tg("sendMessage", chat_id=chat_id, text=fmt(alert, groups, n, staff))


def now_ts():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def cycle(db):
    db.query(LinkCode).filter(LinkCode.expires < time.time()).delete()
    db.commit()

    # 1) Telegram messages (link codes, /stop)
    offset = int(kv_get(db, "tg_offset", "0"))
    for upd in tg("getUpdates", offset=offset, timeout=0, allowed_updates=["message"]) or []:
        offset = upd["update_id"] + 1
        if "message" in upd:
            handle_message(db, upd["message"])
        kv_set(db, "tg_offset", str(offset))

    # 2) New alerts
    last = kv_get(db, "alert_ts")
    if last is None:  # first run: start from now, don't replay history
        kv_set(db, "alert_ts", now_ts())
        return
    alerts = wazuh.alerts_since(last, MIN_LEVEL)
    if not alerts:
        return
    kv_set(db, "alert_ts", alerts[-1]["ts"])

    groups_by_agent = wazuh.approved_groups()
    per_chat, is_staff = defaultdict(list), {}
    for a in alerts:
        groups = groups_by_agent.get(a["agent_id"], set())
        for chat_id, staff in recipients(db, groups).items():
            per_chat[chat_id].append((a, groups))
            is_staff[chat_id] = staff
    for chat_id, items in per_chat.items():
        send(chat_id, items, is_staff.get(chat_id, False))


def send_test(username):
    init_db()
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=username).first()
        link = db.get(TelegramLink, u.id) if u else None
        if not link:
            sys.exit("That user has no linked Telegram chat")
        tg("sendMessage", chat_id=link.chat_id, text="✅ Broyat SOC test message. Alerts will arrive here.")
        print("sent")


def main():
    if not TOKEN:
        sys.exit("TELEGRAM_BOT_TOKEN is not set")
    init_db()
    print(f"notifier started (level {MIN_LEVEL}+)", flush=True)
    while True:
        try:
            with SessionLocal() as db:
                cycle(db)
        except Exception as e:
            print("cycle failed:", type(e).__name__, flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "test":
        send_test(sys.argv[2])
    else:
        main()
