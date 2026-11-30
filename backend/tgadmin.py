import argparse
import hashlib
import secrets
import sys
import time

from db import LinkCode, SessionLocal, TelegramLink, User, init_db


def code(a):
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=a.username, active=True).first()
        if not u:
            sys.exit("No such active user")
        raw = secrets.token_urlsafe(6)
        db.query(LinkCode).filter_by(user_id=u.id).delete()
        db.add(LinkCode(
            code_hash=hashlib.sha256(raw.encode()).hexdigest(),
            user_id=u.id,
            expires=time.time() + 900,
        ))
        db.commit()
    print(f"Link code for {a.username} (valid 15 minutes, one use): {raw}")
    print(f"In Telegram, send this to your bot:  /start {raw}")


def unlink(a):
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=a.username).first()
        link = db.get(TelegramLink, u.id) if u else None
        if not link:
            sys.exit("Nothing to unlink")
        db.delete(link)
        db.commit()
    print(f"Unlinked '{a.username}'")


def list_links(a):
    with SessionLocal() as db:
        for u in db.query(User).order_by(User.username):
            linked = "yes" if db.get(TelegramLink, u.id) else "no"
            print(f"{u.username:20} telegram linked: {linked}")


if __name__ == "__main__":
    init_db()
    p = argparse.ArgumentParser(description="Broyat SOC Telegram linking")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("code")
    c.add_argument("username")
    c.set_defaults(fn=code)
    u = sub.add_parser("unlink")
    u.add_argument("username")
    u.set_defaults(fn=unlink)
    sub.add_parser("list").set_defaults(fn=list_links)
    args = p.parse_args()
    args.fn(args)
