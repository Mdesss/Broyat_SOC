import argparse
import getpass
import re
import secrets
import sys
import time

import auth
import audit
from db import ApprovedAgent, SessionLocal, User, UserClient, init_db

USERNAME = re.compile(r"^[a-z0-9._-]{3,32}$")


def create_user(a):
    if not USERNAME.match(a.username):
        sys.exit("Username: 3-32 chars, lowercase letters, digits, . _ -")
    if a.generate:
        pw = secrets.token_urlsafe(15)
    else:
        pw = getpass.getpass("Password (min 12 characters): ")
        if len(pw) < 12:
            sys.exit("Password too short")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match")
    with SessionLocal() as db:
        if db.query(User).filter_by(username=a.username).first():
            sys.exit("User already exists")
        db.add(User(username=a.username, password_hash=auth.hash_password(pw), role=a.role))
        db.commit()
    print(f"Created {a.role} '{a.username}'")
    if a.generate:
        print(f"Generated password (shown once, not stored anywhere): {pw}")


def approve(a):
    """Approve machines (Wazuh agent ids) for a client, same as the admin page button."""
    if not re.match(auth.CLIENT_NAME, a.client):
        sys.exit("Invalid client name")
    with SessionLocal() as db:
        for agent_id in a.agent_ids:
            if not re.fullmatch(r"[0-9]{3,6}", agent_id):
                sys.exit(f"Invalid agent id: {agent_id}")
            if db.get(ApprovedAgent, (agent_id, a.client)):
                print(f"{agent_id} already approved for {a.client}")
                continue
            db.add(ApprovedAgent(agent_id=agent_id, client=a.client, approved_by="manage.py", ts=time.time()))
            db.commit()
            audit.record(db, "manage.py", "machine.approve", agent_id, "client=" + a.client)
            print(f"Approved {agent_id} for {a.client}")


def grant(a):
    if not re.match(auth.CLIENT_NAME, a.client):
        sys.exit("Invalid client name")
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=a.username).first()
        if not u:
            sys.exit("No such user")
        if u.role == "admin":
            sys.exit("Admins already see every client")
        if not db.get(UserClient, (u.id, a.client)):
            db.add(UserClient(user_id=u.id, client_name=a.client))
            db.commit()
    print(f"'{a.username}' can now access client '{a.client}'")


def list_users(a):
    with SessionLocal() as db:
        for u in db.query(User).order_by(User.username):
            clients = ",".join(sorted(c.client_name for c in u.clients)) or "-"
            print(f"{u.username:20} {u.role:8} active={u.active}  clients={clients}")


def disable(a):
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=a.username).first()
        if not u:
            sys.exit("No such user")
        u.active = False
        db.commit()
    print(f"Disabled '{a.username}'")


def set_password(a):
    pw = getpass.getpass("New password (min 12 characters): ")
    if len(pw) < 12:
        sys.exit("Password too short")
    if pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=a.username).first()
        if not u:
            sys.exit("No such user")
        u.password_hash = auth.hash_password(pw)
        db.commit()
    print(f"Password updated for '{a.username}'")


if __name__ == "__main__":
    init_db()
    audit.ensure()
    p = argparse.ArgumentParser(description="Broyat SOC user management")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create-user")
    c.add_argument("username")
    c.add_argument("--role", choices=auth.ROLES, required=True)
    c.add_argument("--generate", action="store_true", help="generate a random password and print it once")
    c.set_defaults(fn=create_user)

    ap = sub.add_parser("approve")
    ap.add_argument("client")
    ap.add_argument("agent_ids", nargs="+")
    ap.set_defaults(fn=approve)

    g = sub.add_parser("grant")
    g.add_argument("username")
    g.add_argument("client")
    g.set_defaults(fn=grant)

    sub.add_parser("list-users").set_defaults(fn=list_users)

    d = sub.add_parser("disable")
    d.add_argument("username")
    d.set_defaults(fn=disable)

    sp = sub.add_parser("set-password")
    sp.add_argument("username")
    sp.set_defaults(fn=set_password)

    args = p.parse_args()
    args.fn(args)
