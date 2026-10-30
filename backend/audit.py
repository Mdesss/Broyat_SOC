import time

from sqlalchemy import text

from db import AuditLog, engine


def ensure():
    """Make the audit table append-only at the database level."""
    with engine.begin() as c:
        c.execute(text(
            "CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log "
            "BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"))
        c.execute(text(
            "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log "
            "BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"))


def record(db, actor, action, target="", detail=""):
    db.add(AuditLog(ts=time.time(), actor=actor, action=action,
                    target=target[:64], detail=detail[:300]))
    db.commit()
