from pathlib import Path

from sqlalchemy import Boolean, ForeignKey, String, create_engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
)

DB_PATH = Path(__file__).parent / "yeam.db"
engine = create_engine(
    f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    clients: Mapped[list["UserClient"]] = relationship(
        cascade="all, delete-orphan"
    )


class UserClient(Base):
    __tablename__ = "user_clients"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    client_name: Mapped[str] = mapped_column(String(40), primary_key=True)


def init_db():
    Base.metadata.create_all(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


from sqlalchemy import BigInteger, Float


class TelegramLink(Base):
    __tablename__ = "telegram_links"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    chat_id: Mapped[int] = mapped_column(BigInteger)


class LinkCode(Base):
    __tablename__ = "link_codes"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires: Mapped[float] = mapped_column(Float)


class KV(Base):
    __tablename__ = "kv"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


class LookupResult(Base):
    __tablename__ = "lookup_results"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    client: Mapped[str] = mapped_column(String(40))
    ip: Mapped[str] = mapped_column(String(45))
    requested_by: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(10))
    created: Mapped[float] = mapped_column(Float)
    score: Mapped[int | None] = mapped_column(nullable=True)
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    reports: Mapped[int | None] = mapped_column(nullable=True)


class LookupDetail(Base):
    __tablename__ = "lookup_details"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    isp: Mapped[str | None] = mapped_column(String(120), nullable=True)
    usage_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reporters: Mapped[int | None] = mapped_column(nullable=True)
    last_reported: Mapped[str | None] = mapped_column(String(40), nullable=True)
    is_tor: Mapped[bool | None] = mapped_column(nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(40))
    target: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(String(300))


class ApprovedAgent(Base):
    __tablename__ = "approved_agents"

    agent_id: Mapped[str] = mapped_column(String(10), primary_key=True)
    client: Mapped[str] = mapped_column(String(40), primary_key=True)
    approved_by: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)


class ClientProfile(Base):
    __tablename__ = "client_profiles"

    client: Mapped[str] = mapped_column(String(40), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(80))
    created_by: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)
