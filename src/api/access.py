"""D01 local identity/session/attribute grants. Deny by default on every read."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import secrets
from uuid import uuid4

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from sqlalchemy import insert, select, update, func
from sqlalchemy.engine import Connection, Engine

from src.access.schema import users, sessions, grants, audit

ROLES = frozenset({"analyst","investigator","assigner","baseline_approver","admin"})
READ_ROLES = frozenset({"analyst","investigator","assigner","baseline_approver"})
_SESSION_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class AccessFailure(Exception):
    """Only fixed public codes; internal reason is audit-only."""
    def __init__(self, code: str, status: int):
        super().__init__(code)
        self.code, self.status = code, status


@dataclass(frozen=True)
class Identity:
    user_id: str
    token_digest: str = field(repr=False)


@dataclass(frozen=True)
class Grant:
    scope_id: str
    host_id: str | None
    actor_id: str | None
    role: str


@dataclass(frozen=True)
class AccessContext:
    user_id: str
    username: str
    access_version: int
    grants: tuple[Grant, ...]

    @property
    def roles(self):
        return frozenset(g.role for g in self.grants)

    @property
    def digest(self):
        values = sorted((g.scope_id, g.host_id or "", g.actor_id or "", g.role) for g in self.grants)
        return hashlib.sha256(json.dumps(values,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()

    @property
    def can_read(self):
        return bool(self.roles & READ_ROLES)


def _identifier(value: str) -> str:
    if not isinstance(value,str) or not value.strip() or value != value.strip() or len(value)>128:
        raise ValueError("Invalid grant identifier")
    return value


def _username(value: str) -> str | None:
    return value.lower() if isinstance(value,str) and _USER_RE.fullmatch(value) else None


def _password_bytes(value: str) -> bool:
    try:
        return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= 1024
    except UnicodeEncodeError:
        return False


class AccessStore:
    """Server-side opaque bearer sessions and DB-backed dynamic permission grants.

    Endpoints never accept principal/scope/role as a trusted identity. A request
    binds to a session digest; every repository operation revalidates it and
    recomputes current grants within the same data-query transaction.
    """
    def __init__(self, engine: Engine, *, session_seconds=28800, clock=None):
        if not 60 <= session_seconds <= 86400:
            raise ValueError("Session duration must be 60..86400 seconds")
        self.engine = engine
        self.session_seconds = session_seconds
        self.clock = clock
        self.hasher = PasswordHasher(time_cost=2,memory_cost=19456,parallelism=1,
                                     hash_len=32,salt_len=16,type=Type.ID)
        self.dummy_hash = self.hasher.hash(secrets.token_urlsafe(32))

    def now(self, conn: Connection) -> datetime:
        if self.clock is not None:
            value=self.clock()
        elif conn.dialect.name=="mariadb":
            value=conn.scalar(select(func.utc_timestamp(6)))
            if isinstance(value,str):
                value=datetime.fromisoformat(value)
        else:
            value=datetime.now(timezone.utc)
        if not isinstance(value,datetime):
            raise RuntimeError("UTC clock unavailable")
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value

    def audit(self, conn, *, operation, outcome, reason, request_id, user_id=None):
        conn.execute(insert(audit).values(audit_id=str(uuid4()), principal_id=user_id,
             operation=operation, outcome=outcome, reason=reason, request_id=request_id,
             occurred_at=self.now(conn)))

    def audit_denial(self, *, operation, reason, request_id, user_id=None):
        with self.engine.begin() as conn:
            self.audit(conn,operation=operation,outcome="denied",reason=reason,
                       request_id=request_id,user_id=user_id)

    def create_user(self, username: str, password: str) -> str:
        name=_username(username)
        if name is None or not _password_bytes(password) or len(password)<15:
            raise ValueError("Use a valid username and password of 15+ characters")
        uid=str(uuid4())
        hashed=self.hasher.hash(password)
        with self.engine.begin() as conn:
            conn.execute(insert(users).values(user_id=uid,username=name,password_hash=hashed,
                 enabled=True,access_version=1,failed_attempts=0,created_at=self.now(conn)))
            self.audit(conn,operation="account.create",outcome="success",reason="local_provision",
                       request_id=str(uuid4()),user_id=uid)
        return uid

    def user_id(self, username: str) -> str | None:
        with self.engine.connect() as conn:
            return conn.scalar(select(users.c.user_id).where(users.c.username==_username(username)))

    def grant(self, user_id: str, *, scope_id: str, host_id: str | None,
              actor_id: str | None, role: str) -> str:
        if role not in ROLES:
            raise ValueError("Unknown role")
        scope_id=_identifier(scope_id)
        if host_id is not None: _identifier(host_id)
        if actor_id is not None: _identifier(actor_id)
        gid=str(uuid4())
        with self.engine.begin() as conn:
            row=conn.execute(select(users.c.user_id).where(users.c.user_id==user_id).with_for_update()).one_or_none()
            if row is None:
                raise ValueError("Unknown user")
            conn.execute(insert(grants).values(grant_id=gid,user_id=user_id,scope_id=scope_id,
                   host_id=host_id,actor_id=actor_id,role=role,enabled=True,created_at=self.now(conn)))
            conn.execute(update(users).where(users.c.user_id==user_id).values(access_version=users.c.access_version+1))
            self.audit(conn,operation="grant.create",outcome="success",reason="local_provision",
                       request_id=str(uuid4()),user_id=user_id)
        return gid

    def revoke_grant(self, grant_id: str) -> bool:
        # Do not establish a repeatable-read snapshot before locking the user.
        with self.engine.connect() as conn:
            owner=conn.scalar(select(grants.c.user_id).where(grants.c.grant_id==grant_id))
        if owner is None:
            return False
        with self.engine.begin() as conn:
            conn.execute(select(users.c.user_id).where(users.c.user_id==owner).with_for_update()).one()
            changed=conn.execute(update(grants).where(grants.c.grant_id==grant_id,
                                grants.c.user_id==owner,grants.c.enabled.is_(True)).values(enabled=False))
            if changed.rowcount!=1: return False
            conn.execute(update(users).where(users.c.user_id==owner).values(access_version=users.c.access_version+1))
            self.audit(conn,operation="grant.revoke",outcome="success",reason="local_provision",
                       request_id=str(uuid4()),user_id=owner)
            return True

    def set_enabled(self, user_id: str, enabled: bool) -> bool:
        with self.engine.begin() as conn:
            changed=conn.execute(update(users).where(users.c.user_id==user_id).values(
                enabled=enabled,access_version=users.c.access_version+1))
            if changed.rowcount!=1: return False
            if not enabled:
                conn.execute(update(sessions).where(sessions.c.user_id==user_id,
                    sessions.c.revoked_at.is_(None)).values(revoked_at=self.now(conn)))
            self.audit(conn,operation="account.status",outcome="success",reason="local_provision",
                       request_id=str(uuid4()),user_id=user_id)
            return True

    def _verify(self, stored, password):
        if not _password_bytes(password):
            password = ""
        try:
            return self.hasher.verify(stored,password)
        except (VerifyMismatchError,VerificationError,InvalidHashError):
            return False

    def login(self, username: str, password: str, request_id: str):
        token=None
        with self.engine.begin() as conn:
            row=conn.execute(select(users).where(users.c.username==_username(username)).with_for_update()).mappings().one_or_none()
            now=self.now(conn)
            valid=self._verify(row["password_hash"] if row else self.dummy_hash,password)
            locked=bool(row and row["locked_until"] and row["locked_until"]>now)
            if not row or not row["enabled"] or locked or not valid:
                if row and row["enabled"] and not locked:
                    attempts=(0 if row["locked_until"] else row["failed_attempts"])+1
                    conn.execute(update(users).where(users.c.user_id==row["user_id"]).values(
                        failed_attempts=attempts,locked_until=now+timedelta(minutes=1) if attempts>=5 else None))
                self.audit(conn,operation="login",outcome="denied",reason="invalid_credentials",
                           request_id=request_id,user_id=row["user_id"] if row else None)
            else:
                conn.execute(update(users).where(users.c.user_id==row["user_id"]).values(
                    failed_attempts=0,locked_until=None))
                token=secrets.token_urlsafe(32)
                expires=now+timedelta(seconds=self.session_seconds)
                conn.execute(insert(sessions).values(token_digest=hashlib.sha256(token.encode()).hexdigest(),
                   user_id=row["user_id"],created_at=now,expires_at=expires))
                self.audit(conn,operation="login",outcome="success",reason=None,
                           request_id=request_id,user_id=row["user_id"])
        return token

    def context(self, conn, identity: Identity) -> AccessContext | None:
        # Lock user first, then session, then grants. All permission mutations
        # share the user lock; no earlier consistent read pins a stale snapshot.
        row=conn.execute(select(users.c.user_id, users.c.username, users.c.access_version).where(
            users.c.user_id==identity.user_id, users.c.enabled.is_(True)
        ).with_for_update()).mappings().one_or_none()
        if row is None:
            return None
        now=self.now(conn)
        session=conn.scalar(select(sessions.c.token_digest).where(
            sessions.c.token_digest==identity.token_digest,
            sessions.c.user_id==identity.user_id,
            sessions.c.revoked_at.is_(None),sessions.c.expires_at>now
        ).with_for_update())
        if session is None:
            return None
        values=conn.execute(select(grants.c.scope_id,grants.c.host_id,grants.c.actor_id,grants.c.role).where(
            grants.c.user_id==row["user_id"],grants.c.enabled.is_(True)).with_for_update()).mappings().all()
        return AccessContext(row["user_id"],row["username"],row["access_version"],
                             tuple(Grant(**dict(v)) for v in values if v["role"] in ROLES))

    def authenticate(self, token: str, request_id: str) -> Identity:
        identity=None
        digest=hashlib.sha256(token.encode()).hexdigest() if _SESSION_RE.fullmatch(token) else ""
        if digest:
            # Resolve the immutable session owner separately. Revalidate all
            # mutable facts in the user-first locking transaction below.
            with self.engine.connect() as conn:
                owner=conn.scalar(select(sessions.c.user_id).where(sessions.c.token_digest==digest))
            if owner is not None:
                identity=Identity(owner,digest)
        with self.engine.begin() as conn:
            if identity is None or self.context(conn,identity) is None:
                identity=None
                self.audit(conn,operation="session.check",outcome="denied",reason="invalid_session",
                           request_id=request_id)
        if identity is None:
            raise AccessFailure("AUTH_REQUIRED",401)
        return identity

    def current(self, identity: Identity, request_id: str, *, require_read=False) -> AccessContext:
        with self.engine.begin() as conn:
            ctx=self.context(conn,identity)
            if ctx is None or (require_read and not ctx.can_read):
                self.audit(conn,operation="access.check",outcome="denied",
                           reason="invalid_session" if ctx is None else "role_not_allowed",
                           request_id=request_id,user_id=identity.user_id)
        if ctx is None:
            raise AccessFailure("AUTH_REQUIRED",401)
        if require_read and not ctx.can_read:
            raise AccessFailure("ACCESS_DENIED",403)
        return ctx

    def logout(self, identity: Identity, request_id: str):
        with self.engine.begin() as conn:
            conn.execute(select(users.c.user_id).where(users.c.user_id==identity.user_id).with_for_update()).one_or_none()
            conn.execute(update(sessions).where(sessions.c.token_digest==identity.token_digest,
                sessions.c.user_id==identity.user_id,sessions.c.revoked_at.is_(None)).values(revoked_at=self.now(conn)))
            self.audit(conn,operation="logout",outcome="success",reason=None,
                       request_id=request_id,user_id=identity.user_id)
