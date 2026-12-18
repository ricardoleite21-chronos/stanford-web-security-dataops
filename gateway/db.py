"""Modelagem relacional e operações parametrizadas com SQLAlchemy Core."""

from pathlib import Path
import csv
import io
from sqlalchemy import (
    MetaData,
    Table,
    Column,
    String,
    Integer,
    ForeignKey,
    CheckConstraint,
    UniqueConstraint,
    create_engine,
    event,
    select,
    insert,
    update,
    delete,
    func,
    and_,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from .security import now, token, digest, password_ok, DUMMY_HASH, totp_step

meta = MetaData()
users = Table(
    "users",
    meta,
    Column("username", String(48), primary_key=True),
    Column("role", String(16), nullable=False),
    Column("team", String(24), nullable=False),
    Column("password_hash", String(512), nullable=False),
    Column("mfa_cipher", String(512)),
    Column("mfa_step", Integer, nullable=False, default=-1),
    CheckConstraint("role IN ('admin','operator','viewer')"),
)
sessions = Table(
    "sessions",
    meta,
    Column("digest", String(64), primary_key=True),
    Column("username", ForeignKey("users.username"), nullable=False),
    Column("csrf", String(64), nullable=False),
    Column("expires", Integer, nullable=False),
)
limits = Table(
    "login_limits",
    meta,
    Column("scope", String(64), primary_key=True),
    Column("bucket", Integer, primary_key=True),
    Column("count", Integer, nullable=False),
)
jobs = Table(
    "jobs",
    meta,
    Column("id", Integer, primary_key=True, autoincrement=False),
    Column("name", String(80), nullable=False),
    Column("team", String(24), nullable=False),
    Column("state", String(16), nullable=False),
    Column("duration_min", Integer, nullable=False),
    Column("sla_min", Integer, nullable=False),
    CheckConstraint("state IN ('SUCCESS','FAILED','DELAYED')"),
    CheckConstraint("duration_min >= 0 AND sla_min > 0"),
)
reviews = Table(
    "review_requests",
    meta,
    Column("id", String(32), primary_key=True),
    Column("job_id", ForeignKey("jobs.id"), nullable=False),
    Column("requested_by", ForeignKey("users.username"), nullable=False),
    Column("state", String(16), nullable=False),
    Column("created", Integer, nullable=False),
    Column("resolved", Integer),
    Column("resolved_by", ForeignKey("users.username")),
    CheckConstraint("state IN ('OPEN','APPROVED','REJECTED')"),
    # One request per job in this demo: a deliberate, simple idempotency policy.
    UniqueConstraint("job_id", name="uq_review_job"),
)
events = Table(
    "audit_events",
    meta,
    Column("id", String(32), primary_key=True),
    Column("ts", Integer, nullable=False),
    Column("event", String(40), nullable=False),
    Column("actor", String(48), nullable=False),
    Column("result", String(16), nullable=False),
    Column("resource", String(64), nullable=False),
)
DEMO_JOBS = [
    dict(id=101, name="ingest_orders", team="retail", state="SUCCESS", duration_min=12, sla_min=20),
    dict(id=102, name="customer_quality", team="retail", state="FAILED", duration_min=8, sla_min=18),
    dict(id=103, name="sales_mart", team="retail", state="DELAYED", duration_min=42, sla_min=30),
    dict(id=201, name="inventory_snapshot", team="supply", state="SUCCESS", duration_min=21, sla_min=35),
    dict(id=202, name="supplier_metrics", team="supply", state="SUCCESS", duration_min=14, sla_min=25),
    dict(id=203, name="stock_alerts", team="supply", state="FAILED", duration_min=7, sla_min=15),
    dict(id=301, name="financial_rollup", team="finance", state="SUCCESS", duration_min=19, sla_min=25),
    dict(id=302, name="ledger_reconciliation", team="finance", state="DELAYED", duration_min=37, sla_min=30),
    dict(id=303, name="billing_checks", team="finance", state="SUCCESS", duration_min=9, sla_min=20),
]


def dicts(conn, stmt):
    return [dict(row) for row in conn.execute(stmt).mappings()]


class DB:
    def __init__(self, settings):
        self.settings = settings
        if settings.db_url.startswith("sqlite:///"):
            path = settings.db_url.removeprefix("sqlite:///")
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(settings.db_url, pool_pre_ping=True)
        if self.engine.dialect.name == "sqlite":

            @event.listens_for(self.engine, "connect")
            def sqlite_foreign_keys(connection, _record):
                connection.execute("PRAGMA foreign_keys=ON")

        if self.engine.dialect.name not in {"sqlite", "postgresql"}:
            raise ValueError("Somente SQLite ou PostgreSQL.")
        meta.create_all(self.engine)

    def seed(self, accounts):
        with self.engine.begin() as con:
            if con.scalar(select(func.count()).select_from(users)):
                raise ValueError("Base já inicializada; nenhuma credencial foi substituída.")
            con.execute(insert(users), accounts)
            con.execute(insert(jobs), DEMO_JOBS)
            self._audit(con, "demo_seed", "system", "success", "synthetic")

    def _audit(self, con, kind, actor, result, resource="-"):
        # These fields come from fixed vocabulary or known internal IDs, not raw request logs.
        con.execute(
            insert(events).values(
                id=token().replace("-", "").replace("_", "")[:32],
                ts=now(),
                event=kind,
                actor=actor,
                result=result,
                resource=resource,
            )
        )

    def audit(self, kind, actor, result, resource="-"):
        with self.engine.begin() as con:
            self._audit(con, kind, actor, result, resource)

    def rate_allowed(self, username, client):
        bucket = now() // self.settings.login_window
        maker = sqlite_insert if self.engine.dialect.name == "sqlite" else pg_insert
        with self.engine.begin() as con:
            con.execute(delete(limits).where(limits.c.bucket < bucket - 2))
            allowed = True
            # Atomic insert/update and no client-supplied forwarded IP.
            for value, max_count in ((f"ip:{client}", 20), (f"user:{username}", 5)):
                ins = maker(limits).values(scope=digest(value), bucket=bucket, count=1)
                stmt = ins.on_conflict_do_update(
                    index_elements=[limits.c.scope, limits.c.bucket], set_={"count": limits.c.count + 1}
                ).returning(limits.c.count)
                if con.scalar(stmt) > max_count:
                    allowed = False
            return allowed

    def authenticate(self, username, password, code, client):
        if not self.rate_allowed(username, client):
            self.audit("login_rate_limited", "anonymous", "blocked")
            return None, 429
        with self.engine.begin() as con:
            row = con.execute(select(users).where(users.c.username == username)).mappings().first()
            valid = password_ok(row["password_hash"] if row else DUMMY_HASH, password)
            if not row or not valid:
                self._audit(con, "login_failed", "anonymous", "denied")
                return None, 401
            if row["mfa_cipher"]:
                secret = self.settings.cipher().decrypt(row["mfa_cipher"].encode()).decode()
                step = totp_step(secret, code)
                if (
                    step is None
                    or con.execute(
                        update(users)
                        .where(and_(users.c.username == username, users.c.mfa_step < step))
                        .values(mfa_step=step)
                    ).rowcount
                    != 1
                ):
                    self._audit(con, "mfa_failed", username, "denied")
                    return None, 401
            sid = token()
            csrf = token()
            con.execute(delete(sessions).where(sessions.c.expires <= now()))
            con.execute(
                insert(sessions).values(
                    digest=digest(sid), username=username, csrf=csrf, expires=now() + self.settings.session_seconds
                )
            )
            self._audit(con, "login_success", username, "success")
            return sid, 200

    def session(self, sid):
        if not sid or len(sid) > 128:
            return None
        with self.engine.begin() as con:
            stmt = (
                select(users.c.username, users.c.role, users.c.team, sessions.c.csrf, sessions.c.expires)
                .join(sessions, sessions.c.username == users.c.username)
                .where(and_(sessions.c.digest == digest(sid), sessions.c.expires > now()))
            )
            row = con.execute(stmt).mappings().first()
            return dict(row) if row else None

    def logout(self, sid, username):
        with self.engine.begin() as con:
            con.execute(delete(sessions).where(sessions.c.digest == digest(sid)))
            self._audit(con, "logout", username, "success")

    def scope(self, actor):
        return True if actor["role"] == "admin" else jobs.c.team == actor["team"]

    def list_jobs(self, actor, search=""):
        stmt = select(jobs).where(self.scope(actor))
        if search:
            stmt = stmt.where(jobs.c.name.contains(search, autoescape=True))
        with self.engine.connect() as con:
            return dicts(con, stmt.order_by(jobs.c.id))

    def get_job(self, actor, jid):
        with self.engine.connect() as con:
            row = con.execute(select(jobs).where(and_(jobs.c.id == jid, self.scope(actor)))).mappings().first()
            return dict(row) if row else None

    def list_reviews(self, actor):
        with self.engine.connect() as con:
            stmt = select(reviews, jobs.c.name.label("job_name"), jobs.c.team).join(jobs, reviews.c.job_id == jobs.c.id)
            return dicts(con, stmt.where(self.scope(actor)).order_by(reviews.c.created.desc()))

    def create_review(self, actor, jid):
        if actor["role"] not in {"admin", "operator"}:
            self.audit("review_denied", actor["username"], "denied", str(jid))
            return 403
        if not self.get_job(actor, jid):
            self.audit("access_denied", actor["username"], "denied", str(jid))
            return 404
        try:
            with self.engine.begin() as con:
                con.execute(
                    insert(reviews).values(
                        id=token().replace("-", "").replace("_", "")[:32],
                        job_id=jid,
                        requested_by=actor["username"],
                        state="OPEN",
                        created=now(),
                    )
                )
                self._audit(con, "review_requested", actor["username"], "success", str(jid))
        except IntegrityError:
            self.audit("review_duplicate", actor["username"], "blocked", str(jid))
            return 409
        return 201

    def resolve(self, actor, rid, decision):
        if actor["role"] != "admin":
            self.audit("resolve_denied", actor["username"], "denied")
            return 403
        with self.engine.begin() as con:
            stmt = (
                update(reviews)
                .where(and_(reviews.c.id == rid, reviews.c.state == "OPEN"))
                .values(state=decision, resolved=now(), resolved_by=actor["username"])
            )
            if con.execute(stmt).rowcount != 1:
                self._audit(con, "resolve_not_open", actor["username"], "blocked")
                return 409
            self._audit(con, "review_resolved", actor["username"], "success", rid)
            return 200

    def audit_rows(self, limit=100):
        with self.engine.connect() as con:
            return dicts(con, select(events).order_by(events.c.ts.desc(), events.c.id).limit(limit))


def csv_report(rows):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    fields = ("ts", "event", "actor", "result", "resource")
    writer.writerow(fields)
    for row in rows:
        writer.writerow(
            [("'" + str(row[k]) if str(row[k]).lstrip().startswith(("=", "+", "-", "@")) else row[k]) for k in fields]
        )
    return out.getvalue().encode("utf-8-sig")
