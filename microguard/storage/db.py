"""Persistence: scans, findings and an append-only receipt log.

SQLite by default (zero setup); PostgreSQL + pgvector in docker-compose.
Receipts can only be inserted: the ORM refuses updates/deletes, and on PostgreSQL
a trigger enforces the same rule inside the database.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text, create_engine, event, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from ..config import get_settings
from ..models import ScanContext


class Base(DeclarativeBase):
    pass


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    repo: Mapped[str] = mapped_column(String(200), index=True)
    pr: Mapped[int | None] = mapped_column(Integer, nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    decision: Mapped[str | None] = mapped_column(String(10), nullable=True)
    context: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ReceiptRow(Base):
    __tablename__ = "receipts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    receipt_id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    scan_id: Mapped[str] = mapped_column(String(32), index=True)
    envelope: Mapped[dict] = mapped_column(JSON)
    sha256: Mapped[str] = mapped_column(String(64))
    prev_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


@event.listens_for(ReceiptRow, "before_update")
def _no_update(*_a):
    raise PermissionError("receipts are append-only")


@event.listens_for(ReceiptRow, "before_delete")
def _no_delete(*_a):
    raise PermissionError("receipts are append-only")


PG_APPEND_ONLY = """
CREATE OR REPLACE FUNCTION mg_receipts_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'receipts are append-only'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS mg_receipts_no_change ON receipts;
CREATE TRIGGER mg_receipts_no_change BEFORE UPDATE OR DELETE ON receipts
FOR EACH ROW EXECUTE FUNCTION mg_receipts_append_only();
"""

_engine = None
_Session: sessionmaker | None = None


def engine():
    global _engine, _Session
    if _engine is None:
        url = get_settings().db_url
        _engine = create_engine(url, future=True, pool_pre_ping=True)
        Base.metadata.create_all(_engine)
        if _engine.dialect.name == "postgresql":
            with _engine.begin() as conn:
                conn.exec_driver_sql(PG_APPEND_ONLY)
                try:
                    conn.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS vector")
                    conn.exec_driver_sql("CREATE TABLE IF NOT EXISTS control_embeddings (control_id TEXT PRIMARY KEY, embedding vector)")
                except Exception:  # noqa: BLE001 - pgvector is optional
                    pass
        _Session = sessionmaker(_engine, expire_on_commit=False)
    return _engine


def reset_engine() -> None:
    global _engine, _Session
    _engine, _Session = None, None


def session() -> Session:
    engine()
    return _Session()


def save_scan(ctx: ScanContext, status: str) -> None:
    with session() as s, s.begin():
        row = s.get(ScanRow, ctx.scan_id)
        data = json.loads(ctx.model_dump_json())
        if row is None:
            s.add(ScanRow(id=ctx.scan_id, repo=ctx.repo, pr=ctx.pr, head_sha=ctx.head_sha, status=status,
                          decision=ctx.decision.value if ctx.decision else None, context=data))
        else:
            row.status, row.context = status, data
            row.decision = ctx.decision.value if ctx.decision else None


def get_scan(scan_id: str) -> dict | None:
    with session() as s:
        row = s.get(ScanRow, scan_id)
        return _scan_dict(row) if row else None


def list_scans(limit: int = 50) -> list[dict]:
    with session() as s:
        rows = s.scalars(select(ScanRow).order_by(ScanRow.created_at.desc()).limit(limit)).all()
        return [_scan_dict(r, full=False) for r in rows]


def _scan_dict(r: ScanRow, full: bool = True) -> dict:
    ctx = r.context or {}
    d = {"id": r.id, "repo": r.repo, "pr": r.pr, "head_sha": r.head_sha, "status": r.status, "decision": r.decision,
         "created_at": r.created_at.isoformat() if r.created_at else None, "receipt_id": ctx.get("receipt_id"),
         "counts": _counts(ctx.get("findings", []))}
    if full:
        d["context"] = ctx
    return d


def _counts(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f.get("decision") or "NONE"] = out.get(f.get("decision") or "NONE", 0) + 1
    return out


def last_receipt_hash() -> str | None:
    with session() as s:
        row = s.scalars(select(ReceiptRow).order_by(ReceiptRow.id.desc()).limit(1)).first()
        return row.sha256 if row else None


def add_receipt(receipt_id: str, scan_id: str, envelope: dict, sha: str, prev: str | None) -> None:
    with session() as s, s.begin():
        s.add(ReceiptRow(receipt_id=receipt_id, scan_id=scan_id, envelope=envelope, sha256=sha, prev_sha256=prev))


def get_receipt(receipt_id: str) -> dict | None:
    with session() as s:
        r = s.scalars(select(ReceiptRow).where(ReceiptRow.receipt_id == receipt_id)).first()
        if not r:
            return None
        return {"receipt_id": r.receipt_id, "scan_id": r.scan_id, "envelope": r.envelope, "sha256": r.sha256,
                "prev_sha256": r.prev_sha256, "created_at": r.created_at.isoformat() if r.created_at else None}


def verify_chain() -> tuple[bool, int, str]:
    from ..receipts.signer import envelope_hash, verify
    prev = None
    with session() as s:
        rows = s.scalars(select(ReceiptRow).order_by(ReceiptRow.id)).all()
    for r in rows:
        ok, msg = verify(r.envelope)
        if not ok:
            return False, len(rows), f"{r.receipt_id}: {msg}"
        if envelope_hash(r.envelope) != r.sha256 or r.prev_sha256 != prev:
            return False, len(rows), f"{r.receipt_id}: chain broken"
        prev = r.sha256
    return True, len(rows), "all receipts valid and chained"


def pgvector_enabled() -> bool:
    e = engine()
    if e.dialect.name != "postgresql":
        return False
    with e.connect() as conn:
        return bool(conn.execute(text("SELECT to_regclass('control_embeddings')")).scalar())


def upsert_control_vectors(items: list[tuple[str, list[float]]]) -> None:
    with engine().begin() as conn:
        for cid, vec in items:
            conn.execute(text("INSERT INTO control_embeddings (control_id, embedding) VALUES (:i, CAST(:v AS vector)) "
                              "ON CONFLICT (control_id) DO UPDATE SET embedding = EXCLUDED.embedding"), {"i": cid, "v": str(vec)})


def nearest_controls(vec: list[float], ids: list[str], k: int = 8) -> list[str]:
    with engine().connect() as conn:
        rows = conn.execute(text("SELECT control_id FROM control_embeddings WHERE control_id = ANY(:ids) "
                                 "ORDER BY embedding <=> CAST(:v AS vector) LIMIT :k"), {"ids": ids, "v": str(vec), "k": k}).all()
    return [r[0] for r in rows]
