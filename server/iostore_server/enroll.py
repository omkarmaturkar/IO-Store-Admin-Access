"""Laptop codes: one-time codes that let a new laptop register with the server.

IT makes a code in Settings and puts it in the Intune package. The agent uses it
once on each laptop to register; after that the laptop signs everything with its
own key. Only a hash of the code is stored, and the code is shown once.
"""

from __future__ import annotations

import base64
import hashlib
import secrets

from . import audit
from .db import Database, now_utc, parse_utc, utc_in


def _hash(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()


def new_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii").rstrip("=")  # 16 letters/digits
    return "IO-" + "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def create(db: Database, label: str, uses: int, days: int, by_user_id: int, actor: str) -> dict:
    label = (label or "").strip()[:80] or "Laptop code"
    uses = max(1, min(int(uses), 5000))
    days = max(1, min(int(days), 365))
    code = new_code()
    with db.tx() as c:
        cur = c.execute(
            "INSERT INTO enroll_codes(code_hash, label, created_utc, expires_utc, uses_left, created_by) "
            "VALUES(?,?,?,?,?,?)",
            (_hash(code), label, now_utc(), utc_in(days=days), uses, by_user_id),
        )
        code_id = int(cur.lastrowid)
    audit.record(db, "ENROLL_CODE_CREATED", f"Laptop code '{label}' made ({uses} laptops, {days} days)",
                 actor=actor, details={"id": code_id, "label": label, "uses": uses, "days": days})
    return {"id": code_id, "code": code, "label": label, "uses_left": uses, "expires_utc": utc_in(days=days)}


def list_codes(db: Database) -> list[dict]:
    now = parse_utc(now_utc())
    with db.conn() as c:
        rows = c.execute("SELECT e.*, u.display_name AS by_name FROM enroll_codes e "
                         "LEFT JOIN it_users u ON u.id=e.created_by ORDER BY e.id DESC").fetchall()
    out = []
    for r in rows:
        expired = parse_utc(r["expires_utc"]) <= now
        state = "expired" if expired else ("used up" if r["uses_left"] <= 0 else "active")
        out.append({"id": r["id"], "label": r["label"], "created_utc": r["created_utc"],
                    "expires_utc": r["expires_utc"], "uses_left": r["uses_left"], "state": state,
                    "by": r["by_name"]})
    return out


def revoke(db: Database, code_id: int, actor: str) -> bool:
    with db.tx() as c:
        row = c.execute("SELECT label FROM enroll_codes WHERE id=?", (code_id,)).fetchone()
        if not row:
            return False
        c.execute("UPDATE enroll_codes SET uses_left=0, expires_utc=? WHERE id=?", (now_utc(), code_id))
    audit.record(db, "ENROLL_CODE_REVOKED", f"Laptop code '{row['label']}' removed", actor=actor,
                 details={"id": code_id})
    return True


def valid(conn, code: str) -> bool:
    """True when the code exists, has uses left and has not expired (nothing is used up)."""
    row = conn.execute("SELECT uses_left, expires_utc FROM enroll_codes WHERE code_hash=?", (_hash(code),)).fetchone()
    return bool(row and row["uses_left"] > 0 and parse_utc(row["expires_utc"]) > parse_utc(now_utc()))


def use(conn, code: str) -> int | None:
    """Use one registration from a code (inside an open transaction). Returns the code id or None."""
    row = conn.execute("SELECT id, uses_left, expires_utc FROM enroll_codes WHERE code_hash=?",
                       (_hash(code),)).fetchone()
    if not row or row["uses_left"] <= 0 or parse_utc(row["expires_utc"]) <= parse_utc(now_utc()):
        return None
    conn.execute("UPDATE enroll_codes SET uses_left=uses_left-1 WHERE id=?", (row["id"],))
    return int(row["id"])
