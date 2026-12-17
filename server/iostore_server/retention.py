"""How long the activity log is kept in the database (Settings, Backups: Keep the activity log).

Rows older than the set months (standard 24) are first written to an archive file in the data folder
(archive/activity-<first>-<last>.jsonl.gz, with its .sha256, rows exactly as they were, so the chain can still be
checked there), then removed from the database in one step. The database keeps where its chain starts now
(the setting log_anchor: the first row's number and the hash of the row before it), so audit.verify still checks
every row that is left, and a removed row in the middle is still found.

The activity log refuses changes and deletes (triggers in SQLite and PostgreSQL). Only this module lifts that,
for the archived rows only, inside the same transaction that puts the trigger back. It runs once a night.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
from datetime import timedelta
from pathlib import Path

from . import audit
from .db import ISO, Database, now_utc, parse_utc

log = logging.getLogger("iostore.retention")

SETTING = "log_keep_months"
ANCHOR = "log_anchor"
DEFAULT_MONTHS = 24
MIN_MONTHS, MAX_MONTHS = 12, 120
BATCH = 50_000                     # rows per archive file (a night removes at most this many)


def months(db: Database) -> int:
    try:
        v = int(db.get_setting(SETTING) or DEFAULT_MONTHS)
    except ValueError:
        v = DEFAULT_MONTHS
    return min(max(v, MIN_MONTHS), MAX_MONTHS)


def save_months(db: Database, value, by: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not MIN_MONTHS <= value <= MAX_MONTHS:
        raise ValueError(f"Keep the activity log for {MIN_MONTHS} to {MAX_MONTHS} months.")
    db.set_setting(SETTING, str(value), by)
    return value


def anchor(db: Database) -> dict:
    try:
        a = json.loads(db.get_setting(ANCHOR) or "{}")
    except ValueError:
        a = {}
    return a if isinstance(a, dict) and isinstance(a.get("first_seq"), int) else {}


def cutoff_for(months_: int) -> str:
    return (parse_utc(now_utc()) - timedelta(days=round(months_ * 30.44))).strftime(ISO)


def _archive_dir(cfg) -> Path:
    d = Path(cfg.data_dir) / "archive"
    d.mkdir(parents=True, exist_ok=True)
    return d


def archive_old(db: Database, cfg, cutoff: str | None = None, actor: str = "system (keep the activity log)") -> dict:
    """Archive and remove the rows older than the cutoff (standard: the set months). Returns what was done."""
    cutoff = cutoff or cutoff_for(months(db))
    with db.conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM events WHERE ts_utc < ? ORDER BY seq LIMIT ?", (cutoff, BATCH))]
    if not rows:
        return {"archived": 0}
    first, last = rows[0]["seq"], rows[-1]["seq"]
    with db.conn() as c:
        newest = c.execute("SELECT MAX(seq) FROM events").fetchone()[0]
    # never the newest rows: the chain must go on from a row that stays
    if newest is None or last >= newest:
        rows = [r for r in rows if r["seq"] < (newest or 0)]
        if not rows:
            return {"archived": 0}
        last = rows[-1]["seq"]
    # the rows must be one unbroken run from the start of what is left
    expected = anchor(db).get("first_seq") or 1
    if first != expected or any(r["seq"] != first + i for i, r in enumerate(rows)):
        raise RuntimeError(f"the activity log does not start at row {expected}: nothing was archived")
    path = _archive_dir(cfg) / f"activity-{first:09d}-{last:09d}.jsonl.gz"
    tmp = path.with_name(path.name + ".part")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
    tmp.replace(path)
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    new_anchor = {"first_seq": last + 1, "prev_hash": rows[-1]["hash"], "archived_utc": now_utc(),
                  "file": path.name}
    with db.tx() as c:
        if db.is_pg:
            c.execute("ALTER TABLE events DISABLE TRIGGER events_no_delete")
            c.execute("DELETE FROM events WHERE seq >= ? AND seq <= ?", (first, last))
            c.execute("ALTER TABLE events ENABLE TRIGGER events_no_delete")
        else:
            c.execute("DROP TRIGGER events_no_delete")
            c.execute("DELETE FROM events WHERE seq >= ? AND seq <= ?", (first, last))
            c.execute("CREATE TRIGGER events_no_delete BEFORE DELETE ON events "
                      "BEGIN SELECT RAISE(ABORT, 'the activity log cannot be deleted'); END")
        c.execute("DELETE FROM alert_events WHERE seq >= ? AND seq <= ?", (first, last))
    db.set_setting(ANCHOR, json.dumps(new_anchor, sort_keys=True), "system")
    audit.record(db, "LOG_ARCHIVED", f"Activity log rows {first} to {last} (older than {cutoff[:10]}) moved to the "
                 f"archive file {path.name}", actor=actor,
                 details={"first": first, "last": last, "file": path.name, "sha256": digest, "cutoff": cutoff})
    log.info("Archived activity log rows %s to %s into %s", first, last, path)
    return {"archived": len(rows), "first": first, "last": last, "file": path.name}


def verify_archive(path: Path, prev_hash: str | None = None) -> dict:
    """Check an archive file: its SHA-256 and the chain of its rows."""
    sha = path.with_name(path.name + ".sha256")
    if sha.exists() and sha.read_text(encoding="ascii").split()[0] != hashlib.sha256(path.read_bytes()).hexdigest():
        return {"ok": False, "problem": "the file changed since it was written"}
    prev = prev_hash
    n = 0
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if prev is not None and r["prev_hash"] != prev:
                return {"ok": False, "problem": f"row {r['seq']} does not follow the one before it"}
            h = audit.compute_hash(r["prev_hash"], r["seq"], r["ts_utc"], r["type"], r["severity"], r["actor"],
                                   r["device_id"], r["person_id"], r["summary"], r["details"])
            if h != r["hash"]:
                return {"ok": False, "problem": f"row {r['seq']} was changed"}
            prev = r["hash"]
            n += 1
    return {"ok": True, "rows": n, "last_hash": prev}
