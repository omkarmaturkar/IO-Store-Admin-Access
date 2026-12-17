"""Moving a data folder's database from SQLite (iostore.db) to PostgreSQL (Step 8), and back if ever needed.

    python -m iostore_server move-to-postgres --data <folder> --database postgresql://user@host/name
    python -m iostore_server use-sqlite-again --data <folder>

move-to-postgres (the server must be stopped):
    1. The SQLite database is read only, never changed. It must be at this server's version (run init first), pass
       SQLite's own checks, and have no broken references.
    2. The PostgreSQL database must be empty (it is made when it is not there).
    3. In ONE transaction: the tables are made, every row of every table is copied with its numbers, the counters
       are set past the highest numbers, and the copy is checked: the same number of rows in every table, and the
       same content (a SHA-256 over every row of every table, in SQLite and in PostgreSQL). A difference undoes it
       all: the PostgreSQL database stays empty and the data folder is not changed.
    4. After the copy: the activity log's chain is checked whole in PostgreSQL and ends with the same hash.
    5. Only then config.json names the PostgreSQL database, and iostore.db is renamed
       iostore-sqlite-moved-<time>.db (kept: the way back). The move is in the activity log.

use-sqlite-again: config.json no longer names PostgreSQL and the kept iostore-sqlite-moved-*.db is iostore.db again.
Everything that happened after the move is only in PostgreSQL (it is not copied back; PostgreSQL is left as it is).
"""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from . import audit, pg, pgschema
from .db import SCHEMA_VERSION, Database

KEPT_PATTERN = "iostore-sqlite-moved-*.db"


class MoveError(Exception):
    pass


def _sqlite_ro(path: Path) -> sqlite3.Connection:
    try:
        c = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        c.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return c
    except sqlite3.Error:
        return sqlite3.connect(str(path), timeout=30)


def _norm(v):
    if isinstance(v, memoryview):
        return bytes(v)
    if isinstance(v, bool):
        return int(v)
    return v


def _digest(rows) -> tuple[int, str]:
    """(rows, SHA-256) of a table's rows, in an order that does not depend on the database."""
    lines = sorted(repr(tuple(_norm(v) for v in r)) for r in rows)
    h = hashlib.sha256()
    for line in lines:
        h.update(line.encode("utf-8", "surrogatepass"))
        h.update(b"\n")
    return len(lines), h.hexdigest()


def sqlite_checks(path: Path) -> dict:
    """What the copy needs from the SQLite database: its version, SQLite's own check, no broken references."""
    s = _sqlite_ro(path)
    try:
        row = s.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        version = int(row[0]) if row else 0
        check = s.execute("PRAGMA quick_check").fetchone()[0]
        broken = s.execute("PRAGMA foreign_key_check").fetchall()
    finally:
        s.close()
    by_table: dict = {}
    for b in broken:
        by_table[b[0]] = by_table.get(b[0], 0) + 1
    return {"version": version, "check": check, "broken": by_table}


def copy_sqlite_to_pg(path: Path, target: pg.PgTarget, say=print) -> dict:
    """Copy every row of the SQLite database into the empty PostgreSQL database, checked (see the module)."""
    path = Path(path)
    if not path.is_file():
        raise MoveError(f"There is no SQLite database at {path}")
    facts = sqlite_checks(path)
    if facts["version"] != SCHEMA_VERSION:
        raise MoveError(f"The SQLite database is version {facts['version']}, this server is {SCHEMA_VERSION}. "
                        "Run init on the data folder first (it updates the database).")
    if facts["check"] != "ok":
        raise MoveError(f"SQLite's check of the database found a problem: {str(facts['check'])[:200]}")
    if facts["broken"]:
        raise MoveError("The SQLite database has references to rows that are gone: "
                        + ", ".join(f"{t} ({n})" for t, n in sorted(facts["broken"].items())))
    return copy_into_pg(Database(path), target)


def copy_into_pg(src: Database, target: pg.PgTarget) -> dict:
    """Copy every row of a database (SQLite, or another PostgreSQL database) into the empty PostgreSQL database
    target, in one checked transaction; then check the activity log's chain (see the module)."""
    if src.schema_version() != SCHEMA_VERSION:
        raise MoveError(f"The database to copy is version {src.schema_version()}, this server is {SCHEMA_VERSION}.")
    pg.create_database(target)
    if Database(target).schema_version() != 0:
        raise MoveError(f"The PostgreSQL database {target.label} is not empty. Nothing was copied.")
    with target.connect() as c:
        coll = c.execute("SELECT datcollate, datctype FROM pg_database WHERE datname=current_database()").fetchone()
    if tuple(coll or ()) != ("C", "C"):
        raise MoveError(f"The PostgreSQL database {target.label} compares text by language ({coll}); the IO Store needs "
                        "LC_COLLATE 'C' and LC_CTYPE 'C' (as SQLite). Make it again with those. Nothing was copied.")
    src_tables = src.tables()
    missing = src_tables - set(pgschema.TABLE_ORDER) - {"sqlite_sequence", "sqlite_stat1"}
    if missing:
        raise MoveError("Tables in the database that PostgreSQL does not have: " + ", ".join(sorted(missing)))
    report: dict = {"tables": {}, "rows": 0}
    with src.conn() as s, target.connect(autocommit=False) as conn:
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (pg.WRITE_LOCK_KEY,))
            for statement in pgschema.BASE:
                conn.execute(statement)
            for number in sorted(pgschema.MIGRATIONS):         # the updates after the base schema
                for statement in pgschema.MIGRATIONS[number]:
                    conn.execute(statement)
            for table in pgschema.TABLE_ORDER:
                scols = sorted(src.columns(table))
                pcols = [r[0] for r in conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema='public' "
                    "AND table_name=%s ORDER BY ordinal_position", (table,))]
                if scols != sorted(pcols):
                    raise MoveError(f"The columns of {table} differ: {scols} / {sorted(pcols)}")
                cols = ", ".join(f'"{c}"' for c in pcols)
                src_rows = [tuple(r) for r in s.execute(f'SELECT {cols} FROM "{table}"').fetchall()]
                if src_rows:
                    with conn.cursor().copy(f'COPY "{table}" ({cols}) FROM STDIN') as cp:
                        for r in src_rows:
                            cp.write_row(r)
                n_src, h_src = _digest(src_rows)
                n_pg, h_pg = _digest(conn.execute(f'SELECT {cols} FROM "{table}"').fetchall())
                if (n_src, h_src) != (n_pg, h_pg):
                    raise MoveError(f"The copy of {table} is not the same as the original "
                                    f"({n_src} rows / {n_pg} rows). Nothing was copied.")
                report["tables"][table] = n_src
                report["rows"] += n_src
            for table, col in pgschema.IDENTITY.items():
                conn.execute(f"SELECT setval(pg_get_serial_sequence('{table}', '{col}'), "
                             f"COALESCE((SELECT MAX({col}) FROM {table}), 0) + 1, false)")
            ver = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if not ver or int(ver[0]) != SCHEMA_VERSION:
                raise MoveError("The copied database does not say its version. Nothing was copied.")

    # the activity log: whole in PostgreSQL, and ending where the original's ends
    before = audit.verify(src)
    after = audit.verify(Database(target))
    if not after["ok"] or after.get("last_hash") != before.get("last_hash") or after["checked"] != before["checked"]:
        raise MoveError("The activity log in PostgreSQL is not the same chain as in the original "
                        f"({after.get('problem') or 'it ends differently'}). Empty the PostgreSQL database and "
                        "try again; the data folder was not changed.")
    report["events"] = after["checked"]
    report["last_hash"] = after.get("last_hash")
    return report


def _sqlite_in_use(path: Path) -> bool:
    """True when another program (a running server) writes the database: it holds its write lock."""
    c = sqlite3.connect(str(path), timeout=0.5, isolation_level=None)
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("ROLLBACK")
        return False
    except sqlite3.OperationalError:
        return True
    finally:
        c.close()


def _server_answers(cfg) -> bool:
    """True when this data folder's server runs: something answers on its port."""
    import socket
    host = "127.0.0.1" if str(cfg["bind"]) in ("0.0.0.0", "::", "") else str(cfg["bind"])
    try:
        with socket.create_connection((host, int(cfg["port"])), timeout=1.5):
            return True
    except OSError:
        return False


def move_to_postgres(cfg, url: str, password: str = "", say=print) -> dict:
    """See the module. The server of this data folder must be stopped."""
    if cfg.uses_postgres:
        raise MoveError(f"This data folder already uses PostgreSQL ({cfg['database']}).")
    target = pg.PgTarget(url, password)
    path = Path(cfg.db_path)
    if not path.is_file():
        raise MoveError(f"There is no iostore.db in {cfg.data_dir}.")
    if _server_answers(cfg) or _sqlite_in_use(path):
        raise MoveError("The server of this data folder is still running (the database is in use). Stop it first.")
    report = copy_sqlite_to_pg(path, target, say=say)

    # the SQLite file is put aside first, then config.json names PostgreSQL; if either step fails, both are put
    # back, so the data folder uses SQLite as before (the copy in PostgreSQL stays; a new move needs it emptied)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    kept = path.with_name(f"iostore-sqlite-moved-{stamp}.db")
    moved: list[tuple[Path, Path]] = []
    try:
        for suffix in ("", "-wal", "-shm"):
            src = Path(str(path) + suffix)
            if src.exists():
                dst = Path(str(kept) + suffix)
                _rename(src, dst)
                moved.append((src, dst))
        cfg.use_database(url, password)
    except BaseException as exc:
        for src, dst in reversed(moved):
            with contextlib.suppress(OSError):
                _rename(dst, src)
        if cfg.uses_postgres:
            with contextlib.suppress(Exception):
                cfg.use_database("", "")
        if isinstance(exc, OSError):
            raise MoveError(f"The move could not be finished ({exc}). The data folder still uses SQLite; the copy "
                            f"in {target.label} must be emptied before the next try.") from exc
        raise
    db = Database(cfg)
    audit.record(db, "DB_UPDATED", f"Database moved from SQLite to PostgreSQL ({report['rows']} rows checked)",
                 actor="command line on the server",
                 details={"to": target.label, "rows": report["rows"], "tables": len(report["tables"]),
                          "events": report["events"], "sqlite_kept": kept.name})
    report["kept"] = kept.name
    report["database"] = target.label
    return report


def _rename(src: Path, dst: Path) -> None:
    """Rename; on Windows a file another program has open for a moment (a virus scan, a search index) is
    tried again for up to 15 seconds."""
    for i in range(30):
        try:
            src.replace(dst)
            return
        except PermissionError:
            if i == 29:
                raise
            time.sleep(0.5)


def use_sqlite_again(cfg) -> str:
    """Back to the SQLite file kept by the move (see the module). Returns its name."""
    if not cfg.uses_postgres:
        raise MoveError("This data folder does not use PostgreSQL.")
    kept = sorted(Path(cfg.data_dir).glob(KEPT_PATTERN))
    if not kept:
        raise MoveError("There is no SQLite file kept from the move (iostore-sqlite-moved-*.db) in the data folder.")
    if Path(cfg.db_path).exists():
        raise MoveError("There is an iostore.db already; it was left as it is.")
    newest = kept[-1]
    _rename(newest, Path(cfg.db_path))
    for suffix in ("-wal", "-shm"):
        side = Path(str(newest) + suffix)
        if side.exists():
            _rename(side, Path(str(cfg.db_path) + suffix))
    was = cfg["database"]
    cfg.use_database("", "")
    audit.record(Database(cfg), "DB_UPDATED", "Database back to SQLite (the copy kept from the move to PostgreSQL)",
                 severity="warn", actor="command line on the server", details={"from": was, "file": newest.name})
    return newest.name
