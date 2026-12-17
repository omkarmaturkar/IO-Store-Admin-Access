"""A fresh start: a new, empty database for the data folder that keeps only IT's own setup.

Kept (copied as they are): the IT accounts, the settings (organization, admin time rules, Microsoft 365, Teams,
Microsoft sign-in; their secrets stay in secrets.json), the laptop codes, the IO Store apps with their icons and
installer files, and the pictures IT set for apps. Everything else starts empty: the activity log, alerts,
requests, admin time history, jobs, laptops, people (Entra ID fills them in again at the next Intune read), and
what the laptops reported. Laptops register again with a laptop code.

Nothing is deleted. The database as it was is kept next to it (PostgreSQL: renamed <name>_before_fresh_<time>;
SQLite: iostore-before-fresh-<time>.db), and the new one takes its place only when it is whole and checked. The
server of the data folder must be stopped (on the VM: sudo iostore fresh-start stops and starts it).
"""
from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path

from . import audit, pg, pgmove, pgschema
from .db import Database, forget_pool

log = logging.getLogger("iostore.fresh")

# copied whole, in this order (each after the tables it refers to)
KEEP = ("it_users", "settings", "enroll_codes", "store_files", "store_icons", "store_apps")
# copied in part: the pictures IT set for apps (a laptop's pictures name the laptop, which starts empty)
KEEP_WHERE = {"app_icons": "device_id IS NULL"}


class FreshError(Exception):
    pass


def _count(db: Database, table: str, where: str = "") -> int:
    with db.conn() as c:
        return int(c.execute(f'SELECT COUNT(*) FROM "{table}"' + (f" WHERE {where}" if where else "")).fetchone()[0])


def plan(cfg) -> dict:
    """What a fresh start keeps and what starts empty (nothing is changed)."""
    db = Database(cfg)
    if db.schema_version() == 0:
        raise FreshError("The data folder has no IO Store database")
    kept = {t: _count(db, t) for t in KEEP}
    kept.update({t: _count(db, t, w) for t, w in KEEP_WHERE.items()})
    empty = {t: _count(db, t) for t in pgschema.TABLE_ORDER if t not in kept and t != "meta"}
    owners = 0
    with db.conn() as c:
        owners = int(c.execute("SELECT COUNT(*) FROM it_users WHERE role='owner' AND active=1").fetchone()[0])
    if owners == 0:
        raise FreshError("The database has no active IT owner account: after a fresh start nobody could sign in")
    return {"database": db.label, "engine": db.engine, "kept": kept, "empty": empty, "owners": owners}


def _copy(src: Database, dst: Database) -> dict:
    """The kept rows from src into the new, empty database dst, in one transaction; counted after."""
    copied: dict = {}
    with src.conn() as s, dst.tx() as d:
        for table in KEEP + tuple(KEEP_WHERE):
            where = KEEP_WHERE.get(table, "")
            cols = sorted(src.columns(table))
            if cols != sorted(dst.columns(table)):
                raise FreshError(f"The columns of {table} differ between the old and the new database")
            names = ", ".join(f'"{c}"' for c in cols)
            rows = [tuple(r) for r in s.execute(f'SELECT {names} FROM "{table}"' + (f" WHERE {where}" if where else ""))]
            if rows:
                d.executemany(f'INSERT INTO "{table}" ({names}) VALUES ({", ".join("?" for _ in cols)})', rows)
            copied[table] = len(rows)
        if dst.is_pg:
            for table, col in pgschema.IDENTITY.items():       # new rows get numbers after the kept ones
                d.execute(f"SELECT setval(pg_get_serial_sequence('{table}', '{col}'), "
                          f"COALESCE((SELECT MAX({col}) FROM {table}), 0) + 1, false)")
    for table, n in copied.items():
        if _count(dst, table) != n:
            raise FreshError(f"{table}: {n} rows copied, but the new database has {_count(dst, table)}")
    return copied


def fresh_start(cfg, by: str = "command line on the server") -> dict:
    """See the module. Returns what was kept, and the name the old database is kept under."""
    facts = plan(cfg)
    if pgmove._server_answers(cfg):
        raise FreshError("The server of this data folder is running. Stop it first "
                         "(on the VM, sudo iostore fresh-start stops and starts it by itself)")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    src = Database(cfg)
    if src.is_pg:
        kept_as = _fresh_pg(src, stamp)
    else:
        kept_as = _fresh_sqlite(src, Path(cfg.db_path), stamp)
    db = Database(cfg)
    copied = {t: _count(db, t, KEEP_WHERE.get(t, "")) for t in KEEP + tuple(KEEP_WHERE)}
    audit.record(db, "DB_FRESH",
                 f"Fresh start: a new database with {copied['it_users']} IT account(s), the settings and "
                 f"{copied['store_apps']} IO Store app(s); the database before is kept as {kept_as}",
                 severity="warn", actor=by,
                 details={"kept": copied, "started_empty": facts["empty"], "old_database": kept_as})
    log.info("Fresh start: the database before is kept as %s", kept_as)
    return {"kept": copied, "empty": facts["empty"], "kept_as": kept_as, "database": db.label}


def _fresh_pg(src: Database, stamp: str) -> str:
    cur = src.target
    new = pg.PgTarget(cur.conninfo(f"{cur.dbname}_fresh_{stamp}"), cur.password)
    kept = f"{cur.dbname}_before_fresh_{stamp}"
    if len(kept) > 63:
        raise FreshError("The database name is too long to keep the current database next to the new one")
    pg.create_database(new)
    try:
        dst = Database(new)
        dst.migrate()
        _copy(src, dst)
        forget_pool(new)
        forget_pool(cur)
        with cur.connect(dbname="postgres") as c:
            mine = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s AND pid <> pg_backend_pid()"
            c.execute(mine, (cur.dbname,))
            c.execute(f'ALTER DATABASE "{cur.dbname}" RENAME TO "{kept}"')
            try:
                c.execute(mine, (new.dbname,))
                c.execute(f'ALTER DATABASE "{new.dbname}" RENAME TO "{cur.dbname}"')
            except Exception:
                c.execute(f'ALTER DATABASE "{kept}" RENAME TO "{cur.dbname}"')
                raise
    except BaseException:
        forget_pool(new)
        try:
            pg.drop_database(new)            # only the half-made new one; the database in use was not changed
        except Exception:  # noqa: BLE001
            log.warning("Could not remove %s", new.dbname)
        raise
    return kept


def _fresh_sqlite(src: Database, live: Path, stamp: str) -> str:
    if live.exists() and pgmove._sqlite_in_use(live):
        raise FreshError("The database is in use (a server of this data folder is still running). Stop it first")
    part = live.with_name("iostore.db.fresh-part")
    for suffix in ("", "-wal", "-shm"):
        Path(str(part) + suffix).unlink(missing_ok=True)
    kept = live.with_name(f"iostore-before-fresh-{stamp.replace('_', '-')}.db")
    try:
        dst = Database(part)
        dst.migrate()
        _copy(src, dst)
        for suffix in ("-wal", "-shm"):
            Path(str(part) + suffix).unlink(missing_ok=True)
        pgmove._rename(live, kept)
        for suffix in ("-wal", "-shm"):
            side = Path(str(live) + suffix)
            if side.exists():
                pgmove._rename(side, Path(str(kept) + suffix))
        pgmove._rename(part, live)
    finally:
        for suffix in ("", "-wal", "-shm"):
            Path(str(part) + suffix).unlink(missing_ok=True)
    return kept.name
