"""Copies of the database.

PostgreSQL (since Step 8): pg_dump makes a copy while the server keeps working
(iostore-<time>.dump, PostgreSQL's own compressed format); pg_restore --list reads
it back as the check. SQLite (a data folder from before Step 8): its online backup
API makes iostore-<time>.db, checked with SQLite's integrity check.
Each copy gets a .sha256 file next to it, and only the newest copies are kept.
A thread makes one copy every night.

restore_backup puts a copy back (the server must be stopped; on the VM: sudo iostore restore-backup --file NAME).
Nothing is deleted: the database as it was is kept next to it (PostgreSQL: renamed <name>_before_restore_<time>;
SQLite: iostore-before-restore-<time>.db). The copy is checked first (its .sha256, pg_restore or SQLite's integrity
check, the activity log's chain), and only a whole, checked copy takes the place of the database.
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
import subprocess
import threading
from datetime import datetime
from pathlib import Path

from . import audit, pg
from .db import Database

BACKUP_GLOBS = ("iostore-*.db", "iostore-*.dump")
RESTORABLE_GLOBS = BACKUP_GLOBS + ("before-update-*.db", "before-update-*.dump")
DUMP_TIMEOUT = 3600

log = logging.getLogger("iostore.backup")
_backup_lock = threading.Lock()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _backup_files(backup_dir: Path) -> list[Path]:
    """The nightly copies, newest first (both kinds: .dump of PostgreSQL, .db of SQLite)."""
    files = [p for g in BACKUP_GLOBS for p in Path(backup_dir).glob(g)]
    return sorted(files, key=lambda p: p.name[len("iostore-"):], reverse=True)


def pg_dump_to(cfg, db: Database, final: Path) -> None:
    """A checked PostgreSQL copy of the database in final (pg_dump, then pg_restore --list reads it back)."""
    dump = pg.find_tool("pg_dump", str(cfg["pg_bin"]))
    restore = pg.find_tool("pg_restore", str(cfg["pg_bin"]))
    if not dump or not restore:
        raise RuntimeError("pg_dump or pg_restore was not found (install PostgreSQL's client programs, or set "
                           "pg_bin in config.json)")
    tmp = Path(str(final) + ".part")
    env = pg.tool_env(db.target)
    try:
        r = subprocess.run([dump, "--format=custom", "--compress=6", "--no-password", f"--file={tmp}",
                            f"--dbname={db.target.conninfo()}"], capture_output=True, text=True, env=env,
                           timeout=DUMP_TIMEOUT, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"pg_dump ended with code {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")
        r = subprocess.run([restore, "--list", str(tmp)], capture_output=True, text=True, timeout=600, check=False)
        if r.returncode != 0 or "TABLE DATA public events" not in r.stdout:
            raise RuntimeError("the copy could not be read back by pg_restore")
        tmp.replace(final)
    finally:
        tmp.unlink(missing_ok=True)


def list_backups(cfg) -> list[dict]:
    items = []
    for p in _backup_files(Path(cfg.backup_dir)):
        st = p.stat()
        items.append({"name": p.name, "size": st.st_size,
                      "time_local": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")})
    return items


def backup_now(cfg, db: Database, actor: str = "system", alert_on_failure: bool = True) -> dict:
    """Make one checked copy now. Returns {"ok", "file", "size", "message"}."""
    with _backup_lock:
        backup_dir = Path(cfg.backup_dir)
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        final = backup_dir / f"iostore-{stamp}.{'dump' if db.is_pg else 'db'}"
        tmp = backup_dir / f"iostore-{stamp}.db.part"
        try:
            if db.is_pg:
                pg_dump_to(cfg, db, final)
                return _done(cfg, db, backup_dir, final, actor)
            src = sqlite3.connect(str(db.path), timeout=30)
            dst = sqlite3.connect(str(tmp))
            try:
                src.backup(dst, pages=1024)
                ok = dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                dst.close()
                src.close()
            if not ok:
                raise RuntimeError("the copy did not pass the integrity check")
            tmp.replace(final)
            return _done(cfg, db, backup_dir, final, actor)
        except Exception as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            log.exception("Backup failed")
            audit.record(db, "BACKUP_FAILED", f"Backup failed: {exc}", severity="alert", actor=actor,
                         details={"error": str(exc)[:300]},
                         teams=({"title": "Database backup failed", "text": str(exc)[:300],
                                 "org": cfg["org_name"]} if alert_on_failure else None))
            return {"ok": False, "file": None, "size": 0, "message": f"Backup failed: {exc}"}


def _done(cfg, db: Database, backup_dir: Path, final: Path, actor: str) -> dict:
    digest = _sha256(final)
    (backup_dir / (final.name + ".sha256")).write_text(f"{digest}  {final.name}\n", encoding="ascii")
    removed = _prune(backup_dir, int(cfg["backup_keep"]))
    size = final.stat().st_size
    audit.record(db, "BACKUP_DONE", f"Backup made: {final.name}", actor=actor,
                 details={"file": final.name, "size": size, "sha256": digest, "removed_old": removed})
    log.info("Backup made: %s (%s bytes)", final, size)
    return {"ok": True, "file": final.name, "size": size, "message": "Backup made."}


def copy_before_update(cfg, db: Database) -> str | None:
    """Before the database is updated to a new version, keep a checked copy of it as it was.

    The copy is named before-update-v<old>-to-v<new>-<time>.db, so the nightly clean-up never removes it.
    Returns the file name, or None when there is nothing to update. Raises if the copy cannot be made:
    then the update does not start.
    """
    from .db import SCHEMA_VERSION

    if not db.is_pg and not Path(db.path).exists():
        return None
    current = db.schema_version()
    if current == 0 or current >= SCHEMA_VERSION:
        return None
    with _backup_lock:
        backup_dir = Path(cfg.backup_dir)
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if db.is_pg:
            final = backup_dir / f"before-update-v{current}-to-v{SCHEMA_VERSION}-{stamp}.dump"
            pg_dump_to(cfg, db, final)
            (backup_dir / (final.name + ".sha256")).write_text(f"{_sha256(final)}  {final.name}\n", encoding="ascii")
            log.info("Copy before database update: %s", final)
            return final.name
        final = backup_dir / f"before-update-v{current}-to-v{SCHEMA_VERSION}-{stamp}.db"
        tmp = Path(str(final) + ".part")
        src = sqlite3.connect(str(db.path), timeout=30)
        dst = sqlite3.connect(str(tmp))
        try:
            src.backup(dst, pages=1024)
            ok = dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            dst.close()
            src.close()
        if not ok:
            tmp.unlink(missing_ok=True)
            raise RuntimeError("The copy of the database made before the update did not pass the integrity check. "
                               "The database was not updated.")
        tmp.replace(final)
        (backup_dir / (final.name + ".sha256")).write_text(f"{_sha256(final)}  {final.name}\n", encoding="ascii")
        log.info("Copy before database update: %s", final)
        return final.name


def _prune(backup_dir: Path, keep: int) -> int:
    files = _backup_files(backup_dir)
    removed = 0
    for old in files[keep:]:
        try:
            old.unlink()
            Path(str(old) + ".sha256").unlink(missing_ok=True)
            removed += 1
        except OSError:
            log.warning("Could not remove old backup %s", old)
    return removed


class BackupScheduler(threading.Thread):
    """Makes one backup a day at backup_time (server's local time)."""

    def __init__(self, db: Database, cfg):
        super().__init__(name="backup-scheduler", daemon=True)
        self.db = db
        self.cfg = cfg
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.check()
            except Exception:
                log.exception("Backup scheduler problem")
            self._stop_event.wait(60)

    def check(self) -> None:
        from . import offsite
        if offsite.NightlyCopy.retry_due(self.db):   # the copy off the VM failed: again once an hour
            offsite.copy_now(self.db, self.cfg, actor="system (copy off the VM, tried again)")
        now = datetime.now()
        hh, mm = (int(x) for x in str(self.cfg["backup_time"]).split(":"))
        if (now.hour, now.minute) < (hh, mm):
            return
        today = now.strftime("%Y-%m-%d")
        if self.db.get_setting("last_backup_date") == today:
            return
        # after a failure, try again once an hour (not every minute)
        last_try = self.db.get_setting("last_backup_try")
        if last_try:
            try:
                if (now - datetime.strptime(last_try, "%Y-%m-%d %H:%M")).total_seconds() < 3600:
                    return
            except ValueError:
                pass
        self.db.set_setting("last_backup_try", now.strftime("%Y-%m-%d %H:%M"), "system")
        # only the first failure of a day goes to Teams
        alert = self.db.get_setting("last_backup_alert_date") != today
        result = backup_now(self.cfg, self.db, actor="system (nightly backup)", alert_on_failure=alert)
        if result["ok"]:
            self.db.set_setting("last_backup_date", today, "system")
            offsite.NightlyCopy.after_backup(self.db, self.cfg)    # the encrypted copy to SharePoint
        elif alert:
            self.db.set_setting("last_backup_alert_date", today, "system")


# --------------------------------------------------------------------------- putting a copy back
class RestoreError(Exception):
    pass


def restorable(cfg) -> list[dict]:
    """Every copy that can be put back (nightly and before-update), newest first."""
    items = []
    for g in RESTORABLE_GLOBS:
        for p in Path(cfg.backup_dir).glob(g):
            st = p.stat()
            items.append({"name": p.name, "size": st.st_size, "mtime": st.st_mtime,
                          "kind": "PostgreSQL" if p.suffix == ".dump" else "SQLite",
                          "time_local": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")})
    return sorted(items, key=lambda i: i["mtime"], reverse=True)


def _backup_file(cfg, name: str) -> Path:
    name = str(name or "").strip()
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise RestoreError("Give the file name of a backup in the backups folder (see: list-backups)")
    path = Path(cfg.backup_dir) / name
    if not path.is_file() or path.suffix not in (".db", ".dump") or not any(path.match(g) for g in RESTORABLE_GLOBS):
        raise RestoreError(f"There is no backup named {name} in {cfg.backup_dir} (see: list-backups)")
    side = Path(str(path) + ".sha256")
    if side.is_file():
        expected = side.read_text(encoding="ascii", errors="replace").split()[0].lower()
        if expected != _sha256(path):
            raise RestoreError(f"{name} is not the same as when it was made (its SHA-256 differs from {side.name})")
    return path


def _plan(cfg, path: Path) -> dict:
    when = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    return {"file": path.name, "made": when, "kind": "PostgreSQL" if path.suffix == ".dump" else "SQLite"}


def check_restore(cfg, name: str) -> dict:
    """Everything restore_backup checks before it changes anything (the server may keep running)."""
    path = _backup_file(cfg, name)
    plan = _plan(cfg, path)
    if path.suffix == ".dump":
        if not cfg.uses_postgres:
            raise RestoreError("This backup is a PostgreSQL copy, but this data folder uses SQLite")
        _pg_list(cfg, path)
        plan["database"] = Database(cfg).label
    else:
        if cfg.uses_postgres:
            raise RestoreError("This backup is an SQLite copy from before the move to PostgreSQL; this data folder "
                               "uses PostgreSQL. Ask IT support (Claude): it needs use-sqlite-again first")
        ro = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        try:
            if ro.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RestoreError(f"{path.name} does not pass SQLite's integrity check")
        finally:
            ro.close()
        plan["database"] = str(cfg.db_path)
    return plan


def _pg_list(cfg, path: Path) -> str:
    tool = pg.find_tool("pg_restore", str(cfg["pg_bin"]))
    if not tool:
        raise RestoreError("pg_restore was not found (install PostgreSQL's client programs, or set pg_bin)")
    r = subprocess.run([tool, "--list", str(path)], capture_output=True, text=True, timeout=600, check=False)
    if r.returncode != 0 or "TABLE DATA public events" not in r.stdout:
        raise RestoreError(f"{path.name} cannot be read by pg_restore (not a whole IO Store backup)")
    return tool


def _checked(db: Database) -> dict:
    """The version and the activity log of a database that is about to be put back."""
    from .db import SCHEMA_VERSION
    version = db.schema_version()
    if version == 0:
        raise RestoreError("The backup holds no IO Store database")
    if version > SCHEMA_VERSION:
        raise RestoreError(f"The backup is database version {version}, newer than this server ({SCHEMA_VERSION})")
    v = audit.verify(db)
    if not v["ok"]:
        raise RestoreError(f"The activity log in the backup is not whole: {v['problem']}")
    return {"version": version, "events": v["checked"]}


def restore_backup(cfg, name: str) -> dict:
    """Put a backup back in place of the database (see the module). The server must be stopped."""
    from . import pgmove
    plan = check_restore(cfg, name)
    if pgmove._server_answers(cfg):
        raise RestoreError("The server of this data folder is running. Stop it first "
                           "(on the VM, sudo iostore restore-backup stops and starts it by itself)")
    path = Path(cfg.backup_dir) / plan["file"]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    with _backup_lock:
        if path.suffix == ".dump":
            report = _restore_pg(cfg, path, stamp)
        else:
            report = _restore_sqlite(cfg, path, stamp)
    report.update(plan)
    db = Database(cfg)
    audit.record(db, "DB_RESTORED", f"Database restored from the backup {plan['file']} (made {plan['made']})",
                 severity="warn", actor="command line on the server",
                 details={"file": plan["file"], "made": plan["made"], "events": report["events"],
                          "version": report["version"], "kept": report["kept"]})
    log.info("Database restored from %s; the one before is kept as %s", path, report["kept"])
    return report


def _restore_pg(cfg, path: Path, stamp: str) -> dict:
    from .db import forget_pool
    tool = _pg_list(cfg, path)
    cur = Database(cfg).target
    new = pg.PgTarget(cur.conninfo(f"{cur.dbname}_restore_{stamp}"), cur.password)
    kept = f"{cur.dbname}_before_restore_{stamp}"
    if len(kept) > 63:
        raise RestoreError("The database name is too long to keep the current database next to the restored one")
    pg.create_database(new)
    try:
        r = subprocess.run([tool, "--no-owner", "--no-privileges", "--exit-on-error", "--single-transaction",
                            "--no-password", f"--dbname={new.conninfo()}", str(path)],
                           capture_output=True, text=True, env=pg.tool_env(new), timeout=DUMP_TIMEOUT, check=False)
        if r.returncode != 0:
            raise RestoreError(f"pg_restore ended with code {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")
        checked = _checked(Database(new))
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
            pg.drop_database(new)            # only the half-made copy; the database in use was not changed
        except Exception:  # noqa: BLE001
            log.warning("Could not remove %s", new.dbname)
        raise
    return {**checked, "kept": kept}


def _restore_sqlite(cfg, path: Path, stamp: str) -> dict:
    from . import pgmove
    live = Path(cfg.db_path)
    if live.exists() and pgmove._sqlite_in_use(live):
        raise RestoreError("The database is in use (a server of this data folder is still running). Stop it first")
    part = live.with_name("iostore.db.restore-part")
    part.unlink(missing_ok=True)
    try:
        src = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        dst = sqlite3.connect(str(part))
        try:
            src.backup(dst, pages=1024)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RestoreError(f"The copy of {path.name} does not pass SQLite's integrity check")
        finally:
            dst.close()
            src.close()
        checked = _checked(Database(part))
        kept = live.with_name(f"iostore-before-restore-{stamp.replace('_', '-')}.db")
        if live.exists():
            pgmove._rename(live, kept)                 # tried again for a moment if Windows holds the file
            for suffix in ("-wal", "-shm"):
                side = Path(str(live) + suffix)
                if side.exists():
                    pgmove._rename(side, Path(str(kept) + suffix))
        for suffix in ("-wal", "-shm"):
            Path(str(part) + suffix).unlink(missing_ok=True)
        pgmove._rename(part, live)
    finally:
        part.unlink(missing_ok=True)
    return {**checked, "kept": kept.name}
