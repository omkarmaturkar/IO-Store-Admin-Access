"""The test bench of the build PC: a test copy of the server data, for the self-tests on this PC.

Since Step 7.2 the real server is the VM (https://ioadminaccess.infoorigin.com). The server data that was on this PC
(C:\\IOStore\\dev\\data, SQLite) is kept as it was, as the copy from before the move. The self-tests on this PC use a
test copy of it (C:\\IOStore\\dev\\test-data), so they never change the real server or the kept copy, and the test
copy never talks to the organization's Microsoft 365 or Teams.

Since Step 8 the test copy's database is PostgreSQL, as on the VM: the same checked copy the VM's move uses
(pgmove.copy_sqlite_to_pg), into a database of the build PC's PostgreSQL:

    python tests\\testbench.py make --from C:\\IOStore\\dev\\data --to C:\\IOStore\\dev\\test-data
        --database postgresql://iostore_dev@127.0.0.1:5432/iostore_test --password-env IOSTORE_PG_PASSWORD [--again]
    python tests\\testbench.py clean-auto     (removes the databases the self-tests made: iostore_auto_*)

make    Makes the test copy once (with --again: throws the old test copy away and makes a new one; a test copy
        that is still SQLite, or names another database, is made new by itself).
        Copied: the database (the original is only read), the IO Store's installer files. Not copied: the
        secrets (a new session key is made; no Teams link, no Microsoft Graph client secret), the nightly backups,
        the logs. In the copy the Microsoft Graph connection (Intune and Entra ID) and Microsoft sign-in are removed
        and Teams alerts are off. The server address is http://127.0.0.1:8600. Without --database the copy is SQLite.
        A test copy has TEST-COPY.txt in it; a folder without it is never changed or thrown away.

Prints one line: OK ... (exit 0), or FAIL ... (exit 2: nothing was changed).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iostore_server import audit, graph, mailer, pg, pgmove  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, forget_pool  # noqa: E402

MARKER = "TEST-COPY.txt"
TEST_PORT = 8600
TEST_BASE = f"http://127.0.0.1:{TEST_PORT}"
STORE_NAME_LEN = 64          # the IO Store keeps installer files under their SHA-256 (64 hex characters)


class Refused(Exception):
    pass


def is_test_copy(folder: Path) -> bool:
    return (folder / MARKER).is_file()


def _same_or_inside(a: Path, b: Path) -> bool:
    a, b = a.resolve(), b.resolve()
    return a == b or b in a.parents or a in b.parents


def _read_only(db_file: Path) -> sqlite3.Connection:
    """The original is opened read only (a database in WAL mode may need the normal way to be read at all)."""
    try:
        conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.Error:
        return sqlite3.connect(str(db_file), timeout=30)


def _copy_sqlite(src: Path, dst: Path) -> None:
    part = dst.with_name(dst.name + ".part")
    part.unlink(missing_ok=True)
    s = _read_only(src)
    d = sqlite3.connect(str(part))
    try:
        s.backup(d, pages=1024)
        ok = d.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        d.close()
        s.close()
    if not ok:
        part.unlink(missing_ok=True)
        raise Refused("the copy of the database did not pass SQLite's integrity check")
    part.replace(dst)


def _counts(db: Database) -> dict:
    out = {}
    with db.conn() as c:
        for table in ("devices", "people", "store_apps"):
            try:
                out[table] = c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except Exception:  # noqa: BLE001 - an empty database
                out[table] = 0
    return out


def _copy_database(dst: Path) -> str:
    """The database the test copy in dst uses: the PostgreSQL address, or '' for SQLite."""
    try:
        conf = json.loads((dst / "config.json").read_text(encoding="utf-8"))
        return str(conf.get("database") or "") if isinstance(conf, dict) else ""
    except (OSError, ValueError):
        return ""


def make(src: Path, dst: Path, again: bool = False, database: str = "", password: str = "") -> str:
    src, dst = Path(src), Path(dst)
    if _same_or_inside(src, dst):
        raise Refused("the test copy must be a folder of its own, not the data folder or inside it")
    if dst.exists() and is_test_copy(dst) and not again and _copy_database(dst) == database:
        # made once: kept as it is (the original is not needed for that)
        cfg = load(dst)
        if not cfg.uses_postgres and not (dst / "iostore.db").is_file():
            raise Refused(f"the test copy in {dst} has no database; run with --again to make it new")
        c = _counts(Database(cfg))
        made = next((ln.split(":", 1)[1].strip() for ln in (dst / MARKER).read_text(encoding="utf-8").splitlines()
                     if ln.startswith("Made:")), "earlier")
        where = cfg["database"] or "SQLite"
        return f"Test copy already there: {dst} ({c['devices']} laptops, {c['people']} people; {where}; made {made})"
    if not (src / "iostore.db").is_file():
        raise Refused(f"there is no database in {src}")
    target = pg.PgTarget(database, password) if database else None
    if target is not None and target.dbname in ("postgres", "template0", "template1"):
        raise Refused("the test copy needs a database of its own")
    if dst.exists():
        if not is_test_copy(dst):
            if any(dst.iterdir()):
                raise Refused(f"{dst} holds other files and is not a test copy (no {MARKER}), so it was left alone")
        else:
            shutil.rmtree(dst)                    # --again (or a copy in another database): thrown away

    dst.mkdir(parents=True, exist_ok=True)
    try:
        conf = {}
        if (src / "config.json").is_file():
            try:
                loaded = json.loads((src / "config.json").read_text(encoding="utf-8"))
                conf = loaded if isinstance(loaded, dict) else {}
            except ValueError:
                conf = {}
        conf.update({"bind": "127.0.0.1", "port": TEST_PORT, "base_url": TEST_BASE, "behind_proxy": False,
                     "database": database})
        (dst / "config.json").write_text(json.dumps(conf, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        secrets = {"teams_webhook_url": ""}
        if password:
            secrets["db_password"] = password
        (dst / "secrets.json").write_text(json.dumps(secrets) + "\n", encoding="utf-8")

        if target is not None:
            forget_pool(target)
            pg.drop_database(target)              # the test copy's own database, made new
            # a copy of the original, updated to this version (the original stays as it is), then the checked
            # copy into PostgreSQL that the VM's move uses
            staged = dst / "iostore-for-postgresql.db"
            _copy_sqlite(src / "iostore.db", staged)
            try:
                Database(staged).migrate()
                pgmove.copy_sqlite_to_pg(staged, target)
            finally:
                for suffix in ("", "-wal", "-shm", "-journal"):
                    Path(str(staged) + suffix).unlink(missing_ok=True)
        else:
            _copy_sqlite(src / "iostore.db", dst / "iostore.db")

        files = 0
        store = src / "store"
        if store.is_dir():
            (dst / "store").mkdir(exist_ok=True)
            for f in store.iterdir():
                if f.is_file() and len(f.name) == STORE_NAME_LEN and all(ch in "0123456789abcdef" for ch in f.name):
                    shutil.copy2(f, dst / "store" / f.name)
                    files += 1

        cfg = load(dst)                   # makes a new session key
        db = Database(cfg)
        graph.remove_settings(db, cfg, "test bench")
        cfg.set_secret("teams_webhook_url", "")
        if db.get_setting(mailer.SETTING):            # email alerts off (secrets.json above has no SMTP password)
            db.set_setting(mailer.SETTING, json.dumps({**mailer.get(db), "on": False}), "test bench")
        for key in ("graph_login_base", "graph_api_base", mailer.TEST_CAFILE):
            if db.get_setting(key):
                db.set_setting(key, "", "test bench")
        c = _counts(db)
        audit.record(db, "SELFTEST", f"Test copy made from {src} (the test bench of the build PC)", actor="test bench",
                     details={"from": str(src), "laptops": c["devices"], "people": c["people"], "files": files,
                              "database": db.label})
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        (dst / MARKER).write_text(
            "IO Store + Admin Access: TEST COPY for the self-tests on the build PC (not the real server).\n"
            f"Made: {stamp}\n"
            f"From: {src}\n"
            f"Database of this copy: {db.label}\n"
            f"Server address of this copy: {TEST_BASE}\n"
            "Not copied: secrets (no Teams link, no Microsoft Graph secret, no SMTP password), backups, logs.\n"
            "Switched off in this copy: Microsoft Graph (Intune, Entra ID), Microsoft sign-in, Teams alerts, email alerts.\n"
            "The real server is the VM: https://ioadminaccess.infoorigin.com\n",
            encoding="utf-8")
    except BaseException:
        if not is_test_copy(dst):
            shutil.rmtree(dst, ignore_errors=True)       # half made: nothing is left behind
        raise
    where = database or "SQLite"
    return (f"Test copy made: {dst} from {src} ({c['devices']} laptops, {c['people']} people, {files} installer "
            f"file(s), {where}; Microsoft 365, Microsoft sign-in and Teams switched off in the copy)")


def clean_auto() -> str:
    """Remove the databases the self-tests made for their own data folders (iostore_auto_*, IOSTORE_PG)."""
    base = os.environ.get("IOSTORE_PG", "").strip()
    if not base:
        return "No IOSTORE_PG: nothing to clean"
    target = pg.PgTarget(base, os.environ.get("IOSTORE_PG_PASSWORD", ""))
    with target.connect(dbname="postgres") as c:
        names = [r[0] for r in c.execute("SELECT datname FROM pg_database WHERE datname LIKE 'iostore\\_auto\\_%'")]
    for n in names:
        pg.drop_database(pg.PgTarget(target.conninfo(n), target.password))
    return f"{len(names)} test database(s) removed"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="The test bench of the build PC")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make", help="make the test copy (once)")
    m.add_argument("--from", dest="src", required=True)
    m.add_argument("--to", dest="dst", required=True)
    m.add_argument("--again", action="store_true", help="throw the old test copy away and make a new one")
    m.add_argument("--database", default="", help="postgresql://user@host:port/name of the test copy's database")
    m.add_argument("--password-env", default="", help="the environment variable with the database password")
    sub.add_parser("clean-auto", help="remove the databases the self-tests made")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "clean-auto":
            print("OK    " + clean_auto())
            return 0
        password = os.environ.get(args.password_env, "") if args.password_env else ""
        print("OK    " + make(Path(args.src), Path(args.dst), args.again, args.database, password))
        return 0
    except (Refused, pgmove.MoveError, pg.PgError) as exc:
        print(f"FAIL  Test copy: {exc}. Nothing was changed.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
