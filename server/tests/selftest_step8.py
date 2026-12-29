"""Step 8 self-test: the database in PostgreSQL.

    python tests\\selftest_step8.py fake --data C:\\IOStore\\dev\\demo-data
        (IOSTORE_PG and IOSTORE_PG_PASSWORD set: the PostgreSQL where the self-tests may make databases)

Part A only (nothing on this PC changes; every database it makes is removed again):
    - PostgreSQL's tables are SQLite's: every table, column and index, at the same version; text compared as SQLite
    - SQLite's words become PostgreSQL's (placeholders, INSERT OR IGNORE, json_extract, LIKE, IS, SUM of a condition,
      the order of empty values); values and rows come back as from SQLite
    - the activity log refuses changes, deletes and TRUNCATE; writes from many threads keep the chain whole
    - move-to-postgres: a real-looking SQLite data folder is copied, checked row by row, and used from then on; what
      must be refused is refused with nothing changed; use-sqlite-again goes back
    - a move that cannot be finished (Windows holding iostore.db) is undone: SQLite as before
    - a backup of a PostgreSQL database (pg_dump), read back by pg_restore
    - restore-backup: a changed backup and a running server are refused with nothing changed; a backup is put back
      checked, the database as it was is kept (PostgreSQL and SQLite)
    - fresh-start: a new database that keeps IT accounts, settings, laptop codes and IO Store apps; the rest
      starts empty; the old one is kept (PostgreSQL and SQLite)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, backup, pg, pgmove, pgschema  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import SCHEMA_VERSION, Database, forget_pool  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SRC = Path(__file__).resolve().parent.parent


def _target(base: str, name: str) -> pg.PgTarget:
    t = pg.PgTarget(base, os.environ.get("IOSTORE_PG_PASSWORD", ""))
    return pg.PgTarget(t.conninfo(name), t.password)


def _run(args: list[str], env: dict | None = None) -> tuple[int, str]:
    """One command of the server, with no keyboard (stdin closed). A command that does not end in 5 minutes is
    ended and run once more (the Step 9.6 run on the build PC: demo-data did not end in 10 minutes once, then the
    whole test stopped); a second one that does not end is a failure with what it printed, not a stopped test."""
    cmd = [sys.executable, "-m", "iostore_server", *args]
    for attempt in (1, 2):
        try:
            r = subprocess.run(cmd, cwd=str(SRC), env=env, capture_output=True, text=True, timeout=300,
                               stdin=subprocess.DEVNULL)
            return r.returncode, (r.stdout + r.stderr)
        except subprocess.TimeoutExpired as exc:
            said = ((exc.stdout or b"") + (exc.stderr or b"")) if isinstance(exc.stdout, bytes) else \
                ((exc.stdout or "") + (exc.stderr or ""))
            said = said.decode("utf-8", "replace") if isinstance(said, bytes) else said
            print(f"      {' '.join(args[:1])}: no answer in 5 minutes (try {attempt} of 2); it was ended"
                  + (f": {said.strip()[-200:]}" if said.strip() else ""))
    return 124, f"FAIL {' '.join(args[:1])} did not end in 5 minutes, twice"


def _sqlite_demo(folder: Path) -> None:
    """A data folder with SQLite and real-looking data (made-up people, laptops, requests, alerts)."""
    env = {k: v for k, v in os.environ.items() if k not in ("IOSTORE_PG", "IOSTORE_PG_PASSWORD")}
    code, out = _run(["demo-data", "--data", str(folder)], env=env)
    if code != 0:
        raise RuntimeError("demo data for the self-test: " + out[-300:])
    conf = json.loads((folder / "config.json").read_text(encoding="utf-8"))
    conf["database"] = ""
    with socket.socket() as s:                   # a port nothing answers on (the demo server has 8601)
        s.bind(("127.0.0.1", 0))
        conf["port"] = s.getsockname()[1]
    conf["base_url"] = f"http://127.0.0.1:{conf['port']}"
    (folder / "config.json").write_text(json.dumps(conf, indent=2) + "\n", encoding="utf-8")


def _fresh_check(label: str, folder: Path, base: str, made: list, tag: str) -> None:
    """fresh-start on a data folder (PostgreSQL or SQLite): IT's setup is kept, everything else starts empty."""
    from iostore_server import security
    cfg = load(folder)
    db = Database(cfg)
    now = "2026-12-17T06:00:00Z"
    with db.tx() as c:
        if not c.execute("SELECT 1 FROM it_users WHERE role='owner' AND active=1").fetchone():
            c.execute("INSERT INTO it_users(username, display_name, role, pw_hash, created_utc, pw_changed_utc) "
                      "VALUES(?, 'Self Test 8 owner', 'owner', ?, ?, ?)",
                      (f"st8-owner-{tag}", security.hash_password(secrets.token_urlsafe(18)), now, now))
        uid = c.execute("SELECT MIN(id) FROM it_users").fetchone()[0]
        c.execute("INSERT INTO sessions(token_hash, user_id, csrf, created_utc, last_seen_utc, expires_utc) "
                  "VALUES(?, ?, 'c', ?, ?, ?)", (f"st8-{label}-{tag}", uid, now, now, now))
        c.execute("INSERT INTO settings(key, value, updated_utc) VALUES(?, 'kept', ?)", (f"st8_{label}_{tag}", now))
        c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?, 'a', ?, NULL)",
                  (f"it picture {label} {tag}", now))
        c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?, 'b', ?, "
                  "(SELECT MIN(id) FROM devices))", (f"laptop picture {label} {tag}", now))

    def counts(d: Database) -> dict:
        with d.conn() as c:
            return {t: int(c.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]) for t in
                    ("it_users", "settings", "enroll_codes", "store_apps", "store_icons", "store_files", "events",
                     "devices", "people", "requests", "jobs", "alerts", "sessions", "admin_sessions")}

    before = counts(db)
    listener = socket.socket()
    listener.bind(("127.0.0.1", int(cfg["port"])))
    listener.listen(1)
    try:
        code, out = _run(["fresh-start", "--data", str(folder), "--yes"])
    finally:
        listener.close()
    check(f"fresh-start ({label}) refuses while the folder's server runs; nothing is changed",
          code == 1 and "is running" in out and counts(Database(load(folder))) == before,
          out.strip().splitlines()[-1][:200])
    if db.is_pg:
        forget_pool(db.target)
    code, out = _run(["fresh-start", "--data", str(folder), "--yes"])
    kept = next((ln.split(" kept as ", 1)[1].strip() for ln in out.splitlines() if " kept as " in ln), "")
    if kept and db.is_pg:
        made.append(_target(base, kept))
    new = Database(load(folder))
    after = counts(new)
    chain = audit.verify(new)
    with new.conn() as c:
        pics = sorted(r[0] for r in c.execute("SELECT nkey FROM app_icons WHERE nkey LIKE ?",
                                              (f"% picture {label} {tag}",)))
        nxt = c.execute("INSERT INTO store_apps(name, source, winget_id, created_utc, updated_utc) "
                        "VALUES(?, 'winget', 'ST.Fresh', ?, ?)", (f"ST8 fresh {label} {tag}", now, now)).lastrowid
        top = c.execute("SELECT MAX(id) FROM store_apps").fetchone()[0]
        last = c.execute("SELECT summary FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    same = all(after[t] == before[t] for t in ("it_users", "settings", "enroll_codes", "store_apps", "store_icons",
                                               "store_files"))
    empty = all(after[t] == 0 for t in ("devices", "people", "requests", "jobs", "alerts", "sessions", "admin_sessions"))
    check(f"fresh-start ({label}): IT accounts, settings, laptop codes and IO Store apps kept; laptops, people, "
          "requests, jobs, alerts and sign-ins start empty; the activity log starts with the fresh start",
          code == 0 and same and empty and after["events"] == 1 and chain["ok"]
          and last is not None and str(last["summary"]).startswith("Fresh start: a new database"),
          f"{before} -> {after}" if code == 0 else
          (" | ".join(ln for ln in out.splitlines() if ln.startswith("FAIL")) or out.strip()[-300:])[:400])
    check(f"... ({label}) the pictures IT set are kept, the laptops' are not; new rows get numbers after the kept ones",
          pics == [f"it picture {label} {tag}"] and nxt == top, f"{pics} {nxt}/{top}")
    old_events = -1
    if kept:
        old = Database(_target(base, kept)) if db.is_pg else Database(folder / kept)
        with old.conn() as c:
            old_events = int(c.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        if old.is_pg:
            forget_pool(old.target)
    check(f"... ({label}) the database as it was is kept next to it, whole (nothing deleted)",
          bool(kept) and old_events == before["events"], f"{kept}: {old_events} events")
    if new.is_pg:
        forget_pool(new.target)


def fake(args) -> int:
    demo_db = Database(load(args.data))
    base = os.environ.get("IOSTORE_PG", "").strip()
    check("The PostgreSQL for the self-tests is set (IOSTORE_PG)", bool(base) and pg.available(), base or "not set")
    if not base or not pg.available():
        return finish(demo_db, "Step 8 self-test A (PostgreSQL)")
    tag = secrets.token_hex(3)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st8-"))
    made: list[pg.PgTarget] = []
    try:
        # ------------------------------------------------------------ the tables: the same as SQLite's
        sq = Database(tmp / "schema.db")
        sq.migrate()
        t1 = _target(base, f"iostore_auto_st8_schema_{tag}")
        made.append(t1)
        pg.create_database(t1)
        pdb = Database(t1)
        pdb.migrate()
        s_tables = {t for t in sq.tables() if not t.startswith("sqlite_")}
        p_tables = pdb.tables()
        diff = {t: (sorted(sq.columns(t) ^ pdb.columns(t))) for t in s_tables & p_tables if sq.columns(t) != pdb.columns(t)}
        check("PostgreSQL has every table and column SQLite has, no more, no less (version 17)",
              s_tables == p_tables and not diff and pdb.schema_version() == sq.schema_version() == SCHEMA_VERSION,
              f"{len(p_tables)} tables; " + (json.dumps({"only SQLite": sorted(s_tables - p_tables),
                                                         "only PostgreSQL": sorted(p_tables - s_tables), "columns": diff})
                                             if s_tables != p_tables or diff else "the same"))
        with contextlib.closing(sqlite3.connect(str(tmp / "schema.db"))) as c:
            s_idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")}
        with pdb.conn() as c:
            p_idx = {r[0] for r in c.execute("SELECT indexname FROM pg_indexes i WHERE schemaname='public' AND NOT "
                                             "EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conname = i.indexname)")}
            coll = tuple(c.execute("SELECT datcollate, datctype FROM pg_database WHERE datname=current_database()"
                                   ).fetchone())
        check("... every index too", s_idx == p_idx, json.dumps({"only SQLite": sorted(s_idx - p_idx),
                                                                 "only PostgreSQL": sorted(p_idx - s_idx)}))
        check("Text is compared and sorted byte by byte, as in SQLite (LC_COLLATE and LC_CTYPE C)", coll == ("C", "C"),
              str(coll))
        check("The tables a copy fills are all the tables, each after the ones it refers to",
              sorted(pgschema.TABLE_ORDER) == sorted(p_tables))

        # ------------------------------------------------------------ SQLite's words, PostgreSQL's database
        tr = pg.translate
        samples = {
            "SELECT * FROM t WHERE a=? AND b LIKE ?": "SELECT * FROM t WHERE a=%s AND b ILIKE %s ESCAPE ''",
            "INSERT OR IGNORE INTO alert_events(alert_id, seq) VALUES(?,?)":
                "INSERT INTO alert_events(alert_id, seq) VALUES(%s,%s) ON CONFLICT DO NOTHING",
            "SELECT json_extract(payload,'$.update.to') AS v FROM jobs":
                "SELECT (payload::jsonb #>> '{update,to}') AS v FROM jobs",
            "SELECT id FROM alerts WHERE device_id IS ?": "SELECT id FROM alerts WHERE device_id IS NOT DISTINCT FROM %s",
            "SELECT SUM(status='open') FROM alerts": "SELECT SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) FROM alerts",
            "SELECT * FROM devices ORDER BY last_seen_utc DESC, name":
                "SELECT * FROM devices ORDER BY last_seen_utc DESC NULLS LAST, name NULLS FIRST",
            "UPDATE selftests SET ended_utc=MIN(until_utc, ?) WHERE id=?":
                "UPDATE selftests SET ended_utc=LEAST(until_utc, %s) WHERE id=%s",
            "SELECT '50%' AS p": "SELECT '50%%' AS p",
        }
        wrong = {q: tr(q)[0] for q, want in samples.items() if tr(q)[0] != want}
        check("SQLite's words become PostgreSQL's (placeholders, OR IGNORE, json_extract, LIKE, IS, SUM of a condition, "
              "the order of empty values, MIN of two, a literal %)", not wrong, json.dumps(wrong)[:300])
        check("An insert into a numbered table gives its new number (lastrowid)",
              tr("INSERT INTO jobs(device_id) VALUES(?)") == ("INSERT INTO jobs(device_id) VALUES(%s) RETURNING id", "id"))
        with pdb.tx() as c:
            c.execute("INSERT INTO meta(key, value) VALUES(?, ?)", ("st8_bool", True))
            c.execute("INSERT INTO meta(key, value) VALUES(?, ?)", ("st8_int", 42))
            pid = c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                            ("St8.Person@Example.invalid", "St8", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")).lastrowid
            c.execute("INSERT INTO devices(name, public_key, registered_utc, last_seen_utc, person_id) VALUES(?,?,?,?,?)",
                      ("ST8-A", "k", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", pid))
            c.execute("INSERT INTO devices(name, public_key, registered_utc, last_seen_utc) VALUES(?,?,?,NULL)",
                      ("ST8-B", "k", "2026-01-01T00:00:00Z"))
        with pdb.conn() as c:
            r = c.execute("SELECT 5 AS Big, SUM(x) AS s, AVG(x) AS a FROM (SELECT 1 AS x UNION ALL SELECT 2) t").fetchone()
            vals = (c.execute("SELECT value FROM meta WHERE key=?", ("st8_bool",)).fetchone()["value"],
                    c.execute("SELECT value FROM meta WHERE key=?", ("st8_int",)).fetchone()[0])
            same = c.execute("SELECT id FROM people WHERE upn=?", ("st8.person@EXAMPLE.invalid",)).fetchone()
            order = [x["name"] for x in c.execute("SELECT name FROM devices ORDER BY last_seen_utc DESC")]
            like = c.execute("SELECT COUNT(*) FROM devices WHERE name LIKE ?", ("st8-%",)).fetchone()[0]
        check("Rows are read by position or by name in any capital letters; SUM is a whole number and AVG a fraction, "
              "as in SQLite", r[0] == 5 and r["big"] == r["BIG"] == 5 and r["s"] == 3 and isinstance(r["s"], int)
              and r["a"] == 1.5 and dict(r) == {"big": 5, "s": 3, "a": 1.5}, repr(r))
        check("True is kept as 1 and numbers as text where the column is text (as SQLite does)", vals == ("1", "42"),
              str(vals))
        check("Laptop names and work emails are found in any capital letters (as SQLite's NOCASE), LIKE too",
              same is not None and same[0] == pid and like == 2)
        check("A laptop that never reported stays at the end of 'last report, newest first' (as in SQLite)",
              order == ["ST8-A", "ST8-B"], str(order))

        # ------------------------------------------------------------ the activity log
        seq = audit.record(pdb, "SELFTEST", "Step 8 self-test", actor="self-test")
        refused = {}
        for word, sql in (("change", f"UPDATE events SET summary='x' WHERE seq={seq}"),
                          ("delete", f"DELETE FROM events WHERE seq={seq}"), ("TRUNCATE", "TRUNCATE events")):
            try:
                with pdb.tx() as c:
                    c.execute(sql)
                refused[word] = False
            except Exception as exc:  # noqa: BLE001 - the database's own refusal
                refused[word] = "activity log cannot be" in str(exc)
        check("The activity log refuses changes, deletes and TRUNCATE", all(refused.values()), json.dumps(refused))
        errors: list = []

        def writer(n: int) -> None:
            try:
                for i in range(15):
                    audit.record(pdb, "SELFTEST", f"Step 8 writer {n}.{i}", actor="self-test")
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(120)
        chain = audit.verify(pdb)
        check("8 writers at the same time (120 events): written one after the other, the chain stays whole",
              not errors and chain["ok"] and chain["checked"] == 121, f"{chain['checked']} events, {errors[:1]}")

        # ------------------------------------------------------------ move-to-postgres
        folder = tmp / "data-demo"
        _sqlite_demo(folder)
        before = audit.verify(Database(folder / "iostore.db"))
        with contextlib.closing(sqlite3.connect(str(folder / "iostore.db"))) as c:     # closed: Windows renames it
            s_counts = {t: c.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in ("devices", "events", "jobs")}
        t2 = _target(base, f"iostore_auto_st8_move_{tag}")
        made.append(t2)
        env = dict(os.environ, ST8_PW=t2.password)
        code, out = _run(["move-to-postgres", "--data", str(folder), "--database", t2.url, "--password-env", "ST8_PW"], env)
        cfg = load(folder)
        mdb = Database(cfg)
        kept = sorted(folder.glob("iostore-sqlite-moved-*.db"))
        with mdb.conn() as c:
            p_counts = {t: c.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in ("devices", "events", "jobs")}
        check("move-to-postgres copies every row, checked table by table, and the data folder uses PostgreSQL",
              code == 0 and "OK database moved to PostgreSQL" in out and cfg["database"] == t2.url and mdb.is_pg
              and not (folder / "iostore.db").exists() and len(kept) == 1,
              next((ln for ln in out.splitlines() if ln.startswith("FAIL")), out.strip().splitlines()[-1])[:200])
        check("... every laptop, event and job is there; one event more: the move itself",
              p_counts["devices"] == s_counts["devices"] and p_counts["jobs"] == s_counts["jobs"]
              and p_counts["events"] == s_counts["events"] + 1, f"{s_counts} -> {p_counts}")
        after = audit.verify(mdb)
        with mdb.conn() as c:
            moved = c.execute("SELECT summary FROM events ORDER BY seq DESC LIMIT 1").fetchone()["summary"]
            nxt = c.execute("INSERT INTO jobs(device_id, kind, status, created_utc, valid_until_utc) "
                            "VALUES((SELECT MIN(id) FROM devices), 'check', 'cancelled', 'x', 'x')").lastrowid
            top = c.execute("SELECT MAX(id) FROM jobs").fetchone()[0]
        check("The activity log in PostgreSQL is the same chain, whole, with the move in it",
              before["ok"] and after["ok"] and after["checked"] == before["checked"] + 1
              and moved.startswith("Database moved from SQLite to PostgreSQL"), moved)
        check("New rows get numbers after the copied ones (the counters were set)", nxt == top and nxt > 0, f"{nxt}/{top}")
        check("The password is not in config.json, only in secrets.json",
              (not t2.password) or (t2.password not in (folder / "config.json").read_text(encoding="utf-8")
                                    and cfg.secret("db_password") == t2.password))
        code, out = _run(["move-to-postgres", "--data", str(folder), "--database", t2.url, "--password-env", "ST8_PW"], env)
        check("A second move is refused (the data folder uses PostgreSQL already)", code == 1 and "already uses" in out)

        other = tmp / "other-demo"
        _sqlite_demo(other)
        h = (other / "iostore.db").read_bytes()
        code, out = _run(["move-to-postgres", "--data", str(other), "--database", t2.url, "--password-env", "ST8_PW"], env)
        check("A move into a database that is not empty is refused; the data folder is not changed",
              code == 1 and "not empty" in out and (other / "iostore.db").read_bytes() == h
              and not load(other).uses_postgres, out.strip().splitlines()[0][:200])
        t3 = _target(base, f"iostore_auto_st8_busy_{tag}")
        made.append(t3)
        holder = sqlite3.connect(str(other / "iostore.db"), isolation_level=None)
        holder.execute("BEGIN IMMEDIATE")
        try:
            code, out = _run(["move-to-postgres", "--data", str(other), "--database", t3.url, "--password-env",
                              "ST8_PW"], env)
        finally:
            holder.execute("ROLLBACK")
            holder.close()
        check("A move while the server still runs (the database in use) is refused; nothing is changed",
              code == 1 and "still running" in out and not load(other).uses_postgres and not pg.database_exists(t3))
        listener = socket.socket()
        listener.bind(("127.0.0.1", int(load(other)["port"])))
        listener.listen(1)
        try:
            code, out = _run(["move-to-postgres", "--data", str(other), "--database", t3.url, "--password-env",
                              "ST8_PW"], env)
        finally:
            listener.close()
        check("A move while the folder's server answers on its port is refused; nothing is changed",
              code == 1 and "still running" in out and not load(other).uses_postgres and not pg.database_exists(t3))
        with pg.PgTarget(base, t2.password).connect(dbname="postgres") as c:
            default_coll = c.execute("SELECT datcollate FROM pg_database WHERE datname='postgres'").fetchone()[0]
        if default_coll not in ("C", "POSIX"):
            t4 = _target(base, f"iostore_auto_st8_lang_{tag}")
            made.append(t4)
            with pg.PgTarget(base, t2.password).connect(dbname="postgres") as c:
                c.execute(f'CREATE DATABASE "{t4.dbname}" TEMPLATE template0')
            code, out = _run(["move-to-postgres", "--data", str(other), "--database", t4.url, "--password-env",
                              "ST8_PW"], env)
            check("A move into a database that sorts text by language is refused; nothing is changed",
                  code == 1 and "LC_COLLATE" in out and not load(other).uses_postgres, out.strip().splitlines()[0][:200])

        # ------------------------------------------------------------ a backup of PostgreSQL
        tool = pg.find_tool("pg_dump", str(cfg["pg_bin"]))
        result = backup.backup_now(cfg, mdb, actor="self-test")
        dumps = sorted((folder / "backups").glob("iostore-*.dump"))
        check("A backup of the PostgreSQL database (pg_dump), read back by pg_restore, with its .sha256",
              result["ok"] and len(dumps) == 1 and Path(str(dumps[0]) + ".sha256").exists()
              and dumps[0].stat().st_size > 1000, f"{tool or 'pg_dump not found'}: {result['message']}")
        check("The backups list shows it", any(b["name"] == dumps[0].name for b in backup.list_backups(cfg))
              if dumps else False)

        # ------------------------------------------------------------ a move that cannot be finished is undone
        undo = tmp / "undo-demo"
        _sqlite_demo(undo)
        t5 = _target(base, f"iostore_auto_st8_undo_{tag}")
        made.append(t5)
        real_rename = pgmove._rename

        def held(src, dst):                    # as Windows does when another program has iostore.db open
            raise PermissionError(32, "The process cannot access the file because it is being used by another process")

        pgmove._rename = held
        try:
            pgmove.move_to_postgres(load(undo), t5.url, t5.password, say=lambda *_: None)
            err = ""
        except pgmove.MoveError as exc:
            err = str(exc)
        finally:
            pgmove._rename = real_rename
        forget_pool(t5)
        check("A move that cannot be finished (Windows holds iostore.db) is undone: the data folder uses SQLite as before",
              "could not be finished" in err and not load(undo).uses_postgres and (undo / "iostore.db").exists()
              and not list(undo.glob("iostore-sqlite-moved-*")) and "postgresql" not in (undo / "config.json").read_text(),
              err[:200])

        # ------------------------------------------------------------ putting a PostgreSQL backup back
        if dumps:
            name = dumps[0].name
            with mdb.conn() as c:
                n_backup = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]   # the backup's own event is not in it
            audit.record(mdb, "SELFTEST", "Self-test: an event after the backup", actor="self-test")
            fake_name = "iostore-19990101-000000.dump"
            shutil.copy2(dumps[0], folder / "backups" / fake_name)
            (folder / "backups" / (fake_name + ".sha256")).write_text("0" * 64 + "  " + fake_name + "\n", encoding="ascii")
            code, out = _run(["restore-backup", "--data", str(folder), "--file", fake_name, "--yes"])
            with mdb.conn() as c:
                n_now = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            check("restore-backup refuses a backup that changed since it was made (its .sha256); nothing is changed",
                  code == 1 and "SHA-256 differs" in out and n_now == n_backup + 1, out.strip().splitlines()[0][:200])
            listener = socket.socket()
            listener.bind(("127.0.0.1", int(cfg["port"])))
            listener.listen(1)
            try:
                code, out = _run(["restore-backup", "--data", str(folder), "--file", name, "--yes"])
            finally:
                listener.close()
            check("... and refuses while the folder's server runs; nothing is changed",
                  code == 1 and "is running" in out and n_now == n_backup + 1, out.strip().splitlines()[-1][:200])
            code, out = _run(["restore-backup", "--data", str(folder), "--file", name, "--check"])
            check("restore-backup --check only looks (pg_restore reads the backup)", code == 0 and "can be put back" in out)
            forget_pool(t2)
            code, out = _run(["restore-backup", "--data", str(folder), "--file", name, "--yes"])
            kept_db = next((ln.split(" kept as ", 1)[1].strip() for ln in out.splitlines() if " kept as " in ln), "")
            if kept_db:
                made.append(_target(base, kept_db))
            rdb = Database(load(folder))
            r_chain = audit.verify(rdb)
            with rdb.conn() as c:
                last = c.execute("SELECT summary FROM events ORDER BY seq DESC LIMIT 1").fetchone()["summary"]
                gone = c.execute("SELECT COUNT(*) FROM events WHERE summary LIKE 'Self-test: an event after%'").fetchone()[0]
                nxt = c.execute("INSERT INTO jobs(device_id, kind, status, created_utc, valid_until_utc) "
                                "VALUES((SELECT MIN(id) FROM devices), 'check', 'cancelled', 'x', 'x')").lastrowid
                top = c.execute("SELECT MAX(id) FROM jobs").fetchone()[0]
            check("restore-backup puts the PostgreSQL backup back: what came after it is gone, the activity log is "
                  "whole with the restore in it, new rows get new numbers",
                  code == 0 and r_chain["ok"] and r_chain["checked"] == n_backup and gone == 0
                  and last.startswith("Database restored from the backup") and nxt == top,
                  out.strip().splitlines()[-1][:200])
            kept_ok = False
            if kept_db:
                kdb = Database(_target(base, kept_db))
                with kdb.conn() as c:
                    kept_ok = c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == n_backup + 1
                forget_pool(kdb.target)
            check("... the database as it was is kept next to it, whole (nothing deleted)", kept_ok, kept_db)
            forget_pool(rdb.target)

        # ------------------------------------------------------------ a fresh start (PostgreSQL)
        _fresh_check("PostgreSQL", folder, base, made, tag)

        # ------------------------------------------------------------ the way back
        forget_pool(t2)
        code, out = _run(["use-sqlite-again", "--data", str(folder)])
        back = load(folder)
        bdb = Database(back)
        check("use-sqlite-again: the kept SQLite file is iostore.db again, config.json no longer names PostgreSQL",
              code == 0 and not back.uses_postgres and bdb.engine == "sqlite" and (folder / "iostore.db").exists()
              and not list(folder.glob("iostore-sqlite-moved-*.db")), out.strip()[:200])
        bchain = audit.verify(bdb)
        check("... and its activity log is whole (the events from before the move, and the way back)",
              bchain["ok"] and bchain["checked"] == before["checked"] + 1, str(bchain["checked"]))

        # ------------------------------------------------------------ putting an SQLite backup back
        result = backup.backup_now(back, bdb, actor="self-test")
        with bdb.conn() as c:
            n_backup = c.execute("SELECT COUNT(*) FROM events").fetchone()[0] - 1      # the backup's own event
        audit.record(bdb, "SELFTEST", "Self-test: an event after the backup", actor="self-test")
        code, out = _run(["restore-backup", "--data", str(folder), "--file", result["file"] or "-", "--yes"])
        sdb = Database(load(folder))
        s_chain = audit.verify(sdb)
        with sdb.conn() as c:
            gone = c.execute("SELECT COUNT(*) FROM events WHERE summary LIKE 'Self-test: an event after%'").fetchone()[0]
        kept_files = list(folder.glob("iostore-before-restore-*.db"))
        check("restore-backup puts an SQLite backup back the same way (the file as it was is kept)",
              result["ok"] and code == 0 and s_chain["ok"] and s_chain["checked"] == n_backup + 1 and gone == 0
              and len(kept_files) == 1, out.strip().splitlines()[-1][:200])

        # ------------------------------------------------------------ a fresh start (SQLite)
        _fresh_check("SQLite", folder, base, made, tag)
    finally:
        for t in made:
            forget_pool(t)
            try:
                pg.drop_database(t)
            except Exception:  # noqa: BLE001 - testbench clean-auto removes them too
                pass
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(demo_db, "Step 8 self-test A (PostgreSQL)")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--data", required=True)
    a.add_argument("--base", default="")          # not used (the VM's setup gives it to every self-test)
    args = ap.parse_args()
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
