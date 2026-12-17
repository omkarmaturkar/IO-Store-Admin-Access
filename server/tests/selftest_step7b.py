"""Step 7b self-test: the test bench of the build PC. The self-tests on this PC use a test copy of the server data
(C:\\IOStore\\dev\\test-data); the real server is the VM and the data kept from before the move is never changed.

    python tests\\selftest_step7b.py fake --data C:\\IOStore\\dev\\demo-data

Part A only: a made-up "real" data folder (from the demo data) with a Microsoft Graph secret, Microsoft sign-in on
and a Teams link, copied with tests\\testbench.py. Checks that the original stays byte for byte the same, and that the
copy has no secret of the original and cannot reach Microsoft 365 or Teams. Nothing changes on this PC.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import graph, mailer, msauth, pg  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, forget_pool  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402
import testbench  # noqa: E402

GRAPH_SECRET = "selftest-graph-secret-7b"
TEAMS_LINK = "https://prod-00.westeurope.logic.azure.com:443/workflows/selftest7b/triggers/manual/paths/invoke"
SESSION_KEY = "selftest7b" * 6


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def rows(db_file: Path, sql: str, args=()) -> list:
    conn = sqlite3.connect(str(db_file))
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def fake(args) -> int:
    demo = load(args.data)
    demo_db = Database(demo)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st7b-"))
    src_dir = Path(__file__).resolve().parent.parent
    copy_target = None
    try:
        # ------------------------------------------------------------ a made-up "real" data folder (SQLite, as the
        # kept data of the build PC from before the move to the VM)
        real = tmp / "data-demo"
        env = {k: v for k, v in os.environ.items() if k not in ("IOSTORE_PG", "IOSTORE_PG_PASSWORD")}
        r = subprocess.run([sys.executable, "-m", "iostore_server", "demo-data", "--data", str(real)], cwd=str(src_dir),
                           env=env, capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError("demo data for the self-test: " + (r.stdout + r.stderr)[-300:])
        (real / "config.json").write_text(json.dumps({"base_url": "https://ioadminaccess.example.invalid", "port": 8600,
                                                      "bind": "127.0.0.1", "behind_proxy": True, "database": "",
                                                      "org_name": "Info Origin"}, indent=2) + "\n", encoding="utf-8")
        (real / "secrets.json").write_text(json.dumps({"session_key": SESSION_KEY, "teams_webhook_url": TEAMS_LINK,
                                                       "graph_client_secret": GRAPH_SECRET,
                                                       mailer.PASSWORD_SECRET: "Smtp-7b-secret"}) + "\n", encoding="utf-8")
        rcfg = load(real)
        rdb = Database(rcfg)
        rdb.set_setting("graph_tenant_id", "11111111-2222-3333-4444-555555555555", "self-test")
        rdb.set_setting("graph_client_id", "66666666-7777-8888-9999-000000000000", "self-test")
        rdb.set_setting("ms_signin", "1", "self-test")
        rdb.set_setting(mailer.SETTING, json.dumps({**mailer.DEFAULT, "on": True, "sender": "it-alerts@example.invalid",
                                                    "to": ["it@example.invalid"], "smtp_host": "smtp.example.invalid",
                                                    "smtp_username": "it-alerts@example.invalid"}), "self-test")
        (real / "store").mkdir(exist_ok=True)
        installer = hashlib.sha256(b"installer 7b").hexdigest()
        (real / "store" / installer).write_bytes(b"installer 7b")
        (real / "store" / "notes.txt").write_text("not an installer", encoding="utf-8")
        (real / "backups").mkdir(exist_ok=True)
        (real / "backups" / "iostore-20261216-023000.db").write_bytes(b"old backup")
        (real / "logs").mkdir(exist_ok=True)
        (real / "logs" / "server.log").write_text("old log\n", encoding="utf-8")
        before = {n: sha(real / n) for n in ("iostore.db", "config.json", "secrets.json")}
        real_events = rows(real / "iostore.db", "SELECT COUNT(*) FROM events")[0][0]
        counts = {t: rows(real / "iostore.db", f"SELECT COUNT(*) FROM {t}")[0][0] for t in ("devices", "people")}
        check("A made-up real data folder (SQLite): Microsoft 365 connected, Microsoft sign-in on, a Teams link, email "
              "alerts on (an SMTP server with a password)",
              rdb.engine == "sqlite" and graph.settings(rdb, rcfg)["configured"] and msauth.enabled(rdb, rcfg)
              and rcfg.secret("teams_webhook_url") and mailer.ready(mailer.get(rdb)) and rcfg.secret(mailer.PASSWORD_SECRET))

        # ------------------------------------------------------------ the test copy (PostgreSQL when IOSTORE_PG)
        copy = tmp / "test-data"
        copy_target = pg.auto_target(copy)
        url, pw = (copy_target.url, copy_target.password) if copy_target else ("", "")
        engine = "PostgreSQL" if url else "SQLite"
        out = testbench.make(real, copy, database=url, password=pw)
        check(f"The test copy is made ({engine})", out.startswith("Test copy made") and testbench.is_test_copy(copy), out)
        after = {n: sha(real / n) for n in ("iostore.db", "config.json", "secrets.json")}
        check("The original stays byte for byte the same (database, settings, secrets)", before == after,
              ", ".join(n for n in before if before[n] != after[n]))
        check("... and gets no event", rows(real / "iostore.db", "SELECT COUNT(*) FROM events")[0][0] == real_events)
        ccfg = load(copy)
        cdb = Database(ccfg)
        with cdb.conn() as c:
            ccounts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("devices", "people")}
            made = c.execute("SELECT COUNT(*) FROM events WHERE type='SELFTEST' AND summary LIKE 'Test copy made%'"
                             ).fetchone()[0]
        check("The copy has every laptop and person", ccounts == counts, json.dumps(ccounts))
        check(f"The copy's database is {engine}" + (", the database named for it" if url else ""),
              cdb.engine == ("postgresql" if url else "sqlite") and (not url or ccfg["database"] == url)
              and (not url or not (copy / "iostore.db").exists()) and cdb.integrity_ok())
        secrets_txt = (copy / "secrets.json").read_text(encoding="utf-8")
        check("No secret of the original is in the copy (Graph secret, Teams link, session key)",
              GRAPH_SECRET not in secrets_txt and "workflows/selftest7b" not in secrets_txt and SESSION_KEY not in secrets_txt)
        check("The copy has its own new session key", len(ccfg.secret("session_key")) >= 32)
        check("Microsoft Graph (Intune, Entra ID) is removed from the copy",
              not graph.settings(cdb, ccfg)["configured"] and not cdb.get_setting("graph_tenant_id")
              and not cdb.get_setting("graph_client_id") and not ccfg.secret("graph_client_secret"))
        check("Microsoft sign-in is off in the copy", not msauth.enabled(cdb, ccfg) and cdb.get_setting("ms_signin") == "0")
        check("Teams alerts are off in the copy (no link)", ccfg.secret("teams_webhook_url") == "")
        check("Email alerts are off in the copy, and it has no SMTP password",
              mailer.get(cdb)["on"] is False and not mailer.ready(mailer.get(cdb)) and ccfg.secret(mailer.PASSWORD_SECRET) == "")
        check("The copy's server address is this PC (http://127.0.0.1:8600), not behind a proxy",
              ccfg["base_url"] == "http://127.0.0.1:8600" and ccfg["port"] == 8600 and ccfg["bind"] == "127.0.0.1"
              and ccfg["behind_proxy"] is False)
        check("The IO Store's installer files are copied, nothing else of the folder",
              (copy / "store" / installer).read_bytes() == b"installer 7b" and not (copy / "store" / "notes.txt").exists())
        check("The original's backups and logs are not copied",
              not list((copy / "backups").glob("iostore-*.db")) and not (copy / "logs" / "server.log").exists())
        check("The copy's activity log says it is a test copy", made == 1)
        marker = (copy / testbench.MARKER).read_text(encoding="utf-8")
        check("TEST-COPY.txt says what it is, its database and where the real server is",
              "TEST COPY" in marker and "https://ioadminaccess.infoorigin.com" in marker and cdb.label in marker)
        r = subprocess.run([sys.executable, "-m", "iostore_server", "init", "--data", str(copy)],
                           cwd=str(src_dir), capture_output=True, text=True, timeout=120)
        last = ((r.stdout + r.stderr).strip().splitlines() or [""])[-1]
        check("The server opens the copy (init)", r.returncode == 0, last[:200])

        # ------------------------------------------------------------ made once; again only when asked
        cdb.set_setting("selftest_7b_mark", "kept", "self-test")
        out = testbench.make(real, copy, database=url, password=pw)
        check("A second run keeps the test copy as it is", out.startswith("Test copy already there")
              and cdb.get_setting("selftest_7b_mark") == "kept", out)
        out = testbench.make(real, copy, again=True, database=url, password=pw)
        check("With --again a new test copy is made", out.startswith("Test copy made")
              and Database(load(copy)).get_setting("selftest_7b_mark") is None, out)
        check("... and the original is still the same", before == {n: sha(real / n) for n in before})
        if url:
            out = testbench.make(real, copy)
            check("A test copy in PostgreSQL asked for as SQLite (or the other way) is made again", out.startswith(
                "Test copy made") and (copy / "iostore.db").exists() and not load(copy).uses_postgres, out)
            out = testbench.make(real, copy, database=url, password=pw)
            check("... and back to PostgreSQL", out.startswith("Test copy made") and load(copy).uses_postgres, out)

        # ------------------------------------------------------------ what is never touched
        other = tmp / "other"
        other.mkdir()
        (other / "keep.txt").write_text("keep", encoding="utf-8")
        try:
            testbench.make(real, other, again=True, database=url, password=pw)
            refused = False
        except testbench.Refused:
            refused = True
        check("A folder that is not a test copy is never changed or thrown away (not even with --again)",
              refused and (other / "keep.txt").read_text(encoding="utf-8") == "keep" and len(list(other.iterdir())) == 1)
        try:
            testbench.make(real, real / "test-data", database=url, password=pw)
            inside = False
        except testbench.Refused:
            inside = True
        check("The test copy can't be inside the data folder", inside and not (real / "test-data").exists())
        try:
            testbench.make(tmp / "nothing", tmp / "x", database=url, password=pw)
            nodb = False
        except testbench.Refused:
            nodb = True
        check("No database to copy: refused, nothing made", nodb and not (tmp / "x").exists())
        out = testbench.make(tmp / "nothing", copy, database=url, password=pw)
        check("A test copy that is there is used as it is, also when the original is gone",
              out.startswith("Test copy already there"), out)
        said = io.StringIO()
        extra = ["--database", url, "--password-env", "IOSTORE_PG_PASSWORD"] if url else []
        with contextlib.redirect_stdout(said):       # its OK / FAIL lines are not lines of this self-test
            rc_ok = testbench.main(["make", "--from", str(real), "--to", str(copy)] + extra)
            rc_bad = testbench.main(["make", "--from", str(real), "--to", str(other)] + extra)
        lines = said.getvalue().splitlines()
        check("The command answers 0 and an OK line when the test copy is there, 2 and a FAIL line when it refuses",
              rc_ok == 0 and rc_bad == 2 and len(lines) == 2 and lines[0].startswith("OK    Test copy already there")
              and lines[1].startswith("FAIL  Test copy:") and lines[1].endswith("Nothing was changed."),
              f"{rc_ok} / {rc_bad}")
    finally:
        if copy_target is not None:
            forget_pool(copy_target)
            try:
                pg.drop_database(copy_target)
            except Exception:  # noqa: BLE001 - cleaned up by testbench clean-auto too
                pass
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(demo_db, "Step 7b self-test A (the test bench)")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--data", required=True)
    args = ap.parse_args()
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
