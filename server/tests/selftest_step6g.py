"""Step 6g self-test: testing first in the IO Store, what the laptop learns about a winget ID, the admin time
rules and changing running admin time, how Windows lists an app, and apps that are not from the IO Store.

    python tests\\selftest_step6g.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only (the demo server and a made-up laptop): every rule is checked through the same addresses the panel,
the agent and the IO Store app use, and the agent's own code runs with a made-up Windows (no change on this PC).
The admin time rules and the Installed apps rules are put back as they were at the end.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sys
import tempfile
import threading
import time
import types
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import admintime, agentapi, enroll, otherapps, security, store  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, NO_FK_CHECK, Database, connect  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def _parse(text: str) -> datetime:
    return datetime.strptime(text, ISO).replace(tzinfo=timezone.utc)


def migration_check() -> None:
    """A database of the last version (11) with requests, jobs and admin time moves to 12 without losing a row,
    and every reference to the requests table still holds."""
    folder = Path(tempfile.mkdtemp(prefix="iostore-st6g-db-"))
    try:
        path = folder / "old.db"
        c = connect(path)
        c.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        for n in sorted(k for k in MIGRATIONS if k <= 11):
            c.execute("PRAGMA foreign_keys = OFF" if n in NO_FK_CHECK else "PRAGMA foreign_keys = ON")
            c.execute("BEGIN")
            for st in MIGRATIONS[n]:
                c.execute(st)
            c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)", (str(n),))
            c.execute("COMMIT")
        c.execute("PRAGMA foreign_keys = ON")
        now = _utc()
        c.execute("INSERT INTO people(id, upn, display_name, created_utc, updated_utc) VALUES(1,'a@x.invalid','A',?,?)",
                  (now, now))
        c.execute("INSERT INTO devices(id, name, public_key, registered_utc, status) VALUES(1,'LAP-1','x',?,'active')", (now,))
        c.execute("INSERT INTO requests(id, kind, person_id, device_id, minutes_asked, reason, status, created_utc, ok, "
                  "job_id, user_sid, user_account) VALUES(7,'admin_time',1,1,30,'driver','done',?,1,3,'S-1-5-21-1','A')",
                  (now,))
        c.execute("INSERT INTO jobs(id, device_id, kind, request_id, payload, status, created_utc, valid_until_utc) "
                  "VALUES(3,1,'admin_on',7,'{}','done',?,?)", (now, now))
        c.execute("INSERT INTO admin_sessions(id, request_id, device_id, person_id, started_utc, ends_utc) "
                  "VALUES(5,7,1,1,?,?)", (now, now))
        c.close()
        db = Database(path)
        applied = db.migrate()
        with db.conn() as c2:
            rows = (c2.execute("SELECT COUNT(*) FROM requests").fetchone()[0], c2.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],
                    c2.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0])
            r = dict(c2.execute("SELECT * FROM requests WHERE id=7").fetchone())
            fk = c2.execute("PRAGMA foreign_key_check").fetchall()
            stage = c2.execute("SELECT sql FROM sqlite_master WHERE name='store_apps'").fetchone()[0]
            c2.execute("BEGIN")
            c2.execute("INSERT INTO requests(kind, status, created_utc, entry_key) VALUES('uninstall','waiting',?,'m64:x')",
                       (now,))
            c2.execute("ROLLBACK")
        check("Database update 12: every request, job and admin time kept, references whole, new kind uninstall",
              applied[:1] == [12] and rows == (1, 1, 1) and r["minutes_asked"] == 30 and r["user_sid"] == "S-1-5-21-1"
              and not fk and "stage" in stage and db.integrity_ok(), f"{applied} {rows} fk={len(fk)}")
    except Exception as exc:  # noqa: BLE001
        check("Database update 12: every request, job and admin time kept, references whole, new kind uninstall",
              False, f"{type(exc).__name__}: {exc}")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import apptext
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles
    from iostore_agent.work import Work
    from iostore_app import notices

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users, made_apps = [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6g-"))
    rules_before = admintime.get(db)
    other_before = otherapps.get(db)

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    migration_check()
    try:
        users = {}
        for role in ("owner", "approver", "viewer"):
            name, pw = f"selftest6g-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made_users.append(security.create_user(db, name, f"Self Test 6g {role}", role, pw))
            users[role] = PanelClient(base)
            users[role].login(name, pw)
        owner, approver, viewer = users["owner"], users["approver"], users["viewer"]

        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 6g", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6G-{tag}",
            "serial": "ST6G" + tag, "model": "Self Test", "os_version": "Windows 11 Pro 24H2", "agent_version": "test",
            "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        client = Client(base, did, key)
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-7777-1-2-{n}", "account": f"AzureAD\\SelfTest6g{tag}",
              "upn": f"selftest6g-{tag.lower()}@example.invalid", "display_name": f"Self Test 6g {tag}"}

        def agent_post(path, body=None):
            try:
                return client.post(path, body or {}), None
            except ServerError as exc:
                return None, exc

        def heartbeat():
            return client.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": {"problems": []}})

        def jobs():
            return client.post("/api/agent/jobs", {}).get("jobs", [])

        def answer(job, ok, message="", details=None, **extra):
            return client.post(f"/api/agent/jobs/{job['id']}/result",
                               dict({"ok": ok, "message": message, "details": details or {}}, **extra))

        def add_app(**body):
            data = {"name": f"ST6g App {tag}", "category": "Utilities", "source": "winget", "winget_id": "7zip.7zip",
                    "needs_approval": False}
            data.update(body)
            st, _, js = owner.call("POST", "/api/admin/store/apps", data)
            app = js.get("app", {}) if st == 200 else {}
            if app.get("id"):
                made_apps.append(app["id"])
            return st, js, app

        def catalog():
            return {a["id"]: a for a in client.post("/api/agent/store", {}).get("apps", [])}

        heartbeat()

        # ------------------------------------------------------------ testing first
        st, js, t1 = add_app(name=f"ST6g Test {tag}")
        check("A new app is being tested: the laptop's IO Store does not show it, and asking for it is refused",
              st == 200 and t1.get("stage") == "testing" and t1["id"] not in catalog()
              and agent_post("/api/agent/requests", {"kind": "app", "store_app_id": t1["id"], "user": me})[1].code == "no_app")
        sa = approver.call("POST", f"/api/admin/devices/{did}/tester", {"on": True})[0]
        sv = viewer.call("POST", f"/api/admin/devices/{did}/tester", {"on": True})[0]
        so, _, _ = owner.call("POST", f"/api/admin/devices/{did}/tester", {"on": True})
        cat = catalog()
        _st, _, dev = owner.call("GET", f"/api/admin/devices/{did}")
        check("Only an IT owner marks a test laptop; a test laptop sees the app, marked as testing",
              (sa, sv, so) == (403, 403, 200) and cat.get(t1["id"], {}).get("testing") is True
              and dev.get("store_tester") is True, f"{(sa, sv, so)}")
        st1, _, js1 = owner.call("POST", f"/api/admin/store/apps/{t1['id']}/stage", {"stage": "live"})
        time.sleep(1.2)       # a test install counts from the second after the app was added or changed
        r, _ = agent_post("/api/agent/requests", {"kind": "app", "store_app_id": t1["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install"), {})
        answer(job, True, f"ST6g Test {tag}: Installed")
        _st, _, s = owner.call("GET", "/api/admin/store")
        tests = next((a for a in s["apps"] if a["id"] == t1["id"]), {}).get("tests", [])
        st2, _, js2 = owner.call("POST", f"/api/admin/store/apps/{t1['id']}/stage", {"stage": "live"})
        check("Publishing needs an install that worked (or a confirmation); after the test laptop installed it, it "
              "publishes, and the store page shows where it was tried",
              st1 == 409 and "test" in js1.get("error", "") and r and r["request"]["status"] == "approved"
              and tests and tests[0]["state"] == "ok" and tests[0]["test_laptop"] and st2 == 200
              and js2["app"]["stage"] == "live", f"{st1} {st2} {tests[:1]}")
        owner.call("POST", f"/api/admin/devices/{did}/tester", {"on": False})
        check("A published app is seen by every laptop, not only test laptops", catalog().get(t1["id"], {}).get("testing") is False)
        body = {k: t1[k] for k in ("name", "publisher", "description", "category", "source", "winget_id", "version",
                                   "needs_approval", "user_can_uninstall")}
        st3, _, j3 = owner.call("POST", f"/api/admin/store/apps/{t1['id']}", dict(body, install_args="--version 1", retest=False))
        st4, _, j4 = owner.call("POST", f"/api/admin/store/apps/{t1['id']}", dict(body, install_args="--version 2", retest=True))
        check("Changing how a published app installs: everyone at once, or back to testing first (IT chooses)",
              st3 == 200 and j3["app"]["stage"] == "live" and st4 == 200 and j4["app"]["stage"] == "testing"
              and "publish" in j4["app"]["stage_note"].lower() and t1["id"] not in catalog())
        st5, _, _ = owner.call("POST", f"/api/admin/store/apps/{t1['id']}/stage", {"stage": "live", "untested_ok": True})
        ev = q("SELECT severity, summary FROM events WHERE type='IT_STORE_APP_PUBLISHED' AND summary LIKE ? ORDER BY seq DESC "
               "LIMIT 1", f"ST6g Test {tag}%")
        check("Publishing without a test install after a change is possible when confirmed, and logged as a warning",
              st5 == 200 and ev and ev[0]["severity"] == "warn" and "without a test" in ev[0]["summary"])

        # ------------------------------------------------------------ what the laptop learns about a winget ID
        st, js, wa = add_app(name=f"ST6g Case {tag}", winget_id="Citrix.workspace")
        owner.call("POST", f"/api/admin/store/apps/{wa['id']}/stage", {"stage": "live", "untested_ok": True})
        agent_post("/api/agent/requests", {"kind": "app", "store_app_id": wa["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install" and j["payload"].get("app_id") == wa["id"]), {})
        answer(job, True, f"ST6g Case {tag}: Installed (winget ID Citrix.Workspace)",
               {"winget_id_used": "Citrix.Workspace"})
        fixed = store.get_app(db, wa["id"])
        check("The winget ID differed only in capital letters: the laptop installed with winget's own, and the store's "
              "ID is corrected and logged", job.get("payload", {}).get("winget_id") == "Citrix.workspace"
              and fixed["winget_id"] == "Citrix.Workspace"
              and q("SELECT 1 FROM events WHERE type='STORE_APP_ID_FIXED' AND summary LIKE ?", f"%ST6g Case {tag}%"))

        st, js, wb = add_app(name=f"ST6g Missing {tag}", winget_id=f"No.SuchPackage{tag}")
        owner.call("POST", f"/api/admin/store/apps/{wb['id']}/stage", {"stage": "live", "untested_ok": True})
        agent_post("/api/agent/requests", {"kind": "app", "store_app_id": wb["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install" and j["payload"].get("app_id") == wb["id"]), {})
        answer(job, False, f"ST6g Missing {tag}: winget has no package with this ID.", {"winget_problem": "no_package"})
        paused = store.get_app(db, wb["id"])
        alert = q("SELECT status, kind FROM alerts WHERE akey=? AND status!='resolved'", f"store:{wb['id']}")
        check("winget has no package with the ID: the app leaves people's IO Store at once, with a red alert",
              paused["stage"] == "testing" and "winget has no package" in paused["stage_note"]
              and wb["id"] not in catalog() and alert and alert[0]["kind"] == "store")
        owner.call("POST", f"/api/admin/store/apps/{wb['id']}", dict(
            {k: paused[k] for k in ("name", "category", "source", "needs_approval", "user_can_uninstall")},
            winget_id="7zip.7zip", retest=False))
        st6, _, _ = owner.call("POST", f"/api/admin/store/apps/{wb['id']}/stage", {"stage": "live", "untested_ok": True})
        check("After IT fixes the ID and publishes it again, the alert resolves by itself",
              st6 == 200 and store.get_app(db, wb["id"])["stage_note"] == ""
              and not q("SELECT 1 FROM alerts WHERE akey=? AND status!='resolved'", f"store:{wb['id']}"))
        # an answer about an ID IT has changed since does not take the app out
        agent_post("/api/agent/requests", {"kind": "app", "store_app_id": wb["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install" and j["payload"].get("app_id") == wb["id"]), {})
        app_now = store.get_app(db, wb["id"])
        owner.call("POST", f"/api/admin/store/apps/{wb['id']}", dict(
            {k: app_now[k] for k in ("name", "category", "source", "needs_approval", "user_can_uninstall")},
            winget_id="Igor.Pavlov7zip", retest=False))
        answer(job, False, "winget has no package with this ID.", {"winget_problem": "no_package"})
        check("An answer about an ID that IT has changed since does not take the app out",
              store.get_app(db, wb["id"])["stage"] == "live")

        # ------------------------------------------------------------ admin time rules
        _st, _, s = owner.call("GET", "/api/admin/settings")
        bad = [owner.call("POST", "/api/admin/settings/admin-time", b)[0] for b in (
            {"ask": [], "max": 60, "per_day": 5}, {"ask": [15, 60], "max": 30, "per_day": 5},
            {"ask": [15, 500], "max": 60, "per_day": 5}, {"ask": [15], "max": 60, "per_day": 0},
            {"ask": [15], "max": 60, "per_day": True})]
        sv = viewer.call("POST", "/api/admin/settings/admin-time", {"ask": [15], "max": 60, "per_day": 5})[0]
        sap = approver.call("POST", "/api/admin/settings/admin-time", {"ask": [15], "max": 60, "per_day": 5})[0]
        st, _, js = owner.call("POST", "/api/admin/settings/admin-time", {"ask": [15, 30, 60], "max": 120, "per_day": 7})
        hb = heartbeat()
        check("Admin time rules: only an IT owner sets them, wrong ones are refused; laptops get them with the policy",
              "admin_time" in s and bad == [400] * 5 and (sv, sap) == (403, 403) and st == 200
              and hb["policy"]["admin_minutes"] == [15, 30, 60] and hb["policy"]["admin_max_minutes"] == 120,
              f"{bad} {(sv, sap, st)}")
        _r, e45 = agent_post("/api/agent/requests", {"kind": "admin_time", "minutes": 45, "reason": "Install a driver",
                                                     "user": me})
        r60, _ = agent_post("/api/agent/requests", {"kind": "admin_time", "minutes": 60, "reason": "Install a driver",
                                                    "user": me})
        rid = (r60 or {}).get("request", {}).get("id")
        s240 = owner.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 240})[0]
        st, _, js = approver.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 90})
        ev = q("SELECT summary FROM events WHERE type='REQUEST_APPROVED' AND json_extract(details,'$.request_id')=?", rid)
        check("People ask for the lengths IT set; IT gives less or more, up to the longest (an approver can)",
              e45 is not None and e45.code == "bad_minutes" and rid and s240 == 400 and st == 200
              and js["request"]["minutes_given"] == 90 and ev and "asked for 1 hour" in ev[0]["summary"])
        job = next((j for j in jobs() if j["kind"] == "admin_on"), {})
        answer(job, True, "added for 90 min", {"already_admin": False}, started_utc=_utc())
        _st, _, at = owner.call("GET", "/api/admin/admin-time")
        row = next((x for x in at["rows"] if x["device"]["id"] == did), {})
        sid = row.get("id")
        check("Running admin time shows what was asked and given, and the times IT can set",
              row.get("minutes_given") == 90 and row.get("minutes_asked") == 60 and 85 <= row.get("minutes_left", 0) <= 91
              and at["left_choices"][:3] == [5, 10, 15] and max(at["left_choices"]) == 120)

        # ------------------------------------------------------------ changing running admin time
        bad = [owner.call("POST", f"/api/admin/admin-time/{sid}/change", {"minutes_left": m})[0] for m in (0, 240, "30", None)]
        svw = viewer.call("POST", f"/api/admin/admin-time/{sid}/change", {"minutes_left": 30})[0]
        st1, _, c1 = owner.call("POST", f"/api/admin/admin-time/{sid}/change", {"minutes_left": 30})
        st2, _, c2 = approver.call("POST", f"/api/admin/admin-time/{sid}/change", {"minutes_left": 10})
        first = q("SELECT status, result FROM jobs WHERE id=?", c1.get("job_id"))
        _st, _, at = owner.call("GET", "/api/admin/admin-time")
        row = next((x for x in at["rows"] if x["id"] == sid), {})
        check("IT sets the time left (more or less): wrong lengths refused, a viewer can't, a newer change replaces "
              "one the laptop has not picked up", bad == [400] * 4 and svw == 403 and st1 == 200 and st2 == 200
              and first and first[0]["status"] == "cancelled" and row.get("changing_to_utc") == c2.get("ends_utc"),
              f"{bad} {svw}")
        job = next((j for j in jobs() if j["kind"] == "admin_change"), {})
        answer(job, True, "Admin time now ends", {"ends_utc": job.get("payload", {}).get("ends_utc")})
        sess = q("SELECT ends_utc FROM admin_sessions WHERE id=?", sid)
        left = (_parse(sess[0]["ends_utc"]) - datetime.now(timezone.utc)).total_seconds() / 60 if sess else -1
        check("The laptop applies the change; the panel's end time follows it and the log says so",
              job.get("payload", {}).get("session_id") == sid and 8 <= left <= 10.5
              and q("SELECT 1 FROM events WHERE type='ADMIN_TIME_CHANGED' AND device_id=?", did), f"{left:.1f} min")
        st_end, _, _ = owner.call("POST", f"/api/admin/admin-time/{sid}/end", {})
        st_after = owner.call("POST", f"/api/admin/admin-time/{sid}/change", {"minutes_left": 30})[0]
        job = next((j for j in jobs() if j["kind"] == "admin_off"), {})
        answer(job, True, "Admin time ended", {"removed": [me["account"]], "problems": []})
        check("After End now, the time can no longer be changed", st_end == 200 and st_after == 409)

        # ------------------------------------------------------------ how Windows lists an app
        apps = [{"key": f"m64:{{st6g-old-{tag.lower()}}}", "name": f"ST6g Old Tool {tag}", "version": "1.0",
                 "publisher": "Old Corp", "scope": "machine"},
                {"key": f"m64:st6g-old2-{tag.lower()}", "name": f"ST6g Old Tool Two {tag}", "version": "2.0",
                 "publisher": "Old Corp", "scope": "machine"},
                {"key": "m64:st6g-forti", "name": "FortiClient VPN", "version": "7.2", "publisher": "Fortinet",
                 "scope": "machine"},
                {"key": f"m64:st6g-chrome-{tag.lower()}", "name": f"ST6g Browser {tag}", "version": "131",
                 "publisher": "Google LLC", "scope": "machine"},
                {"key": f"u:{me['sid'].lower()}:st6g-mine", "name": f"ST6g Mine {tag}", "version": "1",
                 "publisher": "Me", "scope": "user"}]
        client.post("/api/agent/inventory", {"apps": apps, "baseline_keys": [a["key"] for a in apps]})
        st_bad1 = add_app(name=f"ST6g Detect Bad {tag}", detect_names="ab")[0]
        st_bad2 = add_app(name=f"ST6g Detect Bad2 {tag}", detect_names="\n".join(f"Name {i}" for i in range(6)))[0]
        st, js, dapp = add_app(name=f"ST6g Detect {tag}", detect_names=f"ST6g Browser {tag}\n\nst6g browser {tag}")
        owner.call("POST", f"/api/admin/store/apps/{dapp['id']}/stage", {"stage": "live", "untested_ok": True})
        _st, _, kn = owner.call("GET", "/api/admin/store/known-names?q=" + urllib.parse.quote(f"ST6g Browser {tag}"))
        svn = viewer.call("GET", "/api/admin/store/known-names?q=chrome")[0]
        check("How Windows lists it: checked (3 to 120 characters, at most 5, repeats dropped), sent to the laptops, "
              "and names come from the laptops' installed apps (IT owner only)",
              (st_bad1, st_bad2) == (400, 400) and dapp.get("detect_names") == f"ST6g Browser {tag}"
              and catalog().get(dapp["id"], {}).get("detect") == [f"ST6g Browser {tag}"]
              and [x["name"] for x in kn.get("names", [])] == [f"ST6g Browser {tag}"] and svn == 403)

        # ------------------------------------------------------------ apps that are not from the IO Store
        old_key, old2_key = apps[0]["key"], apps[1]["key"]
        r1, _ = agent_post("/api/agent/requests", {"kind": "uninstall", "entry_key": old_key, "reason": "not used", "user": me})
        _r, e_dup = agent_post("/api/agent/requests", {"kind": "uninstall", "entry_key": old_key, "user": me})
        _r, e_user = agent_post("/api/agent/requests", {"kind": "uninstall", "entry_key": apps[4]["key"], "user": me})
        _r, e_none = agent_post("/api/agent/requests", {"kind": "uninstall", "entry_key": "m64:not-there", "user": me})
        req = (r1 or {}).get("request", {})
        check("Asking IT to uninstall an app for all users: waits for IT; asked twice, an app only in the person's "
              "profile, or one the laptop did not report are refused",
              req.get("status") == "waiting" and req.get("app_name") == apps[0]["name"] and req.get("entry_key") == old_key
              and e_dup is not None and e_dup.code == "already_asked" and e_user is not None and e_user.status == 404
              and e_none is not None and e_none.status == 404)
        _st, _, wl = owner.call("GET", "/api/admin/requests?status=waiting")
        mine_w = next((x for x in wl["rows"] if x["id"] == req.get("id")), {})
        sv = viewer.call("POST", f"/api/admin/requests/{req.get('id')}/approve", {})[0]
        st, _, js = approver.call("POST", f"/api/admin/requests/{req.get('id')}/approve", {})
        job = next((j for j in jobs() if j["kind"] == "uninstall" and j["payload"].get("entry_key") == old_key), {})
        answer(job, True, f"{apps[0]['name']}: Uninstalled")
        done = q("SELECT status, ok FROM requests WHERE id=?", req.get("id"))
        check("IT approves in Approvals; the laptop gets an uninstall of that entry, then the request is done",
              mine_w.get("kind") == "uninstall" and sv == 403 and st == 200 and job.get("payload", {}).get("other") is True
              and done and done[0]["status"] == "done" and done[0]["ok"] == 1
              and q("SELECT 1 FROM events WHERE type='STORE_UNINSTALLED' AND device_id=? AND summary LIKE ?", did,
                    f"%{apps[0]['name']}%"))
        r2, _ = agent_post("/api/agent/requests", {"kind": "uninstall", "entry_key": old2_key, "user": me})
        owner.call("POST", f"/api/admin/requests/{r2['request']['id']}/deny", {"note": "Needed for payroll"})
        _r, e_self = agent_post("/api/agent/uninstall-other", {"key": old2_key, "user": me})
        check("IT can say no with a note; by standard people can't uninstall these apps themselves (they ask IT)",
              q("SELECT status FROM requests WHERE id=?", r2["request"]["id"])[0]["status"] == "denied"
              and e_self is not None and e_self.code == "not_allowed" and otherapps.DEFAULT["allowed"] is False)
        prot = "\n".join(other_before["protected"])
        st, _, _ = owner.call("POST", "/api/admin/settings/other-apps", {"allowed": True, "protected": prot})
        hb = heartbeat()
        _r, e_forti = agent_post("/api/agent/uninstall-other", {"key": "m64:st6g-forti", "user": me})
        ok_self, _ = agent_post("/api/agent/uninstall-other", {"key": old2_key, "user": me})
        _r, e_busy = agent_post("/api/agent/uninstall-other", {"key": old2_key, "user": me})
        check("When IT allows it, people uninstall them themselves, except protected apps (FortiClient); the laptops "
              "get the rule with the policy", st == 200 and hb["policy"]["other_apps"]["allowed"] is True
              and e_forti is not None and e_forti.code == "it_only" and ok_self and ok_self.get("job_id")
              and e_busy is not None and e_busy.code == "busy")
        sv = viewer.call("POST", f"/api/admin/devices/{did}/uninstall-other", {"key": apps[3]["key"]})[0]
        st, _, js = owner.call("POST", f"/api/admin/devices/{did}/uninstall-other", {"key": apps[3]["key"]})
        _st, _, da = owner.call("GET", f"/api/admin/devices/{did}/apps")
        busy_row = next((x for x in da["rows"] if x["key"] == apps[3]["key"]), {})
        check("IT uninstalls any app for all users from the laptop's page (not a viewer); the page shows it running",
              sv == 403 and st == 200 and busy_row.get("busy") == "uninstalling")
        for j in jobs():
            answer(j, True, "done")

        # ------------------------------------------------------------ the agent's own code (made-up Windows)
        class FakeX:
            def __init__(self):
                self.apps = {"m64:chrome": {"key": "m64:chrome", "name": "Google Chrome", "scope": "machine"},
                             "m64:{old}": {"key": "m64:{old}", "name": "Old Tool 1.0", "scope": "machine"}}
                self.removed = []

            def uninstall_entry(self, key):
                self.removed.append(key)
                self.apps.pop(key, None)
                return {"ok": True, "exit_code": 0, "message": "Uninstalled", "how": "msi"}

        fx = FakeX()

        class Collector:
            class w:
                @staticmethod
                def machine_apps():
                    return list(fx.apps.values())

                @staticmethod
                def administrators():
                    return []

        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
                self.state = {"policy": {"version": 4, "admin_minutes": [15, 30], "admin_max_minutes": 60,
                                         "watch_after_minutes": 10, "reset_tools": [],
                                         "other_apps": {"allowed": False, "protected": ["FortiClient", "publisher:Intel"]}}}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = Collector()
                self.client = client
                self.device = {}
                self.app = None

            def _save_state(self):
                pass

        ag = Agent()
        w = Work(ag, actions=fx)
        sid_l = me["sid"].lower()
        w.set_machine_apps([
            {"key": "m64:chrome", "name": "Google Chrome", "publisher": "Google LLC", "scope": "machine"},
            {"key": "m64:forti", "name": "FortiClient VPN", "publisher": "Fortinet", "scope": "machine"},
            {"key": "m64:intel", "name": "Intel Graphics Driver", "publisher": "Intel Corporation", "scope": "machine"},
            {"key": "m64:vc", "name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "scope": "machine"},
            {"key": "m64:io", "name": "IO Store 5.0.0", "scope": "machine"},
            {"key": "m64:{old}", "name": "Old Tool 1.0", "publisher": "Old Corp", "scope": "machine"},
            {"key": f"u:{sid_l}:zoom", "name": "Zoom Workplace", "publisher": "Zoom", "scope": "user"},
            {"key": "u:s-1-12-1-9:other", "name": "Someone Else's App", "scope": "user"}])
        w.set_catalog([{"id": 901, "name": "Chrome Setup", "detect": ["Google Chrome"]},
                       {"id": 902, "name": "Zoom", "detect": []},
                       {"id": 903, "name": "Notepad++", "detect": []}])
        cat = {a["id"]: a for a in w.catalog()}
        e1, e2, e3 = w.entries(cat[901], me["sid"]), w.entries(cat[902], me["sid"]), w.entries(cat[903], me["sid"])
        check("Installed another way: a store app is found by how Windows lists it (Chrome Setup is Google Chrome), "
              "also when it is only in the person's own profile; an app that is not there is not",
              e1 == {"machine": ["m64:chrome"], "user": []} and e2 == {"machine": [], "user": [f"u:{sid_l}:zoom"]}
              and e3 == {"machine": [], "user": []} and w.installed(cat[902], me["sid"]) is True
              and w.installed(cat[902]) is False, f"{e1} {e2} {e3}")
        la = {a["key"]: a for a in w.laptop_apps(me["sid"])}
        check("The Installed page: runtimes and the IO Store itself are left out, another person's apps too; store apps "
              "are linked; protected apps (by name or publisher) are marked",
              set(la) == {"m64:chrome", "m64:forti", "m64:intel", "m64:{old}", f"u:{sid_l}:zoom"}
              and la["m64:chrome"]["store_app_id"] == 901 and la[f"u:{sid_l}:zoom"]["store_app_id"] == 902
              and la["m64:forti"]["protected"] and la["m64:intel"]["protected"] and not la["m64:{old}"]["protected"],
              json.dumps(sorted(la)))
        api = AppApi(ag, w)
        H = lambda op, data=None: api.handle({"v": 1, "op": op, "data": data or {}}, me)  # noqa: E731
        inst = {a["key"]: a for a in (H("installed").get("apps") or [])}
        nope = H("uninstall_other", {"key": "m64:{old}"})
        check("The IO Store app gets each app with what the person can do: the store's own button, uninstall their own, "
              "or ask IT (IT has not allowed uninstalling apps for everyone)",
              inst.get("m64:chrome", {}).get("action") == "store" and inst.get(f"u:{sid_l}:zoom", {}).get("action") == "store"
              and inst.get("m64:{old}", {}).get("action") == "ask" and inst.get("m64:forti", {}).get("action") == "ask"
              and nope.get("code") == "ask_it")
        asked = H("ask_uninstall", {"key": "m64:{old}", "reason": "not used"})
        check("Ask IT to uninstall from the IO Store app reaches IT as a request (the laptop must have reported it)",
              asked.get("code") == "no_entry" or (asked.get("ok") and asked["request"]["kind"] == "uninstall"),
              json.dumps(asked)[:200])
        ag.state["policy"]["other_apps"]["allowed"] = True
        inst = {a["key"]: a for a in (H("installed").get("apps") or [])}
        check("When IT allows it, the person's own button is Uninstall, except for protected apps",
              inst.get("m64:{old}", {}).get("action") == "uninstall" and inst.get("m64:forti", {}).get("action") == "ask")
        out = w._uninstall({"id": 1, "payload": {"entry_key": "m64:{old}", "name": "Old Tool 1.0"}})
        gone = w._uninstall({"id": 2, "payload": {"entry_key": "m64:{old}", "name": "Old Tool 1.0"}})
        badk = w._uninstall({"id": 3, "payload": {"entry_key": "u:s-1:x", "name": "x"}})
        check("The agent uninstalls exactly that entry, as SYSTEM, and checks it is gone; never an app in a person's "
              "profile", out.get("ok") and fx.removed == ["m64:{old}"] and gone.get("ok") and "not installed" in gone["message"]
              and badk.get("ok") is False and fx.removed == ["m64:{old}"])
        out = w._uninstall({"id": 4, "payload": {"app_id": 901, "name": "Chrome Setup", "detect": ["Google Chrome"]}})
        check("A store app installed another way is uninstalled by how Windows lists it",
              out.get("ok") and fx.removed == ["m64:{old}", "m64:chrome"], json.dumps(out)[:200])

        # admin time changed by IT, on the laptop
        start = datetime.now(timezone.utc)
        ag.state["admin"] = {"job_id": 7, "session_id": 55, "sid": me["sid"], "account": me["account"], "minutes": 30,
                             "ends_utc": (start + timedelta(minutes=30)).strftime(ISO), "before": [],
                             "started_utc": start.strftime(ISO)}
        ok1 = w._admin_change({"id": 10, "payload": {"session_id": 55, "ends_utc": (start + timedelta(minutes=50)).strftime(ISO),
                                                     "changed_by": "IT"}})
        too = w._admin_change({"id": 11, "payload": {"session_id": 55, "ends_utc": (start + timedelta(minutes=90)).strftime(ISO)}})
        other = w._admin_change({"id": 12, "payload": {"session_id": 99, "ends_utc": (start + timedelta(minutes=20)).strftime(ISO)}})
        st_app = H("status").get("admin") or {}
        check("On the laptop, IT's change moves the end of admin time (it never goes past the longest IT may give, "
              "and only for the admin time it is about); the IO Store app sees who changed it",
              ok1.get("ok") and ag.state["admin"]["ends_utc"] == (start + timedelta(minutes=50)).strftime(ISO)
              and too.get("ok") is False and other.get("ok") is False and st_app.get("changed_by") == "IT")
        ag.state.pop("admin", None)
        r_end = w._admin_change({"id": 13, "payload": {"session_id": 55, "ends_utc": _utc(10)}})
        check("A change that arrives after admin time ended is answered as such", r_end.get("ok") is False
              and "ended" in r_end.get("message", ""))

        # plain rules
        check("winget ID with other capital letters: found in winget's own output (only one exact match)",
              apptext.same_id_other_case("Found Citrix Workspace [Citrix.Workspace] Version 26.10", "Citrix.workspace")
              == "Citrix.Workspace"
              and apptext.same_id_other_case("Citrix Workspace  Citrix.Workspace  26.10  winget\nCitrix Workspace LTSR  "
                                             "Citrix.Workspace.LTSR  25.7  winget", "citrix.workspace") == "Citrix.Workspace"
              and apptext.same_id_other_case("No package found matching input criteria.", "Foo.Bar") == "")
        check("Silent uninstall for uninstallers known for sure (Inno Setup, Chrome), none for others",
              apptext.silent_from(r'"C:\Program Files\Tool\unins000.exe"').endswith("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART")
              and apptext.silent_from(r'"C:\Program Files\Google\Chrome\Application\131\Installer\setup.exe" --uninstall '
                                      r'--system-level').endswith("--force-uninstall")
              and apptext.silent_from(r'"C:\Program Files\Other\uninstall.exe"') == "")
        names = [apptext.name_matches(e, d) for e, d in (("7-Zip 24.08 (x64)", "7-Zip"), ("GitHub Desktop", "Git"),
                                                           ("Google Chrome", "google chrome"), ("Go", "Go"))]
        check("How Windows lists it: the same name, or the name with a version or edition after it (Git is not "
              "GitHub Desktop)", names == [True, False, True, False], f"{names}")

        # the person's notifications
        m = {}
        _n, m = notices.compare(m, None, [{"id": 1, "kind": "uninstall", "status": "waiting", "app_name": "Old Tool"}])
        n1, m = notices.compare(m, None, [{"id": 1, "kind": "uninstall", "status": "approved", "app_name": "Old Tool"}])
        n2, m = notices.compare(m, None, [{"id": 1, "kind": "uninstall", "status": "done", "ok": True, "app_name": "Old Tool"}])
        st_a = {"admin": {"running": True, "ends_utc": _utc(30), "started_utc": _utc(-10)}}
        _n, m = notices.compare(m, st_a, None)
        st_b = {"admin": {"running": True, "ends_utc": _utc(60), "started_utc": _utc(-10), "changed_utc": _utc()}}
        n3, m = notices.compare(m, st_b, None)
        n4, m = notices.compare({}, None, [{"id": 2, "kind": "admin_time", "status": "waiting", "minutes_asked": 60}])
        n4, m = notices.compare(m, None, [{"id": 2, "kind": "admin_time", "status": "approved", "minutes_asked": 60,
                                           "minutes_given": 30}])
        check("Notifications: uninstall approved and done; IT gave more admin time; IT gave less than asked",
              [x["title"] for x in n1] == ["IT approved uninstalling Old Tool"]
              and [x["title"] for x in n2] == ["Old Tool is uninstalled"]
              and n3 and n3[0]["title"].startswith("IT gave you more admin time")
              and n4 and "IT gave you 30 minutes (you asked for 1 hour)" in n4[0]["text"],
              json.dumps([n1, n2, n3, n4])[:300])

        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{js.get('checked')} events")
    except Exception as exc:  # noqa: BLE001 - an unexpected stop is a failed check, with the reason
        import traceback
        traceback.print_exc()
        check("The self-test ran to the end", False, f"{type(exc).__name__}: {exc}"[:300])
    finally:
        db.set_setting(admintime.KEY, json.dumps(rules_before, sort_keys=True), "self-test")
        db.set_setting(otherapps.KEY, json.dumps(other_before, sort_keys=True), "self-test")
        with db.tx() as c:
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        shutil.rmtree(tmp, ignore_errors=True)
    check("Rules put back as they were; test apps taken out; temporary accounts removed",
          admintime.get(db) == rules_before and otherapps.get(db) == other_before)
    return finish(db, "Step 6g self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    return fake(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
