"""Step 6j self-test: updates of IO Store apps, the laptop's health in the IO Store app, several apps at once, a
restart needed to finish an install, and My apps (the apps a person had on their other laptops).

    python tests\\selftest_step6j.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only (the demo server and a made-up laptop): the server through the same addresses the panel and the agent
use, and the agent's own code with a made-up Windows (no change on this PC). Test apps and accounts are removed at
the end.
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
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import admintime, agentapi, approvals, audit, enroll, explain, policy, security, store  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"


def q_one(db, sql, *a):
    with db.conn() as c:
        return c.execute(sql, a).fetchone()


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import appapi, wingettext, work as workmod
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles
    from iostore_agent.work import Work
    from iostore_app import notices, personjob

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users, made_apps, devs = [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6j-"))

    cols = db.columns("store_apps")
    jcols = db.columns("jobs")
    jsql = db.table_sql("jobs")
    check("Database 14: store apps keep IT's words about what is new and who they install for; jobs keep what the "
          "laptop said (details) and can be a check of a winget ID",
          max(MIGRATIONS) >= 14 and db.schema_version() == max(MIGRATIONS) and {"whats_new", "scope"} <= cols
          and "details" in jcols and "winget_check" in jsql)
    try:
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-8888-6-1-{n}", "account": f"AzureAD\\SelfTest6j{tag}",
              "upn": f"selftest6j-{tag.lower()}@example.invalid", "display_name": f"Self Test 6j {tag}"}
        name, pw = f"selftest6j-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 6j owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)

        def laptop(suffix):
            key = Ed25519PrivateKey.generate()
            reg = agentapi.register(db, {
                "code": enroll.create(db, "self-test 6j", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6J{suffix}-{tag}",
                "serial": f"ST6J{suffix}{tag}", "model": "Self Test", "os_version": "Windows 11 Pro 24H2",
                "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
            did = int(reg["device_id"])
            devs.append(did)
            audit.selftest_begin(db, did, "Step 6j self-test", 30)
            cl = Client(base, did, key)
            cl.post("/api/agent/heartbeat", {"agent_version": "test", "user": me,
                                              "health": {"problems": [], "defender": {"on": True}}})
            return did, cl
        did1, c1 = laptop("A")
        did2, c2 = laptop("B")

        def ask(cl, body):
            try:
                return cl.post("/api/agent/requests", dict(body, user=me)).get("request", {}), None
            except ServerError as exc:
                return None, exc

        def jobs(cl):
            return cl.post("/api/agent/jobs", {}).get("jobs", [])

        # ------------------------------------------------------------ What's new (panel), the store list
        body = {"name": f"Upd{tag} Tool", "category": "Utilities", "source": "winget", "winget_id": f"ST.Upd{tag}",
                "needs_approval": True, "version": "2.0", "whats_new": "  Faster start.\r\n\r\n\r\nFixes printing.  "}
        st, _, js = owner.call("POST", "/api/admin/store/apps", body)
        app = js.get("app", {})
        if app.get("id"):
            made_apps.append(app["id"])
        st_long, _, _ = owner.call("POST", f"/api/admin/store/apps/{app.get('id')}", dict(body, whats_new="x" * (store.WHATS_NEW_MAX + 1)))
        keep = {k: body[k] for k in body if k != "whats_new"}
        owner.call("POST", f"/api/admin/store/apps/{app.get('id')}", keep)          # an older panel page: no whats_new
        kept = store.get_app(db, app.get("id")) or {}
        check("IT writes what is new in a version (line breaks kept, too long refused); an older page keeps it",
              st == 200 and app.get("whats_new") == "Faster start.\n\nFixes printing." and st_long == 400
              and kept.get("whats_new") == "Faster start.\n\nFixes printing.", repr(app.get("whats_new")))
        with db.tx() as c:
            c.execute("UPDATE store_apps SET stage='live' WHERE id=?", (app["id"],))
        cat = {a["id"]: a for a in c1.post("/api/agent/store", {}).get("apps", [])}
        mine = cat.get(app["id"], {})
        check("The laptop's store list has What's new, and still no install options or files",
              mine.get("whats_new") == "Faster start.\n\nFixes printing." and "install_args" not in mine
              and "file_sha256" not in mine)
        hb = c1.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": {"problems": []}})
        check("The laptop rules say what happens to admin time on a laptop with a security problem (My laptop page)",
              hb.get("policy", {}).get("version") == policy.POLICY_VERSION >= 6
              and hb["policy"].get("admin_health") == admintime.get(db).get("health", "flag"))

        # ------------------------------------------------------------ an update needs no new approval
        r_new, e_new = ask(c1, {"kind": "app", "store_app_id": app["id"], "update": True})
        check("An 'update' of an app that is not on the laptop is an ordinary request (IT approval, a reason)",
              r_new is None and e_new is not None and e_new.code == "reason_needed", getattr(e_new, "code", ""))
        with db.tx() as c:
            c.execute("UPDATE devices SET store_installed_json=? WHERE id=?",
                      (json.dumps([{"app_id": app["id"], "present": True, "utc": ""}]), did1))
        r_up, e_up = ask(c1, {"kind": "app", "store_app_id": app["id"], "update": True})
        job = next((j for j in jobs(c1) if j["kind"] == "install" and j["payload"].get("app_id") == app["id"]), None)
        with db.conn() as c:
            row = c.execute("SELECT decided_by, reason FROM requests WHERE id=?", ((r_up or {}).get("id"),)).fetchone()
        check("An update of an app the laptop has needs no approval: it installs at once, the log says 'update'",
              e_up is None and r_up.get("status") == "approved" and job is not None and row
              and row["decided_by"] == "IO Store (update)" and row["reason"] == "Update to version 2.0",
              f"{getattr(e_up, 'code', '')} {dict(row) if row else ''}")
        if job:
            c1.post(f"/api/agent/jobs/{job['id']}/result", {"ok": True, "message": "Installed. Windows needs a restart to finish.",
                                                          "exit_code": 3010, "details": {"restart_needed": True}})

        # ------------------------------------------------------------ My apps: the apps installed on other laptops
        lib = approvals.library_for_agent(db, {"id": did2}, {"user": me})
        rows = {r["app_id"]: r for r in lib["rows"]}
        mine_row = rows.get(app["id"], {})
        with db.tx() as c:
            c.execute("UPDATE store_apps SET active=0 WHERE id=?", (app["id"],))
        lib_off = approvals.library_for_agent(db, {"id": did2}, {"user": me})
        with db.tx() as c:
            c.execute("UPDATE store_apps SET active=1 WHERE id=?", (app["id"],))
        via_agent = c2.post("/api/agent/library", {"user": me}).get("rows", [])
        nobody = approvals.library_for_agent(db, {"id": did2}, {"user": {"upn": "nobody@example.invalid"}})
        check("My apps: the IO Store apps a person installed on their other laptops (which laptop, when); apps no "
              "longer in the store are left out; another person sees none of them",
              mine_row.get("laptops") == [f"SELFTEST6JA-{tag}"] and mine_row.get("times") == 1
              and app["id"] not in {r["app_id"] for r in lib_off["rows"]}
              and app["id"] in {r.get("app_id") for r in via_agent} and nobody["rows"] == [], json.dumps(mine_row))

        # ------------------------------------------------------------ who an app installs for (Postman: only the person)
        pm = {"name": f"Pm{tag} Postman", "category": "Utilities", "source": "winget", "winget_id": "Postman.Postman",
              "needs_approval": False, "scope": "user"}
        st_bad, _, js_bad = owner.call("POST", "/api/admin/store/apps", dict(pm, setup_commands="net start X"))
        st_pm, _, js_pm = owner.call("POST", "/api/admin/store/apps", pm)
        pma = js_pm.get("app", {})
        if pma.get("id"):
            made_apps.append(pma["id"])
        owner.call("POST", f"/api/admin/store/apps/{pma.get('id')}", {k: v for k, v in pm.items() if k != "scope"})
        owner.call("POST", f"/api/admin/store/apps/{pma.get('id')}/stage", {"stage": "live", "untested_ok": True})
        kept_pm = store.get_app(db, pma.get("id")) or {}
        cat_pm = {a["id"]: a for a in c1.post("/api/agent/store", {}).get("apps", [])}.get(pma.get("id"), {})
        check("An app can install only for the person who asks (no SYSTEM commands with it); an older page keeps it; "
              "the IO Store app is told it installs only for you",
              st_bad == 400 and "SYSTEM" in js_bad.get("error", "") and st_pm == 200 and pma.get("scope") == "user"
              and kept_pm.get("scope") == "user" and cat_pm.get("for_person") is True, f"{js_bad} {pma.get('scope')}")
        r_pm, e_pm = ask(c1, {"kind": "app", "store_app_id": pma["id"]})
        jpm = next((j for j in jobs(c1) if j["kind"] == "install" and j["payload"].get("app_id") == pma["id"]), {})
        check("Its install job says: only for the person, and which person (their account), so their IO Store app "
              "installs it as them", e_pm is None and jpm.get("payload", {}).get("scope") == "user"
              and jpm["payload"].get("user_sid") == me["sid"], json.dumps(jpm.get("payload", {}))[:200])
        c1.post(f"/api/agent/jobs/{jpm['id']}/result", {"ok": True, "message": "Installed", "exit_code": 0,
                                                        "details": {"scope": "user", "steps": [
                                                            {"step": "Waiting for the IO Store app", "seconds": 2},
                                                            {"step": "Downloading", "seconds": 35},
                                                            {"step": "Installing", "seconds": 20}]}})

        # a live app set to everyone, whose winget package installs only for one person: why, what to do, out of the store
        ev_app = {"name": f"Ev{tag} Tool", "category": "Utilities", "source": "winget", "winget_id": f"Ev{tag}.Tool",
                  "needs_approval": False}
        _st, _, js_ev = owner.call("POST", "/api/admin/store/apps", ev_app)
        eva = js_ev.get("app", {})
        made_apps.append(eva["id"])
        owner.call("POST", f"/api/admin/store/apps/{eva['id']}/stage", {"stage": "live", "untested_ok": True})
        r_ev, _e = ask(c1, {"kind": "app", "store_app_id": eva["id"]})
        jev = next((j for j in jobs(c1) if j["kind"] == "install" and j["payload"].get("app_id") == eva["id"]), {})
        c1.post(f"/api/agent/jobs/{jev['id']}/result", {
            "ok": False, "exit_code": wingettext.WINGET_NO_INSTALLER,
            "message": f"Ev{tag} Tool: winget has no installer of this app that fits this laptop for all users.",
            "details": {"problem": "no_installer_everyone", "code_hex": "0x8A150010", "scope": "machine",
                        "steps": [{"step": "Getting ready", "seconds": 310}], "output": "No applicable installer found",
                        "command": f"winget install --id Ev{tag}.Tool --exact --scope machine"}})
        paused = store.get_app(db, eva["id"]) or {}
        rows_ev = {r["id"]: r for r in approvals.list_for_agent(db, {"id": did1}, {"user": me})["rows"]}
        mine_ev = rows_ev.get(r_ev.get("id"), {})
        with db.conn() as c:
            jd = json.loads(c.execute("SELECT details FROM jobs WHERE id=?", (jev["id"],)).fetchone()[0] or "{}")
            al = c.execute("SELECT 1 FROM alerts WHERE akey=? AND status!='resolved'", (f"store:{eva['id']}",)).fetchone()
        check("A live app that can't install for everyone leaves people's IO Store at once with an alert that says why "
              "and what to do (Only the person who asks); the laptop's details are kept with the job",
              paused.get("stage") == "testing" and "Only the person who asks" in paused.get("stage_note", "")
              and al is not None and jd.get("problem") == "no_installer_everyone", paused.get("stage_note", ""))
        check("The person sees why it did not install, and that trying again will not help (IT has been told)",
              mine_ev.get("retry") is False and "IT has been told" in str(mine_ev.get("why")), json.dumps(mine_ev)[:200])
        time.sleep(1.1)                       # the change below is later than the failure, to the second
        st_fix, _, _ = owner.call("POST", f"/api/admin/store/apps/{eva['id']}", dict(ev_app, scope="user"))
        fixed_row = {r["id"]: r for r in approvals.list_for_agent(db, {"id": did1}, {"user": me})["rows"]}.get(r_ev.get("id"), {})
        check("When IT then changes how the app installs, the person can install it again (no more 'IT has been told')",
              st_fix == 200 and fixed_row.get("fixed") is True and "why" not in fixed_row and "retry" not in fixed_row,
              json.dumps(fixed_row)[:200])
        sth, _, hist = owner.call("GET", f"/api/admin/store/apps/{eva['id']}/history")
        h0 = (hist.get("rows") or [{}])[0]
        sth2, _, hist2 = owner.call("GET", f"/api/admin/store/apps/{pma['id']}/history")
        h1 = (hist2.get("rows") or [{}])[0]
        check("IO Store, History: each install with where it ran, for whom, how long it waited and took, the steps "
              "(Getting ready 5 min 10 s), and for a failure why, what to do, the exit code and winget's output",
              sth == 200 and h0.get("status") == "failed" and h0.get("device") == f"SELFTEST6JA-{tag}"
              and h0.get("steps_text") == "Getting ready 5 min 10 s" and h0.get("code_hex") == "0x8A150010"
              and (h0.get("problem") or {}).get("problem") == "no_installer_everyone"
              and "No applicable installer" in h0.get("output", "") and sth2 == 200 and h1.get("status") == "done"
              and h1.get("scope") == "user" and h1.get("person") == me["display_name"], json.dumps(h0)[:300])
        ex_u = explain.explain(False, -1978335000, {}, "")
        ex_t = explain.explain(False, -1, {"problem": "timeout"}, "")
        check("Every problem has words for IT and the person; an unknown code points to Microsoft's list",
              all(len(v) == 4 and v[0] and v[1] and v[2] for v in explain.PROBLEMS.values()) and ex_u["problem"] == "unknown"
              and "0x8A1" in ex_u["why"] and ex_u.get("docs") and ex_t["retry"] is False
              and explain.explain(True, 0, {}, "") is None)

        # Check: a laptop asks winget about an ID, before the app goes in the IO Store
        st_l, _, laps = owner.call("GET", "/api/admin/store/check-laptops")
        st_nc, _, js_nc = owner.call("POST", "/api/admin/store/check", {"winget_id": "not an id", "device_id": did1})
        st_c, _, js_c = owner.call("POST", "/api/admin/store/check", {"winget_id": "Postman.Postman", "device_id": did1})
        jck = next((j for j in jobs(c1) if j["kind"] == "winget_check"), {})
        c1.post(f"/api/agent/jobs/{jck.get('id')}/result", {"ok": True, "message": "Postman.Postman: found Postman 12.31.7",
                                                           "details": {"found": True, "id": "Postman.Postman",
                                                                       "name": "Postman", "version": "12.31.7",
                                                                       "everyone": False, "person": True, "seconds": 12}})
        st_j, _, js_j = owner.call("GET", f"/api/admin/jobs/{js_c.get('job_id')}")
        jj = js_j.get("job", {})
        check("Check in the IO Store form: the laptop is asked about the winget ID, and the panel shows its answer (found, "
              "version, for everyone: no, for one person: yes); a wrong ID is refused before",
              st_l == 200 and any(x["id"] == did1 for x in laps.get("laptops", [])) and st_nc == 400 and st_c == 200
              and jck.get("payload", {}).get("winget_id") == "Postman.Postman" and st_j == 200 and jj.get("status") == "done"
              and jj.get("details", {}).get("person") is True and jj["details"].get("everyone") is False
              and q_one(db, "SELECT 1 FROM events WHERE type='STORE_WINGET_CHECKED' AND device_id=?", did1),
              f"{st_nc} {json.dumps(jj)[:200]}")

        # ------------------------------------------------------------ the agent's own code (made-up Windows)
        newer = appapi.newer
        cases = [newer("24.09", "24.08.00.0"), newer("24.08", "24.08.0.0"), newer("2.138", "2.138.1029.0"),
                 newer("", "1.0"), newer("1.10", "1.9"), newer("abc", "1.0"), newer("143.0", "142.0.7444.60")]
        check("The version IT put in the store is compared by its numbers (24.09 is newer than 24.08.00.0; 24.08 is "
              "not newer than 24.08.0.0; no numbers, no update)",
              cases == [True, False, False, False, True, False, True], f"{cases}")
        rs = workmod.needs_restart
        rcases = [rs({"ok": True, "exit_code": 3010}), rs({"ok": True, "exit_code": 0, "message": "Installed."}),
                  rs({"ok": True, "message": "Uninstalled. Windows needs a restart to finish."}),
                  rs({"ok": False, "exit_code": 3010}), rs({"ok": True, "exit_code": 0x8A150109 - (1 << 32)}),
                  rs({"ok": True, "exit_code": 1641})]
        check("An install that needs a restart is known by the installer's answer (3010, 1641, winget's restart codes)",
              rcases == [True, False, True, False, True, True], f"{rcases}")

        boot = {"t": _utc(-600)}

        class W:
            @staticmethod
            def machine_apps():
                return []

            @staticmethod
            def last_boot_utc():
                return boot["t"]

            @staticmethod
            def restart_pending():
                return False

        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
                self.state = {"policy": dict(hb["policy"])}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = types.SimpleNamespace(w=W)
                self.client = c1
                self.device = {}
                self.app = None
                self.health = {"defender": {"on": False}, "bitlocker": {"on": True, "status": "suspended (comes back)"},
                               "firewall": {"on": True}, "disk_free_gb": 8, "disk_total_gb": 237,
                               "last_boot_utc": _utc(-9 * 1440 - 30), "windows": "11 Pro 24H2", "build": "26100.1"}

            def _save_state(self):
                pass

        ag = Agent()
        w = Work(ag, actions=types.SimpleNamespace(admin_remove=lambda sid: None))
        w.answer = lambda *a, **k: None
        w.machine = {"m64:upd": {"name": f"Upd{tag} Tool 1.5", "version": "1.5.0", "scope": "machine"}}
        w.user_apps = {}
        w.note_restart("Upd Tool")
        r1 = w.restart_info()
        boot["t"] = _utc()                       # Windows restarted
        r2 = w.restart_info()
        check("A restart needed to finish an install is kept until Windows has restarted, then it is gone",
              r1 == {"needed": True, "apps": ["Upd Tool"], "windows": False} and r2["needed"] is False
              and "restart" not in w.state, f"{r1} {r2}")

        api = AppApi(ag, w)
        H = lambda op, data=None: api.handle({"v": 1, "op": op, "data": data or {}}, me)  # noqa: E731
        w.state["store_installed"] = {str(app["id"]): {"keys": ["m64:upd"], "names": [], "utc": _utc()}}
        # Step 6n: the newer version of a winget app is what the laptop's own update check found
        w.state["updates_found"] = {"utc": _utc(), "ok": True,
                                    "rows": [{"app_id": app["id"], "sid": "", "installed": "1.5.0", "available": "2.0"}]}
        listed = {a["id"]: a for a in api._for_app([appapi._app(dict(mine, id=app["id"], updates="person"))], me["sid"])}
        one = listed.get(app["id"], {})
        check("The IO Store app gets the version on this laptop and the newer version the laptop found (Update)",
              one.get("installed") is True and one.get("installed_version") == "1.5.0" and one.get("update") is True
              and one.get("available_version") == "2.0", f"{one}")
        posted = []
        orig = c1.post

        def spy(path, body=None):
            if path == "/api/agent/requests":
                posted.append(body)
                if body.get("store_app_id") == 999999:
                    raise ServerError(404, "no_app", "This app is not in the IO Store.")
            return orig(path, body)
        c1.post = spy
        before = len(api._writes.get(me["sid"], []))
        many = H("request_many", {"items": [{"app_id": app["id"], "update": True}, {"app_id": app["id"]},
                                            {"app_id": 999999}, {"app_id": "x"}]})
        res = {x["app_id"]: x for x in many.get("results", [])}
        too_many = H("request_many", {"items": [{"app_id": i} for i in range(1, 25)]})
        c1.post = orig
        check("Several apps at once: each app is asked on its own and says how it went (one wrong app does not stop "
              "the others); it counts once for the request limit; at most 20",
              many.get("ok") and len(posted) == 2 and posted[0].get("update") is True and res[999999]["ok"] is False
              and res[999999]["error"] == "This app is not in the IO Store." and app["id"] in res
              and len(api._writes.get(me["sid"], [])) == before + 1 and too_many.get("code") == "too_many",
              json.dumps(many)[:300])
        hl = H("health")
        items = {i["key"]: i for i in hl.get("health", {}).get("items", [])}
        first = H("health", {"recheck": True})
        ag.next["health"] = 99.0
        second = H("health", {"recheck": True})
        check("My laptop: Defender off is shown with what to do, a paused BitLocker, little disk space and no restart "
              "for 9 days are 'check'; Check again reads it now, at most every 30 seconds",
              items.get("defender", {}).get("state") == "bad" and "Real-time protection" in items["defender"]["todo"]
              and items.get("bitlocker", {}).get("text") == "Paused" and items.get("disk", {}).get("state") == "warn"
              and items.get("restart", {}).get("text") == "9 days ago" and hl.get("admin_rule") in ("flag", "block", "off")
              and first.get("checking") is True and second.get("checking") is False and ag.next["health"] == 99.0,
              json.dumps(hl)[:300])
        stt = H("status")
        check("The status tells the app when a restart is needed", isinstance(stt.get("restart"), dict)
              and stt["restart"].get("needed") is False)

        # what winget prints, read while it runs
        clock = {"t": 0.0}
        pr = wingettext.Progress(clock=lambda: clock["t"])
        texts = []
        for t, chunk in ((40, "Found Postman [Postman.Postman] Version 12.31.7\r\nThis application is licensed to you\r\n"),
                         (300, "Downloading https://dl.pstmn.io/x.exe\r\n"),
                         (310, "  \u2588\u2588\u2588\u2592\u2592  45.0 MB /  150 MB\r"),
                         (330, "  \u2588\u2588\u2588\u2588\u2588  150 MB /  150 MB\r\nSuccessfully verified installer hash\r\n"),
                         (332, "Starting package install...\r\n"), (352, "Successfully installed\r\n")):
            clock["t"] = t
            pr.feed(chunk)
            texts.append(pr.text)
        steps = pr.steps(352)
        check("While winget runs, the app shows Getting ready, Downloading 45 MB of 150 MB, Installing; IT sees how long "
              "each step took (Getting ready 5 min 0 s ...)",
              texts[0] == "Getting ready" and texts[2] == "Downloading 45 MB of 150 MB" and texts[4] == "Installing"
              and pr.found == "Postman" and steps[0] == {"step": "Getting ready", "seconds": 300}
              and [x["step"] for x in steps] == ["Getting ready", "Downloading", "Checking the download", "Installing"]
              and wingettext.steps_text(steps).startswith("Getting ready 5 min 0 s"), f"{texts} {steps}")
        show = wingettext.parse_show("Found Postman [Postman.Postman]\nVersion: 12.31.7\nPublisher: Postman\n"
                                     "Description: The Collaboration Platform\nInstaller:\n  Installer Type: exe\n")
        found = wingettext.parse_search("Name             Id                    Version   Match     Source\n"
                                        "--------------------------------------------------------------\n"
                                        "Postman          Postman.Postman       12.31.7             winget\n"
                                        "Postman Agent    Postman.Postman.Agent 1.0.0     Tag: api  winget\n")
        check("winget show and winget search are read: name, exact ID, version, publisher, installer; the IDs winget "
              "knows (Did you mean)",
              show == {"name": "Postman", "id": "Postman.Postman", "version": "12.31.7", "publisher": "Postman",
                       "description": "The Collaboration Platform", "installer_type": "exe"}
              and [x["id"] for x in found] == ["Postman.Postman", "Postman.Postman.Agent"]
              and found[1]["version"] == "1.0.0", f"{show} {found}")
        ni = wingettext.WINGET_NO_INSTALLER
        check("winget's answer 'no applicable installer' is told apart: for everyone (choose Only the person) or for "
              "one person (choose Everyone)",
              wingettext.problem_of(ni) == "no_installer_everyone" and wingettext.problem_of(ni, "user") == "no_installer_person"
              and wingettext.problem_of(0) == "" and wingettext.problem_of(wingettext.signed32(0x8A15002B)) == ""
              and "Everyone on the laptop" in wingettext.install_answer(ni, "user")[1])

        # an install for one person: the agent hands it to that person's IO Store app and follows it
        person_apps = {}
        ag.collector.user = lambda: {"sid": me["sid"], "account": me["account"]}
        W.user_apps = staticmethod(lambda sid: list(person_apps.values()))
        job = {"id": 9001, "kind": "install", "payload": {"app_id": pma["id"], "name": "Postman", "source": "winget",
                                                           "winget_id": "Postman.Postman", "scope": "user",
                                                           "user_sid": me["sid"], "install_args": ""}}
        res_box = {}
        th = threading.Thread(target=lambda: res_box.update(r=w.run_job(job)))
        th.start()
        for _ in range(50):
            if w.person_job:
                break
            time.sleep(0.05)
        other = dict(me, sid="S-1-12-1-9999-1-1-1")
        st_me = H("status")
        st_other = api.handle({"v": 1, "op": "status", "data": {}}, other)
        bad = api.handle({"v": 1, "op": "person_job_start", "data": {"id": 9001}}, other)
        started = H("person_job_start", {"id": 9001})
        H("person_job_progress", {"id": 9001, "text": "Downloading 45 MB of 150 MB"})
        w.progress_told = 0.0
        prog = {x["id"]: x for x in api._for_app([appapi._app(dict(cat_pm, id=pma["id"]))], me["sid"])}.get(pma["id"], {})
        person_apps["u:new"] = {"key": f"u:{me['sid'].lower()}:postman", "name": "Postman x86_64 12.31.7",
                                "version": "12.31.7", "scope": "user"}
        done = H("person_job_done", {"id": 9001, "exit_code": 0, "output": "Successfully installed",
                                     "steps": [{"step": "Downloading", "seconds": 35}, {"step": "Installing", "seconds": 20}]})
        th.join(10)
        rp = res_box.get("r") or {}
        check("Only the person who asked gets the install in their status, and only they can start it; the app shows "
              "what is happening (Downloading 45 MB of 150 MB); the answer has the steps and how Windows lists it",
              (st_me.get("person_job") or {}).get("winget_id") == "Postman.Postman" and st_other.get("person_job") is None
              and bad.get("code") == "no_job" and started.get("ok") and done.get("ok")
              and prog.get("busy") == "installing" and prog.get("progress") == "Downloading 45 MB of 150 MB"
              and rp.get("ok") is True and rp["details"].get("scope") == "user"
              and rp["details"]["steps"][0]["step"] == "Waiting for the IO Store app"
              and rp["details"].get("detected_names") == ["Postman x86_64 12.31.7"] and w.person_job is None,
              json.dumps(rp)[:300])
        job2 = dict(job, id=9002)
        th = threading.Thread(target=lambda: res_box.update(r2=w.run_job(job2)))
        th.start()
        for _ in range(50):
            if w.person_job:
                break
            time.sleep(0.05)
        H("person_job_start", {"id": 9002})
        H("person_job_done", {"id": 9002, "exit_code": ni, "output": "No applicable installer found"})
        th.join(10)
        r2 = res_box.get("r2") or {}
        old_pick = workmod.PERSON_PICKUP_SECONDS
        workmod.PERSON_PICKUP_SECONDS = 1
        r3 = w.run_job(dict(job, id=9003))
        workmod.PERSON_PICKUP_SECONDS = old_pick
        check("For one person: winget's 'no installer for one person' says to choose Everyone; when their IO Store app "
              "does not start it, the answer says they must be signed in (not a hang)",
              r2.get("ok") is False and r2["details"].get("problem") == "no_installer_person"
              and r2["details"].get("code_hex") == "0x8A150010" and "Everyone on the laptop" in r2.get("message", "")
              and r3.get("ok") is False and r3["details"].get("problem") == "person_away", f"{r2} {r3}")

        # the IO Store app runs winget as the person (made-up winget)
        calls = []

        def fake_ask(op, data):
            calls.append((op, dict(data)))
            return {"ok": True}

        class FakeProc:
            pid = 1

            def __init__(self, cmd, stdout=None, **_k):
                self.cmd = cmd
                stdout.write(b"Found Postman [Postman.Postman] Version 12.31.7\r\n  \xe2\x96\x88  45.0 MB / 150 MB\r")
                stdout.write(b"\r\nStarting package install...\r\nSuccessfully installed\r\n")
                stdout.flush()
                calls.append(("cmd", cmd))

            def wait(self, timeout=None):
                return 0
        quiet = types.SimpleNamespace(info=lambda *a, **k: None, warning=lambda *a, **k: None)
        pj_res = personjob.run({"id": 77, "action": "install", "winget_id": "Postman.Postman", "args": "", "name": "Postman"},
                               fake_ask, quiet, popen=FakeProc, winget=lambda: "winget.exe")
        cmd = next((c[1] for c in calls if c[0] == "cmd"), [])
        none_res = personjob.run({"id": 78, "action": "install", "winget_id": "Postman.Postman"}, fake_ask, quiet,
                                 popen=FakeProc, winget=lambda: None)
        check("The IO Store app runs winget for the person only (--scope user), tells the agent it started, and how it "
              "ended (code, output, steps); without winget it says so",
              calls[0] == ("person_job_start", {"id": 77}) and "--scope" in cmd and cmd[cmd.index("--scope") + 1] == "user"
              and "--silent" in cmd and pj_res.get("exit_code") == 0 and "Successfully installed" in pj_res.get("output", "")
              and any(c[0] == "person_job_done" and c[1].get("id") == 77 for c in calls)
              and none_res.get("no_winget") is True, json.dumps(calls)[:300])

        # a machine install shows its steps too; Check and the package list kept ready
        seen = []

        def fake_install(wid, args="", on_progress=None):
            on_progress("Downloading 1 MB of 2 MB")
            seen.append(w.progress.get(eva["id"]))
            return {"ok": True, "exit_code": 0, "message": "Installed", "output": "Successfully installed",
                    "steps": [{"step": "Getting ready", "seconds": 4}, {"step": "Installing", "seconds": 9}],
                    "command": "winget install --id X"}
        warmed = []
        w.x = types.SimpleNamespace(admin_remove=lambda sid: None, install_winget=fake_install,
                                    update_source=lambda: (warmed.append(1), {"ok": True})[1],
                                    check_winget=lambda wid: {"found": False, "problem": "no_package", "seconds": 3,
                                                              "suggestions": [{"name": "7-Zip", "id": "7zip.7zip",
                                                                               "version": "24.09", "x": 1}]})
        rm = w.run_job({"id": 9004, "kind": "install", "payload": {"app_id": eva["id"], "name": "Ev", "source": "winget",
                                                                     "winget_id": "Ev.Tool"}})
        rc = w.run_job({"id": 9005, "kind": "winget_check", "payload": {"winget_id": "7zip"}})
        w.warm["running"] = False
        first_warm = w.warm_winget("test")
        time.sleep(0.2)
        again = w.warm_winget("test", min_gap=600)
        check("A machine install shows what it is doing and sends its steps; Check answers what winget knows (with the "
              "IDs it does know); winget's package list is brought up to date in the background, not too often",
              seen == ["Downloading 1 MB of 2 MB"] and rm["details"].get("steps")[0]["step"] == "Getting ready"
              and rm["details"].get("code_hex") == "0x00000000" and eva["id"] not in w.progress
              and rc.get("ok") and rc["details"].get("found") is False
              and rc["details"]["suggestions"] == [{"name": "7-Zip", "id": "7zip.7zip", "version": "24.09"}]
              and first_warm is True and warmed == [1] and again is False, f"{rm} {rc} {warmed}")
        mem = {}
        _o, mem = notices.compare(mem, {"restart": {"needed": False, "apps": []}}, None)
        n1, mem = notices.compare(mem, {"restart": {"needed": True, "apps": ["Citrix Workspace"]}}, None)
        n2, mem = notices.compare(mem, {"restart": {"needed": True, "apps": ["Citrix Workspace"]}}, None)
        check("One notification next to the clock when a restart is needed to finish an install (not again)",
              len([x for x in n1 if x["title"] == "Restart needed"]) == 1 and "Citrix Workspace" in n1[0]["text"]
              and not [x for x in n2 if x["title"] == "Restart needed"], json.dumps(n1))

        # ------------------------------------------------------------ the pages
        js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
        html = (Path(args.app_src) / "iostore_app" / "ui" / "index.html").read_text(encoding="utf-8")
        win = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
        pj = panelsrc.source()       # the panel's React source (src/server/panel-src)
        check("The IO Store app has Updates (Update all, What's new), My laptop (Check again), My apps (Put back all), "
              "Select with Install selected, and the restart notice (Restart now, Later)",
              all(x in js for x in ("PAGES.updates = {", "PAGES.laptop = {", "function drawLibrary(", "function askMany(",
                                    "function askUpdate(", "function drawRestartBar(", '"Update all"', '"Check again"',
                                    'call("request_many"', 'call("restart_now")', 'call("restart_cancel")'))
              and 'data-page="updates"' in html and 'data-page="laptop"' in html and 'id="restartBar"' in html
              and 'id="pickBar"' in html and all(f"def {m}(" in win for m in ("request_many", "library", "health",
                                                                             "restart_now", "restart_cancel"))
              and '"updates"' in win and '"laptop"' in win)
        check("The panel's store form has What's new", "whats_new: s.news" in pj and "What's new in this version" in pj)
        tray = (Path(args.app_src) / "iostore_app" / "tray.py").read_text(encoding="utf-8")
        check("The panel has Check next to the winget ID, Install for, and each app's History; the IO Store app shows "
              "Only for you and why an install failed; the icon next to the clock runs installs for the person",
              all(x in pj for x in ('"/api/admin/store/check"', "function AppHistory(", "Only the person who asks",
                                    '"/api/admin/store/check-laptops"', "What the laptop said"))
              and all(x in js for x in ('"Only for you"', "Why it did not install", "x.progress ||", "IT has been told"))
              and "personjob.run(" in tray and 'pj["id"] not in self.jobs_started' in tray)
        check("The page files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js, html, win, pj, tray)))
    finally:
        with db.tx() as c:
            for did in devs:
                c.execute("UPDATE requests SET status='cancelled' WHERE device_id=? AND status IN ('waiting','approved')", (did,))
                c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=?", (did,))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), did))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6j self-test A")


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
