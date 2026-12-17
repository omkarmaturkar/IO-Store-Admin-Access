"""Step 6 self-test: the IO Store app and its connection to the agent; self-test alerts.

    python tests\\selftest_step6.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A (demo server only) asks everything the IO Store app can ask, through the agent's answering code
(appapi.py) with a made-up laptop, and checks the server's answers, the limits and the plain-words errors.
It also checks that self-test alerts are marked, not counted and not sent to Teams, and the reminder rules.

Part B (this PC) talks to the running agent over the real pipe, as the IO Store app does: who is asking,
the pipe's permissions, the store, an icon, your requests, a suggestion that is cancelled at once (it
shows in Approvals as cancelled), the window opening and loading, and the small icon next to the clock.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import VERSION, agentapi, audit, enroll, people, security, store  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

# a real 48 x 48 PNG (a small valid picture for the icon checks)
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAARklEQVR42u3PMQ0AMAgAMIa3XfM9W+CChKR10PPur1gsYzkBAQEBAQEB"
                       "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQGBOQ1PUgK1d/QuxAAAAABJRU5ErkJggg==")


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import changes
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles
    from iostore_app import notices

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users = []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6-"))

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    try:
        name, pw = f"selftest6-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 6 owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        vname, vpw = f"selftest6-viewer-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, vname, "Self Test 6 viewer", "viewer", vpw))
        viewer = PanelClient(base)
        viewer.login(vname, vpw)

        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 6", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6-{tag}",
            "serial": "ST6" + tag, "model": "Self Test", "os_version": "Windows 11 Pro 24H2", "agent_version": "test",
            "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        client = Client(base, did, key)
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-6666-1-2-{n}", "account": f"AzureAD\\SelfTest6{tag}",
              "upn": f"selftest6-{tag.lower()}@example.invalid", "display_name": f"Self Test 6 {tag}"}
        other = {"sid": f"S-1-12-1-6666-9-9-{n}", "account": f"AzureAD\\Other6{tag}",
                 "upn": f"other6-{tag.lower()}@example.invalid", "display_name": f"Other 6 {tag}"}
        hb = client.post("/api/agent/heartbeat", {"agent_version": "test", "user": {k: me[k] for k in (
            "account", "sid", "upn", "display_name")}, "health": {"problems": []}})
        check("The rules for laptops: people ask for 15 or 30 minutes, IT gives up to 60 (the standard rules)",
              hb.get("policy", {}).get("version", 0) >= 5 and hb["policy"].get("admin_minutes") == [15, 30]
              and hb["policy"].get("admin_max_minutes") == 60)

        def publish(app):     # a new app is tested first (Step 6g); this test publishes it at once
            if app.get("id"):
                owner.call("POST", f"/api/admin/store/apps/{app['id']}/stage", {"stage": "live", "untested_ok": True})
            return app

        icon = store.save_icon(db, PNG, "self-test")
        _s1, _, js = owner.call("POST", "/api/admin/store/apps", {
            "name": f"ST6 Free {tag}", "category": "Utilities", "source": "winget", "winget_id": "7zip.7zip",
            "needs_approval": False, "icon_sha256": icon["sha256"]})
        free = publish(js.get("app", {}))
        _s2, _, js = owner.call("POST", "/api/admin/store/apps", {
            "name": f"ST6 Ask {tag}", "category": "Utilities", "source": "winget", "winget_id": "WiresharkFoundation.Wireshark",
            "needs_approval": True})
        ask_app = publish(js.get("app", {}))
        check("Two test apps are in the store (one with an icon)", free.get("id") and ask_app.get("id"))

        # ------------------------------------------------------------ the agent's answering code
        class Files:
            dir = tmp
            events: list = []

            def config(self):
                return {"name": f"SELFTEST6-{tag}"}

            def add_events(self, evs):
                self.events.extend(evs)

        class Agent:
            def __init__(self):
                self.files, self.client, self.device = Files(), client, {}
                self.state = {"last_ok_utc": "2026-01-01T00:00:00Z"}

        class Work:
            def __init__(self):
                self.a, self.busy, self.next_poll, self.ended = None, "", 99.0, []
                self.policy = {"version": 3, "reset_tools": ["systemreset.exe"], "watch_after_minutes": 10,
                               "admin_minutes": [15, 30]}

            def admin(self):
                return self.a

            def end_admin(self, reason, report=True):
                self.ended.append(reason)
                self.a = None
                return {"removed": [me["account"]], "problems": []}

            # what is installed (the real agent reads Windows' installed-apps list; here the test says it)
            inst: dict = {}
            asked: dict = {}

            def set_catalog(self, apps):
                self.catalog = apps

            def installed(self, app, sid=None):
                return self.inst.get(app["id"], False)

            def entries(self, app, sid=None):     # installed for all users (Step 6g also knows a person's own)
                return {"machine": ["m64:x"] if self.inst.get(app["id"], False) else [], "user": []}

            def busy_apps(self):
                return {k: "uninstalling" for k in self.asked}

            def note(self, app_id):
                return None

        agent, work = Agent(), Work()
        api = AppApi(agent, work)

        def H(op, data=None, who=me):
            return api.handle({"v": 1, "op": op, "data": data or {}}, who)

        r = H("hello")
        check("hello: agent version, laptop name and who is asking", r.get("ok") and r["laptop"] == f"SELFTEST6-{tag}"
              and r["user"]["work_account"] is True and r["user"]["account"] == me["account"])
        r = H("status")
        check("status: no admin time, the program rules, the lengths of admin time",
              r.get("ok") and r["admin"] is None and r["admin_last"] is None and r["rules"]["admin_minutes"] == [15, 30]
              and r["rules"]["watch_after_minutes"] == 10 and "systemreset.exe" in r["rules"]["reset_tools"])
        r1 = H("nonsense")
        r2 = api.handle({"op": "status"}, {"sid": "S-1-5-18", "account": "NT AUTHORITY\\SYSTEM"})
        r3 = H("requests", {}, dict(me, upn=""))
        check("Unknown questions, services (not a person) and accounts without a work email are refused in plain words",
              r1.get("code") == "bad_op" and r2.get("code") == "not_a_person" and r3.get("code") == "no_work_account"
              and "work account" in r3.get("error", ""))

        r = H("store")
        mine = {a["name"]: a for a in r.get("apps", [])}
        f, a = mine.get(f"ST6 Free {tag}", {}), mine.get(f"ST6 Ask {tag}", {})
        check("store: the apps without install details (no winget ID, no install options)",
              r.get("ok") and f and a and f["icon_sha256"] == icon["sha256"] and a["needs_approval"] is True
              and "winget_id" not in f and "install_args" not in f and "source" not in f)
        # ------------------------------------------------------------ live: changes reach the laptop at once
        def timed(fn):
            out = {}

            def run():
                began = time.monotonic()
                try:
                    out["answer"] = fn()
                except Exception as exc:  # noqa: BLE001
                    out["answer"] = {"error": str(exc)}
                out["seconds"] = time.monotonic() - began
            t = threading.Thread(target=run)
            t.start()
            return t, out

        w0 = client.post("/api/agent/wait", {"since": 0, "epoch": ""})
        quiet = client.post("/api/agent/wait", {"since": w0["version"], "epoch": w0["epoch"], "seconds": 1.5})
        check("Live: the laptop's open request is answered at once the first time, and waits when nothing changed",
              w0.get("changed") is True and w0.get("epoch") and quiet.get("changed") is False)
        t, out = timed(lambda: client.post("/api/agent/wait", {"since": w0["version"], "epoch": w0["epoch"]}, timeout=40))
        time.sleep(0.5)
        body = {"name": a["name"], "category": "Utilities", "source": "winget", "winget_id": "WiresharkFoundation.Wireshark",
                "needs_approval": False}
        st, _, _ = owner.call("POST", f"/api/admin/store/apps/{a['id']}", body)
        t.join(30)
        ans = out.get("answer", {})
        check("IT changes an app in the panel: every laptop hears it within a second (not after minutes)",
              st == 200 and ans.get("changed") is True and ans.get("store") != w0.get("store")
              and out.get("seconds", 99) < 2.5, f"{out.get('seconds', 0):.2f} s")
        before = H("store")
        api.server_changed(store=True)          # what the agent does when it hears it
        changed = {x["id"]: x for x in H("store").get("apps", [])}.get(a["id"], {})
        body["needs_approval"] = True
        owner.call("POST", f"/api/admin/store/apps/{a['id']}", body)
        api.server_changed(store=True)
        back = {x["id"]: x for x in H("store").get("apps", [])}.get(a["id"], {})
        check("The app then shows the change at once (Needs IT approval off, and on again)",
              before.get("ok") and changed.get("needs_approval") is False and back.get("needs_approval") is True)

        v = H("wait", {"since": -1})
        t, out = timed(lambda: H("wait", {"since": v.get("version")}))
        time.sleep(0.4)
        api.server_changed(store=True)
        t.join(30)
        got = out.get("answer", {})
        check("The IO Store app's open question to the agent is answered at once when something changes",
              v.get("ok") and got.get("changed") is True and got.get("store") == got.get("version")
              and out.get("seconds", 99) < 1.5, f"{out.get('seconds', 0):.2f} s")
        r = H("icon", {"sha256": icon["sha256"]})
        raw = base64.b64decode(r.get("b64", "")) if r.get("ok") else b""
        check("icon: the picture, checked against its fingerprint and kept on the laptop",
              r.get("ok") and r["mime"] == "image/png" and hashlib.sha256(raw).hexdigest() == icon["sha256"]
              and (tmp / "icons" / icon["sha256"]).is_file())
        r1 = H("icon", {"sha256": "0" * 64})
        r2 = H("icon", {"sha256": "../../etc"})
        check("icon: only icons of apps in the store, only real fingerprints", r1.get("code") == "no_icon"
              and r2.get("code") == "bad_icon")

        r = H("request_app", {"app_id": f["id"]})
        check("An app without approval: approved at once, and the agent fetches the install job now",
              r.get("ok") and r["request"]["status"] == "approved" and work.next_poll == 0.0)
        r = H("request_app", {"app_id": f["id"]})
        check("Asking twice is refused with the server's own words", r.get("ok") is False and r.get("code") == "already_asked"
              and "already asked" in r.get("error", ""))
        r = H("request_app", {"app_id": a["id"], "reason": "x"})
        check("An app that needs approval needs a reason", r.get("code") == "reason_needed")
        r = H("request_app", {"app_id": a["id"], "reason": "Self-test: for network checks"})
        waiting_id = (r.get("request") or {}).get("id")
        check("An app that needs approval waits for IT", r.get("ok") and r["request"]["status"] == "waiting")
        r = H("request_app", {"app_id": "1; DROP TABLE"})
        check("A wrong app number is refused before asking the server", r.get("code") == "bad_app")

        r = H("requests", {"fresh": True})
        rows = {x["id"]: x for x in r.get("rows", [])}
        fr = [x for x in rows.values() if x["store_app_id"] == f["id"]]
        check("requests: yours on this laptop, with the install state and nothing about other people",
              r.get("ok") and waiting_id in rows and fr and fr[0]["job_status"] == "queued"
              and all(set(x) <= {"id", "kind", "store_app_id", "app_name", "minutes_asked", "minutes_given", "reason",
                                 "status", "status_text", "ok", "result", "job_status", "created_utc", "decided_utc",
                                 "decision_note", "entry_key", "source", "ticket", "why", "retry", "fixed"} for x in rows.values()))
        r = H("requests", {}, other)
        check("Another person on the same laptop does not see them", r.get("ok") and not r.get("rows"))

        r1 = H("cancel", {"request_id": waiting_id}, other)
        r2 = H("cancel", {"request_id": waiting_id})
        r3 = H("cancel", {"request_id": waiting_id})
        ev = q("SELECT summary FROM events WHERE device_id=? AND type='REQUEST_CANCELLED'", did)
        check("cancel: only your own waiting request, once; it is in the activity log",
              r1.get("code") == "no_request" and r2.get("ok") and r2["request"]["status"] == "cancelled"
              and r3.get("code") == "not_waiting" and ev and "cancelled their request" in ev[0]["summary"])

        r = H("suggest", {"name": f"ST6 Figma {tag}", "reason": "design reviews"})
        r2 = H("suggest", {"name": "x"})
        check("suggest: an app that is not in the store; a name is needed",
              r.get("ok") and r["request"]["status"] == "waiting" and r2.get("code") == "name_needed")

        r1 = H("request_admin", {"minutes": 60, "reason": "printer driver"})
        r2 = H("request_admin", {"minutes": 30, "reason": "x"})
        work.a = {"sid": other["sid"], "ends_utc": "2099-01-01T00:00:00Z"}
        r3 = H("request_admin", {"minutes": 30, "reason": "printer driver"})
        s3 = H("status")
        work.a = None
        r4 = H("request_admin", {"minutes": 30, "reason": "Self-test: printer driver"})
        check("request_admin: only 15 or 30 minutes, a reason, not while someone has admin time; then it waits",
              r1.get("code") == "bad_minutes" and r2.get("code") == "reason_needed"
              and r3.get("code") == "admin_time_running" and s3["admin"] == {"running": False, "someone_else": True}
              and r4.get("ok") and r4["request"]["status"] == "waiting")

        # admin time given by IT, picked up by the laptop, ended early by the person in the app
        rid = r4["request"]["id"]
        st60, _, _ = owner.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 120})
        check("IT cannot give more than the rules allow (60 minutes by standard)", st60 == 400)
        st, _, _ = owner.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 15})
        job = (client.post("/api/agent/jobs", {})["jobs"] or [{}])
        job = [j for j in job if j.get("kind") == "admin_on"][:1] or [{}]
        ans = client.post(f"/api/agent/jobs/{job[0].get('id', 0)}/result", {"ok": True, "message": "added"})
        check("IT approves; the laptop's answer carries the admin time's number (so it is never taken over again)",
              st == 200 and isinstance(ans.get("session_id"), int))
        work.a = {"sid": me["sid"], "job_id": job[0].get("id"), "session_id": ans.get("session_id"),
                  "started_utc": "2026-01-01T00:00:00Z", "ends_utc": "2099-01-01T00:00:00Z", "minutes": 15,
                  "account": me["account"]}
        s1 = H("status")
        s2 = H("status", {}, other)
        e1 = H("end_admin", {}, other)
        check("status shows the admin time only to the person who has it; only they can end it",
              s1["admin"]["running"] is True and s1["admin"]["ends_utc"] == "2099-01-01T00:00:00Z"
              and s2["admin"].get("someone_else") is True and e1.get("code") == "no_admin_time")
        e2 = H("end_admin")
        check("end_admin: ended at once, as \"employee\"", e2.get("ok") and e2["ended"] and work.ended == ["employee"])
        client.post("/api/agent/admin-time", {"session_id": ans.get("session_id"), "job_id": job[0].get("id"),
                                              "reason": "employee", "details": {"removed": [me["account"]], "problems": []}})
        s = q("SELECT end_reason FROM admin_sessions WHERE id=?", ans.get("session_id", 0))
        check("The server records it as ended early by the person", s and "Ended early by the person" in s[0]["end_reason"])
        e3 = H("end_admin")
        check("Ending again: nothing to end", e3.get("code") == "no_admin_time")

        # ------------------------------------------------------------ uninstall: no approval, runs as SYSTEM
        rm_body = {"name": f"ST6 Remove {tag}", "category": "Utilities", "source": "winget",
                   "winget_id": "Notepad++.Notepad++", "needs_approval": True,
                   "cleanup_commands": "net stop ST6Service\n\nsc delete ST6Service", "user_can_uninstall": True}
        _st, _, js = owner.call("POST", "/api/admin/store/apps", rm_body)
        rm = publish(js.get("app", {}))
        st_bad, _, jb = owner.call("POST", "/api/admin/store/apps", dict(rm_body, name=f"ST6 Bad {tag}",
                                                                         uninstall_commands="\n".join(["echo x"] * 11)))
        check("IT's commands for an app are kept one per line (empty lines dropped), at most 10",
              rm.get("cleanup_commands") == "net stop ST6Service\nsc delete ST6Service" and rm.get("uninstall_commands") == ""
              and rm.get("user_can_uninstall") is True and st_bad == 400 and "at most 10" in jb.get("error", ""))
        api.server_changed(store=True)
        s1 = {x["id"]: x for x in H("store").get("apps", [])}.get(rm.get("id"), {})
        check("store: each app says whether it is installed here, whether it is busy, and whether you may uninstall it",
              s1.get("installed") is False and s1.get("busy") is None and s1.get("can_uninstall") is True
              and "winget_id" not in s1 and "cleanup_commands" not in s1)
        r = H("uninstall", {"app_id": rm.get("id")})
        check("An app that is not installed is not uninstalled", r.get("code") == "not_installed")
        work.inst[rm.get("id")] = True
        w0 = client.post("/api/agent/wait", {"since": 0, "epoch": ""})
        t, out = timed(lambda: client.post("/api/agent/wait", {"since": w0["version"], "epoch": w0["epoch"]}, timeout=40))
        time.sleep(0.4)
        r = H("uninstall", {"app_id": rm.get("id")})
        t.join(30)
        uj = [j for j in client.post("/api/agent/jobs", {}).get("jobs", []) if j.get("kind") == "uninstall"]
        ev = q("SELECT summary FROM events WHERE device_id=? AND type='STORE_UNINSTALL_ASKED'", did)
        check("Uninstall in the app: no approval; the laptop hears it at once and gets the job with IT's commands",
              r.get("ok") and rm.get("id") in work.asked and (out.get("answer") or {}).get("changed") is True
              and out.get("seconds", 99) < 2.5 and uj and uj[0]["payload"].get("cleanup") == ["net stop ST6Service",
                                                                                              "sc delete ST6Service"]
              and uj[0]["payload"].get("winget_id") == "Notepad++.Notepad++" and ev and "asked to uninstall" in ev[0]["summary"],
              f"{out.get('seconds', 0):.2f} s")
        work.asked.clear()
        r = H("uninstall", {"app_id": rm.get("id")})
        check("Asking again while it runs: refused with the server's words", r.get("code") == "busy"
              and "already being uninstalled" in r.get("error", ""))
        client.post("/api/agent/heartbeat", {"agent_version": "test", "user": {k: me[k] for k in (
            "account", "sid", "upn", "display_name")}, "health": {"problems": []},
            "store_installed": [{"app_id": rm.get("id"), "present": True, "utc": "2026-12-01T10:00:00Z"},
                                {"app_id": "x"}, {"app_id": 999999, "present": True}]})
        _s, _, dj = owner.call("GET", f"/api/admin/devices/{did}")
        rows = {x["app_id"]: x for x in (dj.get("store") or {}).get("rows", [])}
        check("The panel's laptop page lists the IO Store apps the laptop reported, and the uninstall running",
              (dj.get("store") or {}).get("reported") is True and rows.get(rm.get("id"), {}).get("busy") == "uninstall"
              and rows[rm.get("id")]["present"] is True and 999999 not in rows)
        ans = client.post(f"/api/agent/jobs/{uj[0]['id'] if uj else 0}/result",
                          {"ok": True, "message": f"ST6 Remove {tag}: Uninstalled", "details": {"keys": ["m64:x"]}})
        _s, _, dj = owner.call("GET", f"/api/admin/devices/{did}")
        rows = {x["app_id"]: x for x in (dj.get("store") or {}).get("rows", [])}
        ev = q("SELECT summary, severity FROM events WHERE device_id=? AND type='STORE_UNINSTALLED'", did)
        check("Uninstalled: in the activity log with who asked, and gone from the laptop page at once",
              ans.get("ok") and ev and "asked by Self Test 6" in ev[0]["summary"] and rm.get("id") not in rows)
        stv, _, _ = viewer.call("POST", f"/api/admin/devices/{did}/uninstall", {"app_id": rm.get("id")})
        sto, _, jo = owner.call("POST", f"/api/admin/devices/{did}/uninstall", {"app_id": rm.get("id")})
        st2, _, j2 = owner.call("POST", f"/api/admin/devices/{did}/uninstall", {"app_id": rm.get("id")})
        check("IT can uninstall from the laptop page (a viewer cannot); not twice at once",
              stv == 403 and sto == 200 and jo.get("job_id") and st2 == 409)
        client.post("/api/agent/jobs", {})
        client.post(f"/api/agent/jobs/{jo.get('job_id', 0)}/result",
                    {"ok": False, "message": f"ST6 Remove {tag}: no silent uninstaller"})
        ev = q("SELECT summary, severity FROM events WHERE device_id=? AND type='STORE_UNINSTALL_FAILED'", did)
        check("A failed uninstall is a yellow warning with the reason", ev and ev[0]["severity"] == "warn"
              and "no silent uninstaller" in ev[0]["summary"])
        owner.call("POST", f"/api/admin/store/apps/{rm.get('id')}", dict(rm_body, user_can_uninstall=False))
        api.server_changed(store=True)          # what the agent does when it hears the store changed
        r = H("uninstall", {"app_id": rm.get("id")})
        check("An app IT keeps on every laptop cannot be uninstalled by the person (IT still can)",
              r.get("code") == "it_only" and "Ask IT" in r.get("error", ""), r)
        # the agent restarted in the middle of a job: that job fails at once, with the reason (no "Installing" for ever)
        _s, _, cj1 = owner.call("POST", f"/api/admin/devices/{did}/check", {})
        _s, _, cj2 = owner.call("POST", f"/api/admin/devices/{did}/check", {})
        client.post("/api/agent/jobs", {})
        with db.tx() as c:
            c.execute("UPDATE jobs SET sent_utc='2026-01-01T00:00:00Z' WHERE id IN (?,?)",
                      (cj1.get("job_id", 0), cj2.get("job_id", 0)))
        client.post("/api/agent/heartbeat", {"agent_version": "test", "user": {k: me[k] for k in (
            "account", "sid", "upn", "display_name")}, "health": {"problems": []}, "uptime_seconds": 30,
            "busy_job": cj2.get("job_id")})
        jr = {r["id"]: r for r in q("SELECT id, status, result FROM jobs WHERE id IN (?,?)", cj1.get("job_id", 0),
                                    cj2.get("job_id", 0))}
        check("After the agent restarted, a job it took before fails at once with the reason; the job it is doing is left",
              jr.get(cj1.get("job_id"), {}).get("status") == "failed"
              and "restarted" in (jr.get(cj1.get("job_id"), {}).get("result") or "")
              and jr.get(cj2.get("job_id"), {}).get("status") == "sent")
        client.post(f"/api/agent/jobs/{cj2.get('job_id', 0)}/result", {"ok": True, "message": "self-test"})

        # ------------------------------------------------------------ 5 admin time requests a day per person
        lim = {"sid": f"S-1-12-1-6666-5-5-{n}", "account": f"AzureAD\\Limit6{tag}",
               "upn": f"limit6-{tag.lower()}@example.invalid", "display_name": f"Limit 6 {tag}"}

        def ask_admin(who):          # ask and cancel at once, straight to the server
            try:
                got = client.post("/api/agent/requests", {"kind": "admin_time", "minutes": 15,
                                                          "reason": "Self-test: daily limit", "user": who})
                client.post(f"/api/agent/requests/{got['request']['id']}/cancel", {"user": who})
                return "ok"
            except ServerError as exc:
                return exc.code
        tries = [ask_admin(lim) for _ in range(6)]
        mr = client.post("/api/agent/my-requests", {"user": lim})
        check("5 admin time requests a day per person: the 6th is refused (cancelled ones count too)",
              tries == ["ok"] * 5 + ["daily_limit"]
              and mr.get("admin_today") == {"limit": 5, "used": 5, "left": 0, "standard": True, "allowed": True},
              f"{tries} {mr.get('admin_today')}")
        r = AppApi(agent, work).handle({"op": "request_admin", "data": {"minutes": 15, "reason": "Self-test: limit"}}, lim)
        rq = AppApi(agent, work).handle({"op": "requests", "data": {}}, lim)
        check("The app gets the server's words for it, and how many are left today",
              r.get("code") == "daily_limit" and "5 times a day" in r.get("error", "")
              and rq.get("admin_today", {}).get("left") == 0)
        pid = q("SELECT id FROM people WHERE upn=?", lim["upn"])[0]["id"]
        bad = [owner.call("POST", f"/api/admin/people/{pid}/admin-limit", {"per_day": v})[0] for v in (0, 21, "6", True)]
        stv, _, _ = viewer.call("POST", f"/api/admin/people/{pid}/admin-limit", {"per_day": 6})
        st, _, _ = owner.call("POST", f"/api/admin/people/{pid}/admin-limit", {"per_day": 6})
        sixth = ask_admin(lim)
        _s, _, pd = owner.call("GET", f"/api/admin/people/{pid}")
        check("IT can let one person ask more (1 to 20 a day; a viewer cannot); the person page shows it",
              bad == [400] * 4 and stv == 403 and st == 200 and sixth == "ok"
              and pd.get("admin_today", {}).get("limit") == 6 and pd["admin_today"]["used"] == 6
              and pd["admin_today"]["standard"] is False, f"{bad} {stv} {st} {sixth} {pd.get('admin_today')}")
        st, _, _ = owner.call("POST", f"/api/admin/people/{pid}/admin-limit", {"per_day": None})
        seventh = ask_admin(lim)
        ev = q("SELECT summary FROM events WHERE person_id=? AND type='PERSON_CHANGED' ORDER BY seq DESC LIMIT 2", pid)
        check("Back to the standard 5 a day; both changes are in the activity log",
              st == 200 and seventh == "daily_limit" and len(ev) == 2 and "standard 5" in ev[0]["summary"])

        for _ in range(12):
            last = H("cancel", {"request_id": 999999999})
        check("At most 10 requests to IT in 5 minutes per person", last.get("code") == "slow_down")

        # the server cannot be reached, or the laptop is not registered
        api._store = (0.0, api._store[1])
        agent.client = Client("http://127.0.0.1:9", did, key, timeout=3)
        r1 = H("store")
        r2 = H("requests", {}, dict(other, sid=other["sid"] + "1"))      # nothing kept for this person yet
        agent.client = None
        r3 = AppApi(agent, work).handle({"op": "store"}, me)
        check("Server away: the last store list is shown; requests say so in plain words; not registered is said too",
              r1.get("ok") and r1.get("offline") is True and r1.get("apps") and r2.get("code") == "offline"
              and "can't be reached" in r2.get("error", "") and r3.get("code") == "not_registered")
        agent.client = client

        # ------------------------------------------------------------ hidden: changes Windows makes by itself
        own = "Windows' own tips and suggestions (SoftLanding)"
        sl = f"\\SoftLanding\\S-1-12-1-6\\SoftLandingTriggerTask-{tag}"
        evs = [changes.event("CHANGE_TASK", f"New scheduled task: {sl}",
                             {"action": "added", "task": sl, "runs": "SoftLandingTask.exe", "windows_own": own}),
               changes.event("CHANGE_TASK", f"New scheduled task: {sl}-plain",
                             {"action": "added", "task": sl + "-plain", "runs": "cmd.exe /c x"}),
               changes.event("CHANGE_TASK", f"New scheduled task: \\ST6Evil{tag}",
                             {"action": "added", "task": f"\\ST6Evil{tag}", "runs": "cmd.exe", "windows_own": own}),
               changes.event("CHANGE_TASK", f"New scheduled task: \\ST6Sneaky{tag}",
                             {"action": "added", "task": f"\\ST6Sneaky{tag}", "runs": "cmd.exe", "hidden": "x"})]
        def hidden_wakes(ev):
            """Post one hidden event: was the panel woken in the next 2 seconds, and was anything else (not hidden)
            written to the log meanwhile (the server's own background work), which would wake it anyway?"""
            seq0 = q("SELECT COALESCE(MAX(seq), 0) AS n FROM events")[0]["n"]
            _s, _, lv = owner.call("GET", "/api/admin/live?since=0&epoch=")
            client.post("/api/agent/events", {"events": [ev]})
            t, out = timed(lambda: owner.call("GET", f"/api/admin/live?since={lv.get('version', 0)}&epoch={lv.get('epoch', '')}"))
            t.join(2.0)
            others = q("SELECT COUNT(*) AS n FROM events WHERE seq > ? AND json_extract(details,'$.hidden') IS NULL",
                       seq0)[0]["n"]
            return "answer" in out, others

        woke, others = hidden_wakes(evs[0])
        tries = 1
        while woke and others and tries < 5:     # something else woke the panel: try again with another hidden event
            again = f"\\SoftLanding\\S-1-12-1-6\\SoftLandingTriggerTask-again{tries}-{secrets.token_hex(3)}"
            woke, others = hidden_wakes(changes.event("CHANGE_TASK", f"New scheduled task: {again}",
                                                      {"action": "added", "task": again, "runs": "SoftLandingTask.exe",
                                                       "windows_own": own}))
            tries += 1
        client.post("/api/agent/events", {"events": evs[1:]})
        rows = {r["summary"]: r for r in q("SELECT summary, severity, details FROM events WHERE device_id=? AND "
                                           "type='CHANGE_TASK' AND summary LIKE ?", did, f"%{tag}%")}
        hid = {k: json.loads(v["details"]).get("hidden") for k, v in rows.items()}
        check("A Windows' own change is kept in the log but marked hidden; the panel is not woken for it",
              hid.get(evs[0]["summary"]) == own and rows[evs[0]["summary"]]["severity"] == "info" and not woke,
              f"tries {tries}" if tries > 1 else "")
        check("Only checked Windows tasks are hidden: same folder without the check, another folder, or a laptop "
              "saying hidden itself are all shown", not hid.get(evs[1]["summary"]) and not hid.get(evs[2]["summary"])
              and not hid.get(evs[3]["summary"]), hid)
        _s, _, d1 = owner.call("GET", f"/api/admin/devices/{did}/events?limit=50")
        _s, _, d2 = owner.call("GET", f"/api/admin/devices/{did}/events?limit=50&hidden=1")
        _s, _, a1 = owner.call("GET", f"/api/admin/events?device={did}&q={tag}&limit=50")
        _s, _, a2 = owner.call("GET", f"/api/admin/events?device={did}&q={tag}&limit=50&hidden=1")
        dpid = q("SELECT person_id FROM devices WHERE id=?", did)[0]["person_id"]
        _s, _, p1 = owner.call("GET", f"/api/admin/people/{dpid}/events?limit=50")
        s1 = [e["summary"] for e in d1.get("events", [])]
        s2 = {e["summary"]: e for e in d2.get("events", [])}
        check("Activity lists leave hidden entries out and say how many; \"Show hidden\" brings them back, marked",
              evs[0]["summary"] not in s1 and evs[1]["summary"] in s1 and d1.get("hidden_count", 0) >= 1
              and s2.get(evs[0]["summary"], {}).get("hidden") == own and a1.get("hidden_count") == tries
              and len(a2.get("events", [])) == len(a1.get("events", [])) + tries and p1.get("hidden_count", 0) >= 1
              and evs[0]["summary"] not in [e["summary"] for e in p1.get("events", [])],
              f"laptop: {d1.get('hidden_count')} hidden; activity: {a1.get('hidden_count')}")
        import urllib.request
        csv_text = owner.opener.open(urllib.request.Request(
            owner.base + f"/api/admin/events.csv?device={did}&q={tag}&hidden=1",
            headers={"Cookie": f"io_session={owner.cookie}"}), timeout=30).read().decode("utf-8-sig")
        check("The CSV has a Hidden column", isinstance(csv_text, str) and "Hidden" in csv_text.splitlines()[0]
              and own in csv_text)
        # ------------------------------------------------------------ self-test alerts
        before_out = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        count0 = people.summary(db)["alerts"]["count"]
        _s, _, l0 = owner.call("GET", "/api/admin/live?since=0&epoch=")
        t, out = timed(lambda: owner.call("GET", f"/api/admin/live?since={l0.get('version', 0)}&epoch={l0.get('epoch', '')}"))
        time.sleep(0.4)
        client.post("/api/agent/events", {"events": [changes.event(
            "PROGRAM_BLOCKED", "Stopped systemreset.exe (self-test 6, outside a test window)", {"self_test": True})]})
        t.join(30)
        live_ans = out.get("answer")
        live_ans = live_ans[2] if isinstance(live_ans, tuple) else {}
        check("Live: the panel hears about a new alert within a second (its open request is answered)",
              live_ans.get("changed") is True and out.get("seconds", 99) < 2.5, f"{out.get('seconds', 0):.2f} s")
        e = q("SELECT seq, details FROM events WHERE device_id=? AND type='PROGRAM_BLOCKED' ORDER BY seq DESC LIMIT 1", did)
        out1 = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        check("A laptop cannot mark its own alerts as self-test", e and "self_test" not in json.loads(e[0]["details"])
              and out1 == before_out + 1 and people.summary(db)["alerts"]["count"] == count0 + 1)
        handled = None
        for _ in range(30):
            row = q("SELECT sent_utc, last_error, tries FROM alerts_outbox WHERE event_seq=?", e[0]["seq"] if e else 0)
            if row and (row[0]["sent_utc"] or row[0]["last_error"] or row[0]["tries"]):
                handled = row[0]
                break
            time.sleep(0.1)
        check("The Teams sender takes a new alert at once (not at its next round)", handled is not None,
              (handled or {}).get("last_error") or ("sent" if handled else "not taken within 3 seconds"))
        tid = audit.selftest_begin(db, did, "Step 6 self-test A", minutes=5)
        client.post("/api/agent/events", {"events": [changes.event(
            "PROGRAM_BLOCKED", "Stopped systemreset.exe (self-test 6, inside the test window)", {"stopped": True})]})
        e = q("SELECT details FROM events WHERE device_id=? AND type='PROGRAM_BLOCKED' ORDER BY seq DESC LIMIT 1", did)
        out2 = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        st, _, js = owner.call("GET", f"/api/admin/events?category=alerts&device={did}")
        listed = [x for x in (js.get("events") or []) if (x.get("details") or {}).get("self_test")]
        check("During a self-test its red alert is marked, still listed, not counted and not sent to Teams",
              e and json.loads(e[0]["details"]).get("self_test") is True and out2 == out1
              and people.summary(db)["alerts"]["count"] == count0 + 1 and listed)
        audit.selftest_end(db, tid, grace_seconds=0)
        time.sleep(1.1)
        client.post("/api/agent/events", {"events": [changes.event(
            "PROGRAM_BLOCKED", "Stopped systemreset.exe (self-test 6, after the test window)", {"stopped": True})]})
        e = q("SELECT details FROM events WHERE device_id=? AND type='PROGRAM_BLOCKED' ORDER BY seq DESC LIMIT 1", did)
        check("After the self-test, alerts are real again", e and "self_test" not in json.loads(e[0]["details"])
              and q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"] == out2 + 1)

        # ------------------------------------------------------------ reminders next to the clock
        now = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)

        def iso(d):
            return d.strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [{"id": 1, "kind": "app", "app_name": "Old app", "status": "done", "ok": True},
                {"id": 2, "kind": "app", "app_name": "SSMS", "status": "waiting", "ok": None}]
        n0, m = notices.compare({}, {"admin": None}, rows, now)
        rows[1]["status"] = "approved"
        n1, m = notices.compare(m, {"admin": None}, rows, now)
        rows[1].update(status="done", ok=True)
        rows.append({"id": 3, "kind": "app", "app_name": "7-Zip", "status": "done", "ok": False})
        n2, m = notices.compare(m, None, rows, now)
        st_on = {"admin": {"running": True, "started_utc": iso(now), "ends_utc": iso(now + timedelta(minutes=30))}}
        n3, m = notices.compare(m, st_on, None, now)
        n4, m = notices.compare(m, st_on, None, now + timedelta(minutes=26))
        n5, m = notices.compare(m, st_on, None, now + timedelta(minutes=27))
        n6, m = notices.compare(m, {"admin": None}, None, now + timedelta(minutes=31))
        titles = [[x["title"] for x in n] for n in (n0, n1, n2, n3, n4, n5, n6)]
        check("Reminders: nothing old at first; approved, installed, not installed; admin time starts, 5 minutes "
              "left (once), ended", titles == [[], ["IT approved SSMS"], ["SSMS is installed", "7-Zip could not be installed"],
                                               [titles[3][0]] if titles[3] and titles[3][0].startswith("You have admin rights until")
                                               else ["?"], ["Admin time ends in 4 minutes"], [], ["Admin time has ended"]],
              json.dumps(titles))

        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{js.get('checked')} events")
    except Exception as exc:  # noqa: BLE001 - an unexpected stop is a failed check, with the reason
        check("The self-test ran to the end", False, f"{type(exc).__name__}: {exc}"[:300])
    finally:
        with db.tx() as c:
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    check("Temporary accounts removed", True)
    return finish(db, "Step 6 self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    import pywintypes
    import win32con
    import win32file
    import win32gui
    import win32pipe
    import win32security
    import winerror
    from iostore_agent.local import AgentFiles
    from iostore_agent.pipe import MAX_INSTANCES
    from iostore_app import VERSION as APP_VERSION
    from iostore_app import pipeclient, winbits

    cfg = load(args.data)
    db = Database(cfg)
    files = AgentFiles(args.agent_data)
    check("Agent is registered", files.registered())
    check("Server, agent and app are the same version", APP_VERSION == VERSION, f"{VERSION} / app {APP_VERSION}")

    def ask(op, data=None, timeout=45):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    r = {}
    for _ in range(15):                     # the agent may still be starting
        r = ask("hello", timeout=10)
        if r.get("ok"):
            break
        time.sleep(2)
    me = os.environ.get("USERNAME", "").lower()
    check("The app reaches the agent over the local pipe, and the agent is a trusted program",
          r.get("ok") is True, r.get("error") or f"agent {r.get('agent_version')}, laptop {r.get('laptop')}")
    if not r.get("ok"):
        return finish(db, "Step 6 self-test B (this PC)")
    acct = str(r["user"].get("account") or "")
    check("The agent sees who is asking from Windows itself (you)", acct.lower().split("\\")[-1] == me, acct)
    check("Your account is a work account (has a work email)", r["user"].get("work_account") is True,
          r["user"].get("upn") or "no work email found")
    check("The agent answering is this version", r.get("agent_version") == VERSION, r.get("agent_version"))

    # the pipe's permissions, read from Windows
    h = win32file.CreateFile(pipeclient.PIPE_NAME, win32con.GENERIC_READ | 0x0002, 0, None, win32con.OPEN_EXISTING, 0, None)
    try:
        sd = win32security.GetSecurityInfo(h, win32security.SE_KERNEL_OBJECT, win32security.DACL_SECURITY_INFORMATION)
        dacl = sd.GetSecurityDescriptorDacl()
        aces = []
        for i in range(dacl.GetAceCount()):
            (atype, _flags), mask, sid = dacl.GetAce(i)
            aces.append((atype, mask, win32security.ConvertSidToStringSid(sid)))
    finally:
        h.Close()
    denied_net = any(t == win32security.ACCESS_DENIED_ACE_TYPE and s == "S-1-5-2" for t, _m, s in aces)
    people_rights = [m for t, m, s in aces if t == win32security.ACCESS_ALLOWED_ACE_TYPE
                     and s in ("S-1-5-4", "S-1-1-0", "S-1-5-11", "S-1-5-32-545")]
    check("Pipe permissions: other computers refused; people may not make pipe instances or change permissions",
          denied_net and people_rights and all(not (m & 0x0004) and not (m & 0x00040000) and not (m & 0x00080000)
                                               for m in people_rights),
          ", ".join(f"{'deny' if t else 'allow'} {s} 0x{m:x}" for t, m, s in aces))
    try:
        fake = win32pipe.CreateNamedPipe(pipeclient.PIPE_NAME, win32pipe.PIPE_ACCESS_DUPLEX | 0x00080000,   # first instance
                                         win32pipe.PIPE_TYPE_BYTE, MAX_INSTANCES, 4096, 4096, 0, None)
        fake.Close()
        squat = False
    except pywintypes.error as exc:
        squat = exc.winerror == winerror.ERROR_ACCESS_DENIED
    check("Another program cannot take the pipe's name while the agent runs", squat)

    s = ask("status")
    check("status: admin time, program rules", s.get("ok") and "admin" in s and s.get("rules", {}).get("watch_after_minutes"),
          "no admin time running" if s.get("ok") and not s.get("admin") else str(s.get("admin")))
    st = ask("store")
    real = store.catalog_for_agent(db)
    check("store: the same apps as the IO Store in your panel", st.get("ok") and len(st.get("apps", [])) == len(real),
          f"{len(st.get('apps', []))} app(s)")
    with_icon = [a for a in st.get("apps", []) if a.get("icon_sha256")]
    if with_icon:
        ic = ask("icon", {"sha256": with_icon[0]["icon_sha256"]})
        raw = base64.b64decode(ic.get("b64", "")) if ic.get("ok") else b""
        check("icon: downloaded by the agent and checked against its fingerprint",
              hashlib.sha256(raw).hexdigest() == with_icon[0]["icon_sha256"], with_icon[0]["name"])
    else:
        print("WARN  No app in your store has an icon, so the icon download was not checked.")
    # uninstall: how the agent would uninstall what is installed here (this test uninstalls nothing)
    from iostore_agent import winact, winsys
    plans = {"msi": 0, "exe": 0, "none": 0}
    for a in winsys.machine_apps():
        info = winsys.uninstall_info(a["key"])
        if info:
            plans[winact.uninstall_command(info)["kind"]] += 1
    check("Uninstall: the agent reads how Windows uninstalls the apps on this laptop (nothing is uninstalled here)",
          plans["msi"] + plans["exe"] > 0, f"{plans['msi']} with msiexec, {plans['exe']} with their own silent "
          f"uninstaller, {plans['none']} with no silent way (those need an uninstall command from IT)")
    # Windows' own tips tasks (\SoftLanding\...): found as Windows' own, so they are hidden in the activity log
    soft = [t for t in winsys.scheduled_tasks() if t.lower().startswith("\\softlanding\\")]
    if soft:
        info = winsys.task_details(soft[0])
        why = ""
        if not info.get("windows_own"):          # what was not right, for each program the task starts
            notes = []
            for prog in info.get("programs") or [""]:
                if not prog:
                    notes.append("program not found")
                    continue
                folder = os.path.dirname(prog)
                notes.append(f"{prog}: exists={os.path.isfile(prog)}, file changeable by others="
                             f"{winact.writable_by_others(prog)}, folder changeable by others="
                             f"{winact.writable_by_others(folder)}")
            why = " | " + "; ".join(notes)
        check("Windows' own tips tasks (SoftLanding) are recognized, so the activity log hides them",
              bool(info.get("windows_own")), f"{len(soft)} task(s); it runs: {info.get('runs')}{why}")
    else:
        check("Windows' own tips tasks (SoftLanding): none on this PC right now, nothing to check", True)
    sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    mine = tempfile.mkdtemp(prefix="iostore-st6b-")
    try:
        safe = (not winact.writable_by_others(os.path.join(sysdir, "msiexec.exe"))
                and not winact.writable_by_others(sysdir))
        unsafe = winact.writable_by_others(mine)
    finally:
        os.rmdir(mine)
    check("Uninstall: a program that people without admin rights can change is never run as SYSTEM",
          safe and unsafe, "System32: safe; a folder in your own temp folder: refused")
    # hidden entries: Windows' own SoftLanding tasks are recognised by the program they start, not by the name
    sl = [t for t in winsys.scheduled_tasks() if t.lower().startswith("\\softlanding\\")]
    infos = {t: winsys.task_details(t) for t in sl}
    not_own = [f"{t} runs {i.get('runs') or 'nothing readable'}" for t, i in infos.items() if not i.get("windows_own")]
    test_task = f"\\SoftLanding\\IOStoreSelfTest-{secrets.token_hex(3)}"
    made = subprocess.run(["schtasks", "/create", "/tn", test_task, "/tr", "cmd.exe /c exit 0", "/sc", "once",
                           "/st", "23:59", "/f"], capture_output=True, text=True)
    try:
        fake = winsys.task_details(test_task) if made.returncode == 0 else {"windows_own": "?"}
    finally:
        subprocess.run(["schtasks", "/delete", "/tn", test_task, "/f"], capture_output=True, text=True)
    check("Windows' own tasks: the real SoftLanding tasks are recognised; a test task in the same folder is not",
          made.returncode == 0 and not fake.get("windows_own") and not not_own,
          (f"{len(sl) - len(not_own)} of {len(sl)} SoftLanding task(s) on this PC are Windows' own; "
           "the test task (cmd.exe) is shown") if not not_own else ("not recognised: " + "; ".join(not_own[:2]))[:400])
    t0 = time.monotonic()
    w1 = ask("wait", {"since": -1}, timeout=10)
    w2 = ask("wait", {"since": w1.get("version")}, timeout=40) if w1.get("ok") else {}
    check("The app's open question to the agent waits, and is answered after about 25 seconds when nothing changed",
          w1.get("ok") and w2.get("ok") and (w2.get("changed") is False or w2.get("version") != w1.get("version")),
          f"{time.monotonic() - t0:.0f} s")
    rq = ask("requests", {"fresh": True})
    check("requests: your requests on this laptop", rq.get("ok"), f"{len(rq.get('rows', []))} in the last 30 days"
          if rq.get("ok") else rq.get("error"))
    sg = ask("suggest", {"name": "IO Store self-test (cancelled at once)", "reason": "Step 6 self-test B"})
    rid = (sg.get("request") or {}).get("id")
    cn = ask("cancel", {"request_id": rid}) if rid else {}
    row = q("SELECT status, user_sid FROM requests WHERE id=?", rid or 0)
    check("A suggestion goes to the server in your name and is cancelled again (Approvals shows it as cancelled)",
          sg.get("ok") and cn.get("ok") and row and row[0]["status"] == "cancelled" and row[0]["user_sid"],
          sg.get("error") or cn.get("error") or f"request {rid}")

    # the window: opens, loads the page, which asks the agent, then closes
    app_dir = Path(args.app_src)
    launcher = app_dir / "IOStore.pyw"
    try:
        out = subprocess.run([sys.executable, str(launcher), "--check"], cwd=str(app_dir), capture_output=True, text=True,
                             timeout=120)
        line = [x for x in out.stdout.splitlines() if x.startswith("CHECK ")]
        line = line[-1] if line else (out.stderr.strip().splitlines() or ["no answer"])[-1]
    except subprocess.TimeoutExpired:
        line = "the window did not close within 2 minutes"
    report = {}
    if "report=" in line:
        try:
            report = json.loads(line.split("report=", 1)[1])
        except ValueError:
            report = {}
    check("The IO Store window opens (WebView2), loads its page, and the page reaches the agent",
          "page_loaded=True" in line and report.get("agent") is True and report.get("status") is True, line[:200])
    check("The window shows the store", report.get("apps") == len(real), f"{report.get('apps')} app(s)")

    # the small icon next to the clock. Windows may have started it since the runner stopped it (at sign-in it can come
    # a few minutes late, for example right after a restart), or the IO Store app was opened: close it first
    if winbits.Single.running(winbits.TRAY_MUTEX):
        subprocess.run([sys.executable, str(launcher), "--quit"], cwd=str(app_dir), capture_output=True, timeout=60)
        for _ in range(30):
            if not winbits.Single.running(winbits.TRAY_MUTEX):
                break
            time.sleep(0.5)
    if winbits.Single.running(winbits.TRAY_MUTEX):
        check("The small icon was running and did not close when asked (IOStore.pyw --quit)", False)
    else:
        p = subprocess.Popen([winbits.pythonw(), str(launcher), "--tray"], cwd=str(app_dir))
        found = 0
        for _ in range(20):
            time.sleep(0.5)
            found = winbits.find_tray()
            if found:
                break
        check("The small icon next to the clock starts (once per person)", found and winbits.Single.running(winbits.TRAY_MUTEX))
        if found:
            win32gui.PostMessage(found, win32con.WM_CLOSE, 0, 0)
        try:
            p.wait(10)
            closed = True
        except subprocess.TimeoutExpired:
            p.kill()
            closed = False
        check("It closes cleanly (its icon is removed)", closed)

    shown = subprocess.run([sys.executable, "-m", "iostore_app.install", "show"], cwd=str(app_dir), capture_output=True,
                           text=True, timeout=60).stdout
    check("Start menu, desktop icon and start at sign-in are in place", shown.count("OK") >= 3 and "MISS" not in shown,
          " | ".join(x.strip() for x in shown.splitlines()))
    return finish(db, "Step 6 self-test B (this PC)")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    b = sub.add_parser("laptop")
    b.add_argument("--data", required=True)
    b.add_argument("--agent-data", required=True)
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
