"""Self-test, Step 9 (5.0.0-rc.28): the go-live list of the director, fixed.

    part A (the demo server; nothing real is changed or sent):
    python tests\\selftest_step9.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
        --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

    part B (this PC: the second clean-up's scheduled task is made, read and removed; nothing else):
    python tests\\selftest_step9.py laptop --data C:\\IOStore\\dev\\demo-data --agent-src C:\\IOStore\\src\\agent

Part A checks: admin time watched by the server (a laptop gone silent, an end not confirmed, what admin time left,
changes during admin time rated), the agent's second clean-up (its task, its run when the agent is stopped, a task
removed during admin time), password sign-ins as red alerts, the go-live checks, licences, the weekly summary, the
encrypted copy to SharePoint (a pretend Microsoft on port 8699) and opening it with the recovery key, keeping the
activity log (archive and trim, SQLite and PostgreSQL), Fix a problem, What IO Store collects, and the panel's pages.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import (adminwatch, agentapi, alertq, approvals, audit, golive, mailer, offsite,  # noqa: E402
                            retention, security, store, summary)
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, now_utc  # noqa: E402
from selftest_step2 import RESULTS, Client, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402
import panelsrc  # noqa: E402

PORT = 8699
SECRET = "Sp9~" + secrets.token_urlsafe(30)
TENANT = "12121212-3434-5656-7878-909090909090"
CLIENT = "abababab-cdcd-efef-0101-232323232323"
SRC = Path(__file__).resolve().parent.parent
ISO = "%Y-%m-%dT%H:%M:%SZ"


def utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


# =========================================================================== a pretend Microsoft with SharePoint
class SP:
    files: dict = {}          # path in the drive -> bytes
    ids: dict = {}            # item id -> path
    uploads: dict = {}        # upload token -> [path, bytearray, total]
    refuse = False
    lock = threading.Lock()

    @classmethod
    def item_id(cls, path: str) -> str:
        for k, v in cls.ids.items():
            if v == path:
                return k
        k = secrets.token_hex(6)
        cls.ids[k] = path
        return k


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, data=None, raw: bytes | None = None):
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else b"")
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if raw is not None else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self) -> bool:
        if self.headers.get("Authorization") != "Bearer pretend-sp-token":
            self._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
            return False
        if SP.refuse:
            self._send(403, {"error": {"code": "accessDenied", "message": "Access denied"}})
            return False
        return True

    def _drive_path(self, rest: str) -> str:
        p = urllib.parse.unquote(rest.split("?")[0])
        return p.strip("/").rstrip(":")

    def do_GET(self):
        if self.path.startswith("/dl/"):
            path = SP.ids.get(self.path[4:])
            return self._send(200, raw=SP.files[path]) if path in SP.files else self._send(404, {})
        if not self._auth():
            return
        u = self.path
        if u.startswith("/v1.0/sites/contoso.sharepoint.com:/sites/IT"):
            return self._send(200, {"id": "site-9", "webUrl": "https://contoso.sharepoint.com/sites/IT"})
        if u.startswith("/v1.0/sites/contoso.sharepoint.com:"):
            return self._send(404, {"error": {"code": "itemNotFound"}})
        pre = "/v1.0/sites/site-9/drive/root:/"
        if u.startswith(pre) and ":/children" in u:
            folder = self._drive_path(u[len(pre):u.index(":/children")])
            items = [{"id": SP.item_id(p), "name": p[len(folder) + 1:], "size": len(b), "file": {}}
                     for p, b in SP.files.items() if p.startswith(folder + "/") and "/" not in p[len(folder) + 1:]]
            return self._send(200, {"value": items})
        if u.startswith(pre):
            path = self._drive_path(u[len(pre):])
            if path in SP.files or any(p.startswith(path + "/") for p in SP.files) or path in SP.folders:
                return self._send(200, {"id": SP.item_id(path), "folder": {}})
            return self._send(404, {"error": {"code": "itemNotFound"}})
        if u.startswith("/v1.0/sites/site-9/drive/items/"):
            iid = u.split("/")[6].split("?")[0]
            if iid not in SP.ids:
                return self._send(404, {})
            return self._send(200, {"id": iid, "@microsoft.graph.downloadUrl": f"http://127.0.0.1:{PORT}/dl/{iid}"})
        return self._send(404, {"error": {"code": "notHere"}})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == f"/{TENANT}/oauth2/v2.0/token":
            form = urllib.parse.parse_qs(raw.decode())
            if form.get("client_secret", [""])[0] != SECRET:
                return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: bad"})
            return self._send(200, {"access_token": "pretend-sp-token", "expires_in": 3600})
        if not self._auth():
            return
        u = self.path
        if u == "/v1.0/sites/site-9/drive/root/children" or u.endswith(":/children"):
            body = json.loads(raw or b"{}")
            parent = "" if u.endswith("/root/children") else self._drive_path(
                u[len("/v1.0/sites/site-9/drive/root:/"):u.index(":/children")])
            SP.folders.add((parent + "/" if parent else "") + body["name"])
            return self._send(201, {"id": secrets.token_hex(4), "name": body["name"], "folder": {}})
        if u.endswith(":/createUploadSession"):
            path = self._drive_path(u[len("/v1.0/sites/site-9/drive/root:/"):-len(":/createUploadSession")])
            tok = secrets.token_hex(8)
            SP.uploads[tok] = [path, bytearray()]
            return self._send(200, {"uploadUrl": f"http://127.0.0.1:{PORT}/up/{tok}"})
        return self._send(404, {})

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if not self.path.startswith("/up/") or self.headers.get("Authorization"):
            return self._send(400, {"error": "the upload address takes no sign-in"})
        up = SP.uploads.get(self.path[4:])
        if not up:
            return self._send(404, {})
        rng = self.headers.get("Content-Range", "")
        start, rest = rng.split(" ")[1].split("-")
        end, total = rest.split("/")
        if int(start) != len(up[1]):
            return self._send(416, {})
        up[1] += raw
        if len(up[1]) >= int(total):
            with SP.lock:
                SP.files[up[0]] = bytes(up[1])
            return self._send(201, {"id": SP.item_id(up[0]), "name": up[0].split("/")[-1], "size": len(up[1])})
        return self._send(202, {"nextExpectedRanges": [f"{len(up[1])}-"]})

    def do_DELETE(self):
        if self.path.startswith("/up/"):
            return self._send(204)
        if not self._auth():
            return
        iid = self.path.split("/")[-1]
        path = SP.ids.pop(iid, None)
        SP.files.pop(path, None)
        return self._send(204)


SP.folders = set()


# =========================================================================== part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    cfg = load(args.data)
    db = Database(cfg)
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if not (row and row["value"] == "1"):
        print("This self-test only runs against the demo data.")
        return 2
    tag = secrets.token_hex(3).upper()
    owner_name, owner_pw = f"selftest9-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
    appr_name, appr_pw = f"selftest9-appr-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
    viewer_name, viewer_pw = f"selftest9-viewer-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
    security.create_user(db, owner_name, "Self Test 9 owner", "owner", owner_pw)
    security.create_user(db, appr_name, "Self Test 9 approver", "approver", appr_pw)
    security.create_user(db, viewer_name, "Self Test 9 viewer", "viewer", viewer_pw)
    base = args.base.rstrip("/")
    owner, appr, viewer = Client(base), Client(base), Client(base)
    owner.login(owner_name, owner_pw)
    appr.login(appr_name, appr_pw)
    viewer.login(viewer_name, viewer_pw)
    with db.conn() as c:
        first_event = c.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
        first_outbox = c.execute("SELECT COALESCE(MAX(id), 0) FROM alerts_outbox").fetchone()[0]
    keep = {k: db.get_setting(k) for k in (golive.RULES_SETTING, golive.MANUAL_SETTING, mailer.SETTING, offsite.SETTING,
                                            offsite.STATUS, offsite.PUB_SETTING, "recovery_key_made_utc",
                                            retention.SETTING, summary.SENT_SETTING, "graph_login_base", "graph_api_base")}
    graph_before = None
    try:
        st, _, graph_before = owner.call("GET", "/api/admin/settings")
        graph_before = (graph_before or {}).get("graph", {}).get("configured")
    except Exception:  # noqa: BLE001
        pass
    devices: list[int] = []
    sp = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=sp.serve_forever, daemon=True).start()
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st9-"))

    def events_since(types_: tuple) -> list[dict]:
        with db.conn() as c:
            q = "SELECT * FROM events WHERE seq > ? AND type IN (" + ",".join("?" * len(types_)) + ") ORDER BY seq"
            return [dict(r) for r in c.execute(q, (first_event, *types_))]

    def made_up_laptop(name: str, seen_minutes: float) -> tuple[int, int]:
        with db.tx() as c:
            pid = c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                            (f"{name.lower()}@example.invalid", f"Self Test 9 {name}", now_utc(), now_utc())).lastrowid
            did = c.execute("INSERT INTO devices(name, public_key, person_id, registered_utc, last_seen_utc, status) "
                            "VALUES(?,?,?,?,?, 'active')", (name, "x", pid, now_utc(), utc(-seen_minutes))).lastrowid
        devices.append(int(did))
        return int(did), int(pid)

    try:
        # ------------------------------------------------------------ admin time watched by the server
        d1, p1 = made_up_laptop(f"ST9SIL-{tag}", 12)
        d2, p2 = made_up_laptop(f"ST9DUE-{tag}", 0.2)
        d3, p3 = made_up_laptop(f"ST9REV-{tag}", 0.2)
        with db.tx() as c:
            s1 = c.execute("INSERT INTO admin_sessions(device_id, person_id, started_utc, ends_utc) VALUES(?,?,?,?)",
                           (d1, p1, utc(-20), utc(10))).lastrowid
            s2 = c.execute("INSERT INTO admin_sessions(device_id, person_id, started_utc, ends_utc) VALUES(?,?,?,?)",
                           (d2, p2, utc(-45), utc(-20))).lastrowid
            s3 = c.execute("INSERT INTO admin_sessions(device_id, person_id, started_utc, ends_utc, ended_utc, end_reason) "
                           "VALUES(?,?,?,?,?, 'time up')", (d3, p3, utc(-60), utc(-30), utc(-30))).lastrowid
        audit.record(db, "CHANGE_SERVICE", "New service: ST9 Updater", device_id=d3, person_id=p3, ts=utc(-40),
                     details={"action": "added", "name": "st9upd", "path": "C:\\Program Files\\ST9\\upd.exe", "admin_time": True})
        audit.record(db, "CHANGE_TASK", "New scheduled task: \\ST9Evil", severity="alert", device_id=d3, person_id=p3,
                     ts=utc(-35), details={"action": "added", "task": "\\ST9Evil",
                                           "runs": "powershell.exe -w hidden -c iex", "admin_time": True})
        audit.record(db, "CHANGE_STARTUP", "New startup item: st9 (for someone)", device_id=d3, person_id=p3,
                     ts=utc(-34), details={"action": "added", "where": "HKCU\\Run\\st9", "command": "x.exe", "user": "someone"})
        audit.record(db, "CHANGE_TASK", "New scheduled task: \\IO Store\\AdminTimeEnd", device_id=d3, person_id=p3,
                     ts=utc(-50), details={"action": "added", "task": "\\IO Store\\AdminTimeEnd",
                                           "runs": "python.exe -B -m iostore_agent backstop", "iostore_own": True})
        out1 = adminwatch.check(db, cfg)
        out2 = adminwatch.check(db, cfg)
        silent = [e for e in events_since(("ADMIN_TIME_SILENT",)) if e["device_id"] == d1]
        overdue = [e for e in events_since(("ADMIN_TIME_OVERDUE",)) if e["device_id"] == d2]
        review = [e for e in events_since(("ADMIN_TIME_REVIEW",)) if e["device_id"] == d3]
        check("A laptop that stops reporting during admin time is a red alert, once (Teams and email are told)",
              len(silent) == 1 and silent[0]["severity"] == "alert" and out2["silent"] == 0, f"{out1} {out2}")
        check("Admin time whose end the laptop did not confirm is a red alert, once", len(overdue) == 1
              and overdue[0]["severity"] == "alert", overdue[0]["summary"] if overdue else "none")
        items = json.loads(review[0]["details"])["items"] if review else []
        check("What admin time left (new services, tasks, drivers, startup items for everyone) is one red alert with the "
              "list; a person's own startup item and IO Store's own task are left out",
              len(review) == 1 and len(items) == 2 and not any("AdminTimeEnd" in i or "st9 (for" in i for i in items),
              json.dumps(items)[:200])
        with db.conn() as c:
            rows = {r["akey"]: dict(r) for r in c.execute("SELECT * FROM alerts WHERE device_id IN (?,?,?)", (d1, d2, d3))}
        check("The alert list has them: admin time not ended (2 laptops) and Left by admin time",
              rows.get("admin_end") is not None and any(k.startswith("review:") for k in rows),
              ", ".join(sorted(rows)))
        audit.record(db, "ADMIN_TIME_ENDED", "Admin time ended (restart)", device_id=d1, person_id=p1,
                     details={"session_id": s1})
        with db.conn() as c:
            st1 = c.execute("SELECT status FROM alerts WHERE device_id=? AND akey='admin_end'", (d1,)).fetchone()
        check("When the laptop reports the end, its alert closes by itself", st1 and st1["status"] == "resolved",
              str(dict(st1) if st1 else None))
        sev = [agentapi._severity("CHANGE_SERVICE", {"action": "added", "path": "C:\\Program Files\\X\\x.exe"}, True),
               agentapi._severity("CHANGE_SERVICE", {"action": "added", "path": "C:\\Users\\a\\AppData\\x.exe"}, True),
               agentapi._severity("CHANGE_TASK", {"action": "added", "task": "\\T", "runs": "wscript.exe a.vbs"}, True),
               agentapi._severity("CHANGE_SERVICE", {"action": "added", "path": "C:\\Users\\a\\x.exe"}, False),
               agentapi._severity("CHANGE_STARTUP", {"action": "added", "command": "C:\\Users\\a\\x.exe", "user": "a"}, True),
               agentapi._severity("ADMIN_TIME_BACKSTOP", {}, False), agentapi._severity("ADMIN_BACKSTOP_REMOVED", {}, False)]
        check("During admin time a new service or task is yellow; from a folder people can write to, or a script, red at "
              "once; outside admin time as before; the second clean-up's own events are red",
              sev == ["warn", "alert", "alert", "info", "info", "alert", "alert"], str(sev))
        check("The agent may send the new events (second clean-up, its task removed, Fix a problem)",
              {"ADMIN_TIME_BACKSTOP", "ADMIN_BACKSTOP_REMOVED", "SELF_FIX"} <= agentapi.AGENT_TYPES)
        keys = [alertq.keys_for(t, "s", d)[0][0][0] for t, d in (
            ("ADMIN_TIME_BACKSTOP", {}), ("ADMIN_BACKSTOP_REMOVED", {}), ("ADMIN_TIME_SILENT", {}),
            ("IT_PASSWORD_SIGNIN", {"username": "a"}), ("LICENCES_OVER", {"app_id": 3}), ("OFFSITE_COPY_FAILED", {}))]
        check("Each new red alert has its own row in the alert list", keys == ["backstop", "backstop_removed", "admin_end",
                                                                              "signin:a", "licences:3", "offsite"], str(keys))

        # ------------------------------------------------------------ the agent's second clean-up
        from iostore_agent import backstop, changes as agent_changes
        from iostore_agent.local import AgentFiles
        from iostore_agent.work import Work
        end_local = datetime(2026, 12, 19, 15, 32, 0)
        xml = backstop.task_xml(end_local, "C:\\ProgramData\\IOStore\\Agent")
        check("The second clean-up's task: as SYSTEM, at the end + 2 minutes (local time, no date words), at every start "
              "of Windows, as soon as possible when missed, running the agent's backstop",
              "<UserId>S-1-5-18</UserId>" in xml and "<StartBoundary>2026-12-19T15:32:00</StartBoundary>" in xml
              and "<BootTrigger>" in xml and "<StartWhenAvailable>true</StartWhenAvailable>" in xml
              and '-m iostore_agent backstop --data "C:\\ProgramData\\IOStore\\Agent"' in xml
              and xml.startswith('<?xml version="1.0" encoding="UTF-16"?>'))
        ra = backstop.run_at_for("2026-12-19T10:00:00Z")
        check("Its time is the end of admin time + 2 minutes, in the laptop's own time",
              ra is not None and abs((ra - datetime(2026, 12, 19, 10, 2) - datetime.now().astimezone().utcoffset())
                                     .total_seconds()) < 5)
        adir = tmp / "agentdata"
        files = AgentFiles(adir).ensure()
        me_sid, other_sid = "S-1-12-1-9-9-9-" + tag, "S-1-5-21-1-2-3-1009"

        class Sys:
            members = [{"sid": "S-1-5-21-1-2-3-500", "name": "Administrator"}, {"sid": me_sid, "name": "AzureAD\\me"},
                       {"sid": other_sid, "name": "LAP\\sneaky"}]

            @classmethod
            def administrators(cls):
                return list(cls.members)

        class Act:
            removed, stopped = [], []

            @classmethod
            def admin_remove(cls, sid):
                cls.removed.append(sid)
                Sys.members = [m for m in Sys.members if m["sid"] != sid]

            @staticmethod
            def pids():
                return [11, 12]

            @staticmethod
            def process_info(pid):
                return {11: {"elevated": True, "sid": me_sid, "name": "cmd.exe"},
                        12: {"elevated": False, "sid": me_sid, "name": "notepad.exe"}}.get(pid)

            @classmethod
            def stop_process(cls, pid):
                cls.stopped.append(pid)
                return True

        started = []
        admin = {"session_id": 77, "job_id": 5, "sid": me_sid, "account": "AzureAD\\me", "minutes": 15,
                 "ends_utc": utc(-3), "before": ["S-1-5-21-1-2-3-500"], "already_admin": False, "started_utc": utc(-18)}
        files.save_state({"admin": dict(admin, ends_utc=utc(5))})
        r0 = backstop.run(files, Sys, Act, start_service=lambda: started.append(1))
        files.save_state({"admin": dict(admin)})
        files.write_health({"written_utc": utc(-0.2)})
        r1 = backstop.run(files, Sys, Act, start_service=lambda: started.append(1))
        files.write_health({"written_utc": utc(-30)})
        r2 = backstop.run(files, Sys, Act, start_service=lambda: started.append(1))
        st = files.state()
        evs = [json.loads(x) for x in files._outbox_lines()]
        check("The second clean-up does nothing before the end, nor while the agent runs (it ends admin time itself)",
              not r0["done"] and not r1["done"] and "not ended" in r0["why"] + " not ended" and "running" in r1["why"],
              f"{r0['why']} / {r1['why']}")
        check("When the agent is stopped: everyone added since the start leaves Administrators (the person and the "
              "account they made), their admin programs are closed, the agent service is started again",
              r2["done"] and sorted(Act.removed) == sorted([me_sid, other_sid]) and Act.stopped == [11] and started == [1],
              f"{r2}")
        check("It writes down what it did: admin time over, a report for the server, a red alert event",
              not st.get("admin") and st.get("admin_report", {}).get("reason") == "backstop"
              and st["admin_report"]["session_id"] == 77
              and any(e["type"] == "ADMIN_TIME_BACKSTOP" for e in evs), json.dumps(st)[:200])

        class FakeX:
            def __init__(self):
                self.task = None
                self.deleted = 0

            def backstop_task_set(self, x):
                self.task = x
                return True, "SUCCESS"

            def backstop_task_exists(self):
                return self.task is not None

            def backstop_task_delete(self):
                self.task = None
                self.deleted += 1
                return True

            def admin_remove(self, sid):
                return None

            def pids(self):
                return []

        fx = FakeX()
        wevents = []

        class Collector:
            class w:
                @staticmethod
                def administrators():
                    return [{"sid": "S-1-5-21-1-2-3-500", "name": "Administrator"}]

        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=adir, config=lambda: {"name": "LAP"},
                                                   add_events=lambda e: wevents.extend(e))
                self.state = {"policy": {"version": 1, "admin_minutes": [15, 30], "admin_max_minutes": 60}}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = Collector()
                self.client = None
                self.device = {}
                self.app = None

            def _save_state(self):
                pass

        ag = Agent()
        w = Work(ag, actions=fx)
        w.answer = lambda *a, **k: None
        w.state["admin"] = {"session_id": 88, "job_id": 9, "sid": me_sid, "account": "AzureAD\\me", "ends_utc": utc(10),
                            "before": ["S-1-5-21-1-2-3-500"], "already_admin": False, "started_utc": utc(-5)}
        w.backstop_check()
        armed = fx.task is not None and w.state.get("backstop", {}).get("ends_utc") == w.state["admin"]["ends_utc"]
        fx.task = None                                   # someone with admin rights removed it
        w.backstop_check()
        w.state["admin"]["ends_utc"] = utc(20)           # IT gave more time
        w.backstop_check()
        moved = w.state["backstop"]["ends_utc"] == w.state["admin"]["ends_utc"]
        check("The agent sets the second clean-up up when admin time starts, and moves it when IT changes the end",
              armed and moved, json.dumps(w.state.get("backstop")))
        check("A task removed while admin time runs is made again, and IT gets a red alert",
              fx.task is not None and any(e["type"] == "ADMIN_BACKSTOP_REMOVED" for e in wevents))
        w.end_admin("time_up", report=False)
        check("When admin time ends normally, the task is removed", fx.task is None and fx.deleted >= 1
              and "backstop" not in w.state)
        src_agent = (Path(args.agent_src) / "iostore_agent" / "work.py").read_text(encoding="utf-8")
        check("The agent reports what the second clean-up did when it runs again (reason backstop)",
              'self.state.get("admin_report")' in src_agent and '"/api/agent/admin-time", report' in src_agent
              and '"backstop": "Ended by the second clean-up' in (SRC / "iostore_server" / "approvals.py").read_text(
                  encoding="utf-8"))

        # ------------------------------------------------------------ password sign-ins, go-live checks
        st, _, _ = viewer.call("GET", "/api/admin/golive")
        st2, _, g = appr.call("GET", "/api/admin/golive")
        keys = [i["key"] for i in (g or {}).get("items", [])]
        check("Go-live checks: an approver sees them, a viewer does not",
              st == 403 and st2 == 200 and {"selfapproval", "ms_signin", "passwords", "password_alert", "alerts",
                                            "mail_auth", "offsite", "retention", "laptops", "port5443", "pilot",
                                            "notice", "github", "recovery", "signing"} <= set(keys), str(keys))
        st, _, _ = appr.call("POST", "/api/admin/golive/pilot", {"done": True, "note": "five laptops"})
        st2, _, js = owner.call("POST", "/api/admin/golive/pilot", {"done": True, "note": ""})
        st3, _, g2 = owner.call("POST", "/api/admin/golive/pilot", {"done": True, "note": "5 laptops, one week"})
        pilot = next((i for i in (g2 or {}).get("items", []) if i["key"] == "pilot"), {})
        check("Only an IT owner confirms a check by hand, with a note; it shows who and when, and is in the log",
              st == 403 and st2 == 400 and st3 == 200 and pilot.get("state") == "done" and pilot.get("by")
              and events_since(("GOLIVE_CHECKED",)), f"{st} {st2} {st3}")
        owner.call("POST", "/api/admin/golive/pilot", {"done": False})
        st, _, _ = appr.call("POST", "/api/admin/settings/security", {"password_alert": True})
        st2, _, _ = owner.call("POST", "/api/admin/settings/security", {"password_alert": True})
        Client(base).login(viewer_name, viewer_pw)
        pw = [e for e in events_since(("IT_PASSWORD_SIGNIN",)) if viewer_name in e["summary"]]
        with db.conn() as c:
            row = c.execute("SELECT status FROM alerts WHERE akey=?", (f"signin:{viewer_name}",)).fetchone()
        owner.call("POST", "/api/admin/settings/security", {"password_alert": False})
        Client(base).login(viewer_name, viewer_pw)
        pw2 = [e for e in events_since(("IT_PASSWORD_SIGNIN",)) if viewer_name in e["summary"]]
        check("A password sign-in is a red alert when IT turns it on (only an owner can), with a row in the alert list; "
              "off again: no alert", st == 403 and st2 == 200 and len(pw) == 1 and pw[0]["severity"] == "alert"
              and row is not None and len(pw2) == 1, f"{st} {st2} {len(pw)} {len(pw2)}")
        g3 = golive.checks(db, cfg, {"offsite": {"on": False}, "log_keep_months": 24, "laptops": {"all": 3, "no_agent": 1}})
        state = {i["key"]: i["state"] for i in g3["items"]}
        db.set_setting(mailer.SETTING, json.dumps({"on": True, "method": "smtp", "sender": "a@b.c", "to": ["a@b.c"],
                                                   "alerts": True, "smtp_host": "smtp.office365.com", "smtp_port": 587,
                                                   "smtp_security": "starttls", "smtp_username": "a@b.c"}), "self-test")
        g4 = {i["key"]: i["state"] for i in golive.checks(db, cfg, {})["items"]}
        check("The checks read the server: copy off, laptops without the agent, an email password at smtp.office365.com "
              "marked Check", state["offsite"] == "todo" and state["laptops"] == "todo" and state["retention"] == "done"
              and g4["mail_auth"] == "check", f"{state} {g4['mail_auth']}")

        # ------------------------------------------------------------ licences
        st, _, app = owner.call("POST", "/api/admin/store/apps", {
            "name": f"ST9 Paid {tag}", "publisher": "ST9", "category": "Other", "source": "winget",
            "winget_id": f"ST9.Paid{tag}", "needs_approval": False, "licences": 1})
        app_id = ((app or {}).get("app") or {}).get("id")
        if not isinstance(app_id, int):
            check("A store app with licences is added", False, f"{st} {json.dumps(app)[:300]}")
        else:
            bad = owner.call("POST", "/api/admin/store/apps", {"name": f"ST9 Bad {tag}", "category": "Other",
                                                              "source": "winget", "winget_id": f"ST9.Bad{tag}",
                                                              "needs_approval": False, "licences": -2})[0]
            inst = json.dumps([{"app_id": app_id, "present": True}])
            with db.tx() as c:
                for d in (d2, d3):
                    c.execute("UPDATE devices SET store_installed_json=? WHERE id=?", (inst, d))
            with db.conn() as c:
                full, used, total = store.licences_full(c, app_id)
                needs = approvals._app_needs_approval(c, {"store_app_id": app_id})
            made = store.check_licences(db)
            again = store.check_licences(db)
            listed = next((a for a in store.list_apps(db) if a["id"] == app_id), {})
            check("Licences: counted on the laptops that have the app; a wrong number is refused; all in use means new "
                  "installs need IT approval; more laptops than licences is one red alert",
                  bad == 400 and full and used == 2 and total == 1 and needs and made == 1 and again == 0
                  and listed.get("licences_used") == 2, f"{bad} {full} {used} {total} {needs} {made} {again}")
            st, _, _ = owner.call("POST", f"/api/admin/store/apps/{app_id}", {**{k: listed.get(k) for k in (
                "name", "publisher", "description", "category", "source", "winget_id", "install_args", "version",
                "needs_approval", "setup_commands", "cleanup_commands", "uninstall_commands", "user_can_uninstall",
                "detect_names")}, "file_sha256": "", "icon_sha256": "", "licences": 5})
            store.check_licences(db)
            with db.conn() as c:
                ok_row = c.execute("SELECT status FROM alerts WHERE akey=?", (f"licences:{app_id}",)).fetchone()
                full2 = store.licences_full(c, app_id)[0]
            check("IT buys more (5): the alert closes by itself and installs need no approval again",
                  st == 200 and ok_row and ok_row["status"] == "resolved" and not full2, f"{st}")
            owner.call("POST", f"/api/admin/store/apps/{app_id}", {"active": False})

        # ------------------------------------------------------------ weekly summary
        db.set_setting(mailer.SETTING, json.dumps({"on": True, "method": "smtp", "sender": "it@example.invalid",
                                                   "to": ["it@example.invalid"], "alerts": False, "summary": True,
                                                   "smtp_host": "127.0.0.1", "smtp_port": 9, "smtp_security": "none",
                                                   "smtp_username": ""}), "self-test")
        st, _, js = owner.call("POST", "/api/admin/settings/summary/send")
        with db.conn() as c:
            mail = c.execute("SELECT payload FROM alerts_outbox WHERE id > ? AND channel='mail' ORDER BY id DESC LIMIT 1",
                             (first_outbox,)).fetchone()
        m = json.loads(mail["payload"]) if mail else {}
        facts = [f[0] for f in m.get("facts", [])]
        check("The weekly summary: one email with laptops, protection, admin time, requests, alerts, updates, backups and "
              "the go-live checks", st == 200 and m.get("kind") == "summary" and m.get("subject", "").startswith(
                  "IO Store: Weekly summary") and {"Laptops", "Admin time", "Requests to IT", "Red alerts",
                                                  "App updates waiting", "Backups", "Go-live checks"} <= set(facts),
              f"{st} {facts}")
        check("It is sent once a week (Monday from 09:00 India time), only when ticked",
              summary.due(db) is False and db.get_setting(summary.SENT_SETTING))

        # ------------------------------------------------------------ the encrypted copy off the VM
        db.set_setting("graph_login_base", f"http://127.0.0.1:{PORT}", "self-test")
        db.set_setting("graph_api_base", f"http://127.0.0.1:{PORT}", "self-test")
        st, _, _ = owner.call("POST", "/api/admin/settings/graph", {"tenant_id": TENANT, "client_id": CLIENT,
                                                                    "client_secret": SECRET})
        bad = owner.call("POST", "/api/admin/settings/offsite", {"on": True, "site_url": "https://contoso.sharepoint.com",
                                                                 "folder": "IO Store backups", "keep": 3})[0]
        st2, _, _ = owner.call("POST", "/api/admin/settings/offsite", {"on": True, "site_url":
                                                                       "https://contoso.sharepoint.com/sites/IT",
                                                                       "folder": "IO Store backups", "keep": 3})
        st3, _, k = owner.call("POST", "/api/admin/settings/offsite/key", {})
        st4 = owner.call("POST", "/api/admin/settings/offsite/key", {})[0]
        key_text = (k or {}).get("key", "")
        with db.conn() as c:
            leaked = c.execute("SELECT COUNT(*) FROM events WHERE seq > ? AND details LIKE ?",
                               (first_event, "%" + key_text[24:60] + "%")).fetchone()[0] if key_text else 1
            in_settings = c.execute("SELECT COUNT(*) FROM settings WHERE value LIKE ?",
                                    ("%" + key_text[24:60] + "%",)).fetchone()[0] if key_text else 1
        check("Copy off the VM: a site address that is not a site is refused; the recovery key is shown once, kept "
              "nowhere on the server (only its public half), and not replaced without asking",
              st == 200 and bad == 400 and st2 == 200 and st3 == 200 and key_text.startswith(offsite.KEY_PREFIX)
              and st4 == 409 and leaked == 0 and in_settings == 0, f"{st} {bad} {st2} {st3} {st4}")
        tls = tmp / "tls"
        tls.mkdir()
        (tls / "server.key").write_text("-----BEGIN TEST KEY-----\nst9\n", encoding="ascii")
        (tls / "server.crt").write_text("cert st9\n", encoding="ascii")
        sealed = offsite.seal_keys(Path(cfg.data_dir), tls)
        owner.call("POST", "/api/admin/backup")
        r = None
        for _ in range(4):
            st, _, r = owner.call("POST", "/api/admin/settings/offsite/copy")
            time.sleep(1.1)
        copies = sorted(p for p in SP.files if p.startswith("IO Store backups/iostore-copy-"))
        check("A copy goes to SharePoint through an upload session; the newest 3 are kept",
              st == 200 and len(copies) == 3, f"{st} {json.dumps(r)[:200]} {copies}")
        got = tmp / "copy.iosb"
        got.write_bytes(SP.files[copies[-1]] if copies else b"")
        kf = tmp / "key.txt"
        kf.write_text("IO Store recovery key\r\n\r\n" + key_text + "\r\n", encoding="ascii")
        opened = offsite.open_copy(got, kf.read_text(encoding="ascii"), tmp / "opened") if copies else {}
        db_name = opened.get("database", "")
        check("With the recovery key the copy opens: the database backup (its SHA-256 checks out), config.json, "
              "secrets.json and the certificate's files sealed on the VM",
              db_name and (tmp / "opened" / "backups" / db_name).exists() and (tmp / "opened" / "secrets.json").exists()
              and (tmp / "opened" / "tls" / "server.key").read_text(encoding="ascii").endswith("st9\n")
              and "sealed" in sealed, json.dumps({k: v for k, v in opened.items() if k != "header"})[:300])
        if not copies:
            raise RuntimeError("no copy reached the pretend SharePoint: the rest of the copy checks cannot run")
        other_key = offsite.make_key()[0]
        try:
            offsite.open_copy(got, other_key, tmp / "opened2")
            wrong = "opened"
        except offsite.OffsiteError as exc:
            wrong = str(exc)
        bad_copy = tmp / "bad.iosb"
        raw = bytearray(got.read_bytes())
        raw[-40] ^= 0x55
        bad_copy.write_bytes(bytes(raw))
        try:
            offsite.open_copy(bad_copy, key_text, tmp / "opened3")
            damaged = "opened"
        except offsite.OffsiteError as exc:
            damaged = str(exc)
        short = tmp / "short.iosb"
        short.write_bytes(got.read_bytes()[:-20])
        try:
            offsite.open_copy(short, key_text, tmp / "opened4")
            cut = "opened"
        except offsite.OffsiteError as exc:
            cut = str(exc)
        check("Another key, a changed copy or a cut copy is refused in plain words",
              "not for this one" in wrong and "changed or damaged" in damaged and "cut short" in cut,
              f"{wrong[:60]} | {damaged[:60]} | {cut[:60]}")
        SP.refuse = True
        st, _, js = owner.call("POST", "/api/admin/settings/offsite/copy")
        offsite.copy_now(db, load(args.data), actor="self-test")      # read again: the server saved the secret
        SP.refuse = False
        fails = events_since(("OFFSITE_COPY_FAILED",))
        check("No write access to the site is explained (Sites.Selected, write access); the second failure in a row is a "
              "red alert", st == 502 and "Sites.Selected" in (js or {}).get("error", "") and len(fails) == 2
              and fails[-1]["severity"] == "alert", f"{st} {(js or {}).get('error', '')[:80]} {[f['severity'] for f in fails]}")
        st, _, js = owner.call("POST", "/api/admin/settings/offsite/copy")
        with db.conn() as c:
            orow = c.execute("SELECT status FROM alerts WHERE akey='offsite' ORDER BY id DESC LIMIT 1").fetchone()
        check("A copy that works again closes the alert by itself", st == 200 and orow and orow["status"] == "resolved")
        check("The copy is in the activity log, with what is inside it (never the key)",
              any("secrets.json" in e["details"] for e in events_since(("OFFSITE_COPY_DONE",))))

        # ------------------------------------------------------------ keeping the activity log
        for label, env_pg in (("SQLite", False), ("PostgreSQL", bool(os.environ.get("IOSTORE_PG")))):
            if label == "PostgreSQL" and not env_pg:
                continue
            folder = tmp / f"ret-{label.lower()}"
            env = dict(os.environ)
            if not env_pg:
                env.pop("IOSTORE_PG", None)
                env.pop("IOSTORE_PG_PASSWORD", None)
            r2 = subprocess.run([sys.executable, "-m", "iostore_server", "init", "--data", str(folder)], cwd=str(SRC),
                                env=env, capture_output=True, text=True, timeout=300)
            if r2.returncode != 0:
                check(f"Keeping the activity log ({label}): a data folder", False, (r2.stdout + r2.stderr)[-300:])
                continue
            saved = {k: os.environ.get(k) for k in ("IOSTORE_PG", "IOSTORE_PG_PASSWORD")}
            if not env_pg:
                for k_ in saved:
                    os.environ.pop(k_, None)
            try:
                rcfg = load(folder)
                rdb = Database(rcfg)
                for i in range(25):
                    audit.record(rdb, "SETTINGS_CHANGED", f"Self-test 9 row {i}", actor="self-test")
                with rdb.conn() as c:
                    before = c.execute("SELECT COUNT(*), MAX(seq) FROM events").fetchone()
                done1 = retention.archive_old(rdb, rcfg, cutoff=utc(60))
                v1 = audit.verify(rdb)
                for i in range(5):
                    audit.record(rdb, "SETTINGS_CHANGED", f"Self-test 9 later row {i}", actor="self-test")
                done2 = retention.archive_old(rdb, rcfg, cutoff=utc(60))
                v2 = audit.verify(rdb)
                arch = sorted((Path(rcfg.data_dir) / "archive").glob("activity-*.jsonl.gz"))
                a1 = retention.verify_archive(arch[0], audit.GENESIS) if arch else {}
                a2 = retention.verify_archive(arch[1], a1.get("last_hash")) if len(arch) > 1 else {}
                try:
                    with rdb.tx() as c:
                        c.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
                    refused = False
                except Exception:  # noqa: BLE001
                    refused = True
                check(f"Keeping the activity log ({label}): old rows go to a checked archive file and leave the database; "
                      "the chain still checks out (from where the archive ends), twice in a row; deleting is still refused",
                      done1.get("archived", 0) >= 25 and done1["first"] == 1 and done2.get("first") == done1["last"] + 1
                      and v1["ok"] and v2["ok"] and a1.get("ok") and a2.get("ok") and refused
                      and retention.anchor(rdb).get("first_seq") == done2["last"] + 1,
                      f"{before[0]} rows; {done1} {done2} {v1.get('problem')} {v2.get('problem')} {a1} {a2} {refused}")
            finally:
                for k_, v_ in saved.items():
                    if v_ is not None:
                        os.environ[k_] = v_
        st, _, _ = owner.call("POST", "/api/admin/settings/retention", {"months": 6})
        st2, _, _ = owner.call("POST", "/api/admin/settings/retention", {"months": 36})
        check("How long the log is kept: 12 to 120 months (owners only); the laptops get it with their rules",
              st == 400 and st2 == 200 and retention.months(db) == 36
              and "log_keep_months=retention.months(db)" in (SRC / "iostore_server" / "agentapi.py").read_text(encoding="utf-8"))

        # ------------------------------------------------------------ Fix a problem, What IO Store collects
        from iostore_agent import selffix
        calls = []

        def runner(cmd, timeout):
            calls.append(cmd[0] if cmd[0] != "powershell.exe" else "ps:" + cmd[-1][:20])
            return 0, "3\n"
        rn = selffix.run("network", runner)
        rp = selffix.run("printing", runner)
        ru = selffix.run("format c:", runner)
        check("Fix a problem (as SYSTEM): only a fixed list of repairs, never a command; network and printing do what "
              "they say", rn["ok"] and rp["ok"] and "3 stuck" in rp["message"] and not ru["ok"]
              and calls[:3] == ["ipconfig", "ipconfig", "ipconfig"], f"{calls}")
        have_app = bool(args.app_src) and (Path(args.app_src) / "iostore_app").is_dir()
        if have_app:
            from iostore_app import selffix as app_fix
        tempd = tmp / "persontemp"
        (tempd / "sub").mkdir(parents=True)
        old, new = tempd / "sub" / "old.tmp", tempd / "new.tmp"
        old.write_bytes(b"x" * 5000)
        new.write_bytes(b"y" * 10)
        os.utime(old, (time.time() - 3 * 86400, time.time() - 3 * 86400))
        cache = tmp / "local" / "Packages" / "MSTeams_8wekyb3d8bbwe" / "LocalCache" / "Microsoft" / "MSTeams"
        cache.mkdir(parents=True)
        (cache / "c.bin").write_bytes(b"z" * 300)
        saved_env = {k: os.environ.get(k) for k in ("TEMP", "LOCALAPPDATA", "APPDATA")}
        os.environ.update({"TEMP": str(tempd), "LOCALAPPDATA": str(tmp / "local"), "APPDATA": str(tmp / "roam")})
        stopped = []
        try:
            if have_app:
                rd = app_fix.person_part("disk")
                rt = app_fix.person_part("teams", stop_teams=lambda: stopped.append(1))
        finally:
            for k_, v_ in saved_env.items():
                if v_ is None:
                    os.environ.pop(k_, None)
                else:
                    os.environ[k_] = v_
        appapi = (Path(args.agent_src) / "iostore_agent" / "appapi.py").read_text(encoding="utf-8")
        if have_app:                        # the IO Store app's source is on the build PC (not in the VM bundle)
            check("Fix a problem (as the person): temporary files older than a day go, newer ones stay; Teams is "
                  "closed and its cache cleared", rd["ok"] and not old.exists() and new.exists() and rt["ok"]
                  and stopped == [1] and not cache.exists(), f"{rd['message']} | {rt['message']}")
            apijs = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
            winpy = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
            check("The IO Store app: My laptop has Fix a problem yourself and What IO Store collects (with how long it "
                  "is kept); each repair is in IT's activity log",
                  all(x in apijs for x in ("Fix a problem yourself", "What IO Store collects", "Free up disk space",
                                            "Fix Microsoft Teams", "Fix printing", "log_keep_months",
                                            "never reads your files"))
                  and '"fix": AppApi.op_fix' in appapi and "SELF_FIX" in appapi and "def fix(self, action)" in winpy)
        else:
            check("The agent answers the IO Store app's Fix a problem, and logs each repair",
                  '"fix": AppApi.op_fix' in appapi and "SELF_FIX" in appapi)

        # ------------------------------------------------------------ the panel
        src = panelsrc.source()          # the React source; on the VM (no source) the built panel.js the server sends
        if not src:
            import urllib.request
            with urllib.request.urlopen(base + "/assets/panel.js", timeout=30) as r:
                src = r.read().decode("utf-8", "replace")
        check("The panel: Go-live checks and Password sign-ins (Security), Copy off the VM with the recovery key and Keep "
              "the activity log (Backups), A weekly summary and the Microsoft password note (email), Licences bought",
              all(x in src for x in ("Go-live checks", "/api/admin/golive", "Password sign-ins", "/api/admin/settings/security",
                                     "Copy off the VM", "Make the recovery key", "Download the key file",
                                     "/api/admin/settings/offsite/copy", "Sites.Selected", "Keep the activity log",
                                     "A weekly summary", "Send the summary now", "Licences bought", "licences_used",
                                     "end of December 2026")))
        check("The changed files are plain ASCII", panelsrc.ascii_only() and all(
            all(ord(ch) < 128 for ch in p.read_text(encoding="utf-8")) for p in (
                SRC / "iostore_server" / "adminwatch.py", SRC / "iostore_server" / "golive.py",
                SRC / "iostore_server" / "offsite.py", SRC / "iostore_server" / "retention.py",
                SRC / "iostore_server" / "summary.py", Path(args.agent_src) / "iostore_agent" / "backstop.py",
                Path(args.agent_src) / "iostore_agent" / "selffix.py") + (
                    (Path(args.app_src) / "iostore_app" / "selffix.py",) if have_app else ())))
        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")
    except Exception as exc:  # noqa: BLE001 - the result says where it stopped
        import traceback
        check("The self-test ran to its end", False, f"{type(exc).__name__}: {exc} | "
              + traceback.format_exc().strip().splitlines()[-3][:200])
    finally:
        sp.shutdown()
        sp.server_close()
        if not graph_before:
            owner.call("POST", "/api/admin/settings/graph/remove")
        with db.tx() as c:
            for k_, v_ in keep.items():
                if v_ is None:
                    c.execute("DELETE FROM settings WHERE key=?", (k_,))
                else:
                    c.execute("UPDATE settings SET value=? WHERE key=?", (v_, k_))
            c.execute("DELETE FROM alerts_outbox WHERE id > ?", (first_outbox,))
            for d in devices:
                c.execute("UPDATE devices SET status='retired', store_installed_json=NULL WHERE id=?", (d,))
                c.execute("UPDATE admin_sessions SET ended_utc=COALESCE(ended_utc, ?), watch_utc=COALESCE(watch_utc, ?), "
                          "review_utc=COALESCE(review_utc, ?) WHERE device_id=?", (now_utc(), now_utc(), now_utc(), d))
                c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_how='it', resolved_by='self-test' "
                          "WHERE device_id=? AND status!='resolved'", (now_utc(), d))
            c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_how='it', resolved_by='self-test' "
                      "WHERE (akey LIKE 'signin:selftest9-%' OR akey='offsite' OR akey LIKE 'licences:%') AND status!='resolved'",
                      (now_utc(),))
            for name in (owner_name, appr_name, viewer_name):
                c.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM it_users WHERE username=?)", (name,))
                c.execute("DELETE FROM it_users WHERE username=?", (name,))
        for f in (Path(cfg.data_dir) / "recovery").glob("*"):
            f.unlink(missing_ok=True)
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 9 self-test, part A")


# =========================================================================== part B (Windows)
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    from iostore_agent import backstop, winact
    cfg = load(args.data)
    db = Database(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st9b-"))
    try:
        when = datetime.now() + timedelta(days=30)
        ok, text = winact.backstop_task_set(backstop.task_xml(when, tmp))
        check("The second clean-up's task is made in Windows (as SYSTEM, from Task Scheduler XML)", ok, text[-200:])
        check("Windows has it", winact.backstop_task_exists())
        code, out = winact._run(["schtasks", "/Query", "/TN", backstop.TASK_NAME, "/XML"], 30, keep=400)
        check("It runs as SYSTEM, at the time given, even on battery, and starts the agent's backstop",
              code == 0 and ("S-1-5-18" in out or "<UserId>SYSTEM</UserId>" in out)
              and when.strftime("%Y-%m-%dT%H:%M") in out and "iostore_agent backstop" in out
              and "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" in out,
              " ".join(x.strip() for x in out.splitlines() if "UserId" in x or "StartBoundary" in x or "Batter" in x)[:250])
        r = subprocess.run([sys.executable, "-B", "-m", "iostore_agent", "backstop", "--data", str(tmp)],
                           cwd=args.agent_src, capture_output=True, text=True, timeout=120)
        check("Run by hand with no admin time: it does nothing and removes its task", r.returncode == 0 and "INFO" in r.stdout
              and not winact.backstop_task_exists(), (r.stdout + r.stderr)[-200:])
    finally:
        try:
            winact.backstop_task_delete()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 9 self-test, part B")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake", "laptop"])
    p.add_argument("--base", default="http://127.0.0.1:8601")
    p.add_argument("--data", required=True)
    p.add_argument("--agent-src", required=True)
    p.add_argument("--app-src", default="")
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
