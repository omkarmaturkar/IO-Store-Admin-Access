"""Self-test for Step 15 (5.0.0-rc.39): Cancel an install or update in the IO Store app, and IO Store's own names in
Task Manager.

    python tests/selftest_step15.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app --package-src C:\\IOStore\\src\\package
           [--scripts C:\\IOStore\\scripts]

Part A (the demo server, a made-up laptop, the agent's and the IO Store app's own code with a pretend winget; on
Windows also the real program runner and a real IO Store program made from this PC's Python in a temporary folder):

 - The person presses Cancel, like in the Microsoft Store: an install or update that waits is answered "cancelled"
   at once and skipped; one that runs stops within a second (winget, the installer and what it started are ended);
   one the person's own IO Store app runs is stopped by it; one that waits for its app to close is dropped. What IT
   started, and IT's setup after install, are not cancelled. No notification (they did it), nothing in Recently
   updated, and an automatic update is not stopped for the other laptops.
 - The server keeps it as cancelled (not failed): the job, the request (the person can ask again), the activity log
   (Install or update cancelled, by whom) and the History in the panel. winget's own "cancelled" is still a failure.
 - Task Manager shows "IO Store" and "IO Store Agent": the laptop package has IOStore.exe and IOStoreAgent.exe, copies
   of its Python with IO Store's name, version and icon; the service, the app, the watchdog and the runner use them.
Nothing is installed and nothing on this computer is changed (the made-up laptop, apps and accounts are taken out).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, enroll, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def q(db, sql, *a) -> list[dict]:
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def q1(db, sql, *a) -> dict:
    rows = q(db, sql, *a)
    return rows[0] if rows else {}


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def fake_pe(signed: bool) -> bytes:
    """A small Windows program header (64-bit), with a signature at its end when signed."""
    pe = 0x80
    head = bytearray(0x400)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, pe)
    head[pe:pe + 4] = b"PE\0\0"
    opt = pe + 24
    struct.pack_into("<H", head, opt, 0x20B)
    struct.pack_into("<I", head, opt + 112 - 4, 16)              # 16 data directories
    body = bytes(head) + b"\x90" * 0x600
    if signed:
        sig = b"\x30\x82" + b"\x11" * 62
        data = bytearray(body + sig)
        struct.pack_into("<II", data, opt + 112 + 4 * 8, len(body), len(sig))
        return bytes(data)
    return body


# =========================================================================== the server
def server_part(args, tag: str) -> None:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent.client import Client
    from iostore_agent.local import AgentFiles

    db = Database(load(args.data))
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        check("The server part runs against the demo data only", False, args.data)
        return
    base = args.base.rstrip("/")
    made_users, made_apps, devs = [], [], []
    try:
        name, pw = f"selftest15-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 15 owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-9999-15-1-{n}", "account": f"AzureAD\\SelfTest15{tag}",
              "upn": f"selftest15-{tag.lower()}@example.invalid", "display_name": f"Self Test 15 {tag}"}
        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 15", 1, 1, None, "self-test")["code"],
            "name": f"SELFTEST15-{tag}", "serial": f"ST15{tag}", "model": "Self Test",
            "os_version": "Windows 11 Pro 24H2", "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)},
            "127.0.0.1")
        did = int(reg["device_id"])
        devs.append(did)
        audit.selftest_begin(db, did, "Step 15 self-test", 30)
        cl = Client(base, did, key)
        cl.post("/api/agent/heartbeat", {"agent_version": "test", "user": me,
                                          "health": {"problems": [], "defender": {"on": True}}})
        st, _, js = owner.call("POST", "/api/admin/store/apps", {
            "name": f"Cnl{tag} Tool", "category": "Utilities", "source": "winget", "winget_id": f"ST.Cnl{tag}",
            "needs_approval": False})
        app = js.get("app", {})
        if app.get("id"):
            made_apps.append(app["id"])
        with db.tx() as c:
            c.execute("UPDATE store_apps SET stage='live' WHERE id=?", (app.get("id"),))

        def request():
            return cl.post("/api/agent/requests", {"kind": "app", "store_app_id": app.get("id"), "user": me}).get("request", {})

        def jobs():
            return [j for j in cl.post("/api/agent/jobs", {}).get("jobs", []) if j.get("kind") == "install"]
        r1 = request()
        j1 = (jobs() or [{}])[0]
        who = f"Self Test 15 {tag}"
        cl.post(f"/api/agent/jobs/{j1.get('id')}/result", {
            "ok": False, "exit_code": None, "message": f"Cnl{tag} Tool: install cancelled by {who}",
            "details": {"problem": "cancelled", "cancelled_by": who, "scope": "machine"}})
        job = q1(db, "SELECT status FROM jobs WHERE id=?", j1.get("id"))
        req = q1(db, "SELECT status, ok, result FROM requests WHERE id=?", r1.get("id"))
        ev = q(db, "SELECT type, severity, summary FROM events WHERE device_id=? AND type IN "
                   "('STORE_CANCELLED','STORE_INSTALL_FAILED') ORDER BY seq", did)
        check("A cancel from the IO Store app is kept as cancelled, not failed: the job, the request (the person can "
              "ask again), and one line in the activity log that says by whom (information, not a warning)",
              st == 200 and r1.get("status") == "approved" and job.get("status") == "cancelled"
              and req.get("status") == "cancelled" and [e["type"] for e in ev] == ["STORE_CANCELLED"]
              and ev[0]["severity"] == "info" and who in ev[0]["summary"] and "cancelled" in ev[0]["summary"],
              json.dumps([j1.get("id"), job, req, ev])[:500])
        r2 = request()
        st_h, _, hist = owner.call("GET", f"/api/admin/store/apps/{app.get('id')}/history")
        rows = hist.get("rows") or []
        check("The person can install it again; the panel's History says who cancelled it",
              r2.get("status") == "approved" and st_h == 200 and any(x.get("status") == "cancelled" and
                                                                      x.get("cancelled_by") == who for x in rows),
              json.dumps([r2.get("status"), [(x.get("status"), x.get("cancelled_by")) for x in rows]]))
        j2 = (jobs() or [{}])[0]
        cl.post(f"/api/agent/jobs/{j2.get('id')}/result", {
            "ok": False, "exit_code": -1978335476, "message": "The installer was cancelled.",
            "details": {"problem": "cancelled", "scope": "machine"}})
        job2 = q1(db, "SELECT status FROM jobs WHERE id=?", j2.get("id"))
        check("When the installer itself says it was cancelled (nobody pressed Cancel), it is still a failure",
              job2.get("status") == "failed", json.dumps(job2))
        with db.tx() as c:
            jid3 = c.execute(
                "INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, sent_utc) "
                "VALUES(?,?,?,?,?,?,?,?)", (did, "other_update", json.dumps({
                    "winget_id": f"ST.Other{tag}", "name": f"Other{tag} App", "scope": "machine", "from": "1.0",
                    "to": "2.0", "auto": False, "asked_by": who, "by": "person"}), "sent", _utc(), who, _utc(60),
                    _utc())).lastrowid
        cl.post(f"/api/agent/jobs/{jid3}/result", {"ok": False, "message": f"Other{tag} App: update cancelled by {who}",
                                                   "details": {"problem": "cancelled", "cancelled_by": who}})
        job3 = q1(db, "SELECT status FROM jobs WHERE id=?", jid3)
        ev3 = q(db, "SELECT summary FROM events WHERE device_id=? AND type='STORE_CANCELLED' ORDER BY seq", did)
        check("An update of another app cancelled the same way: cancelled, and the log says Update of ... cancelled",
              job3.get("status") == "cancelled" and any(f"Update of Other{tag} App cancelled" in e["summary"] for e in ev3),
              json.dumps([job3, [e["summary"] for e in ev3]])[:400])
        check("The words for the new event are known, and the laptop and the panel hear it at once",
              audit.TYPE_TEXT.get("STORE_CANCELLED") == "Install or update cancelled" and "STORE_CANCELLED" in audit.DEVICE_NOTIFY)
    finally:
        with db.tx() as c:
            for d in devs:
                c.execute("UPDATE requests SET status='cancelled' WHERE device_id=? AND status IN ('waiting','approved')", (d,))
                c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=?", (d,))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), d))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


# =========================================================================== the agent
def agent_part(args, tag: str) -> None:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import jobstop
    from iostore_agent.work import Work
    from iostore_app import personjob

    tmp = Path(tempfile.mkdtemp(prefix="iostore-st15-"))
    sid = "s-1-12-1-9999-15-2-7"
    posts: list = []

    class Rec:
        def post(self, path, data):
            posts.append((path, data))
            return {}

    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
            self.collector = types.SimpleNamespace(w=types.SimpleNamespace())
            self.client = Rec()
            self.device = {}
            self.app = None
            self.health = {}
            self.served: list = []

        def _save_state(self):
            pass

        def _post(self, path, data):
            return {"jobs": self.served.pop(0)} if self.served else {}

    ran: list = []

    def slow(winget_id, extra_args="", on_progress=None):    # a long winget: stops the way winact._run does on Cancel
        ran.append("winget")
        if on_progress:
            on_progress("Installing")
        for _ in range(200):
            jobstop.check()
            time.sleep(0.02)
        return {"ok": True, "exit_code": 0, "message": "Installed"}
    acts = types.SimpleNamespace(install_winget=slow, upgrade_winget=slow, admin_remove=lambda s: None)
    ag = Agent()
    w = Work(ag, actions=acts)

    def install(jid, by="", scope="machine"):
        pl = {"app_id": 900 + jid, "name": f"Tool {jid}", "source": "winget", "winget_id": f"ST.T{jid}", "scope": scope}
        if by:
            pl["by"] = by
        if scope == "user":
            pl["user_sid"] = sid
        return {"id": jid, "kind": "install", "payload": pl}

    def results(jid):
        return [d for p, d in posts if p == f"/api/agent/jobs/{jid}/result"]

    def run_in_thread(job):
        out = {}

        def go():
            jobstop.use(w.cancel_ev)
            out["r"] = w.run_job(job)
        t = threading.Thread(target=go, daemon=True)
        t.start()
        return t, out

    def wait_for(cond, seconds=5.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not cond():
            time.sleep(0.02)
        return cond()

    # 1. a job fetched and not started: answered at once, skipped later
    j1 = install(1)
    w.waiting[1] = w._waiting_entry(j1)
    w.jobs.put(j1)
    c1 = w.cancel(901, sid, "Asha")
    r1 = results(1)
    before = len(ran)
    w.run_job(w.jobs.get_nowait())
    check("Cancel of an install that waits on the laptop: answered at once (cancelled, by whom), gone from the list, "
          "and skipped when its turn comes (winget never runs)",
          c1.get("state") == "cancelled" and len(r1) == 1 and r1[0]["details"] == {
              "problem": "cancelled", "cancelled_by": "Asha", "scope": "machine"} and 1 not in w.waiting
          and len(ran) == before and len(results(1)) == 1, json.dumps([c1, r1])[:400])

    # 2. a job that runs: winget stops within a second
    j2 = install(2)
    t, out = run_in_thread(j2)
    started = wait_for(lambda: w.current is not None and w.progress.get(902) == "Installing")
    can = w.can_cancel(902, sid)
    t0 = time.monotonic()
    c2 = w.cancel(902, sid, "Asha")
    t.join(5)
    took = time.monotonic() - t0
    r2 = results(2)
    note = w.note(902) or {}
    check("Cancel of an install that runs: it stops within a second, the answer says cancelled by whom; the window's "
          "note says cancelled (not 'did not work') and no notification is made",
          started and can and c2.get("state") == "stopping" and not t.is_alive() and took < 2
          and len(r2) == 1 and r2[0]["ok"] is False and r2[0]["details"].get("problem") == "cancelled"
          and r2[0]["details"].get("cancelled_by") == "Asha" and note.get("cancelled") is True
          and not w.notes.get(902, {}).get("tell") and not w.cancel_ev.is_set(),
          json.dumps([started, can, c2, round(took, 2), r2, note])[:500])

    # 3. what IT started; IT's setup after install
    j3 = dict(install(3, by="it"), kind="other_update")
    j3["payload"].update({"winget_id": "ST.ItPush", "app_id": None})
    w.waiting[3] = w._waiting_entry(j3)
    key3 = w.other_key("ST.ItPush", "")
    c3 = w.cancel(key3, sid, "Asha")
    w.waiting.pop(3, None)
    w.current = dict(w._waiting_entry(install(4)), id=4)
    w.progress[904] = "Setting it up"
    c4 = w.cancel(904, sid, "Asha")
    can4 = w.can_cancel(904, sid)
    w.current = None
    w.progress.pop(904, None)
    check("What IT started can't be cancelled by the person, nor IT's setup after install once it runs (both say why)",
          c3.get("ok") is False and c3.get("code") == "it_started" and c4.get("ok") is False
          and c4.get("code") == "too_late" and not can4 and not w.can_cancel(key3, sid), json.dumps([c3, c4]))

    # 4. Update pressed a moment ago: cancelled when its job comes
    key5 = w.other_key("ST.Later", "")
    w.asked_others[key5] = time.monotonic()
    c5 = w.cancel(key5, sid, "Asha")
    ag.served = [[{"id": 5, "kind": "other_update", "payload": {"winget_id": "ST.Later", "name": "Later App",
                                                                "scope": "machine"}}]]
    w.poll()
    check("Update pressed and cancelled before its job reached the laptop: the job is answered cancelled when it comes, "
          "and never queued",
          c5.get("state") == "pending" and len(results(5)) == 1 and 5 not in w.waiting and w.jobs.empty()
          and key5 not in w.asked_others, json.dumps([c5, results(5)])[:300])

    # 5. an update that waits for its app to close
    j6 = {"id": 6, "kind": "other_update", "payload": {"winget_id": "ST.Open", "name": "Open App", "scope": "machine"}}
    with ag.state_lock:
        ag.state["close_waits"] = {"6": {"job": j6, "since": _utc(), "name": "Open App", "ui": w.other_key("ST.Open", ""),
                                         "sid": "", "auto": False, "tries": 0, "programs": ["open.exe"]}}
    shown = (w.close_waits_for(sid).get(w.other_key("ST.Open", "")) or {}).get("can_cancel")
    c6 = w.cancel(w.other_key("ST.Open", ""), sid, "Asha")
    check("An update that waits for its app to close can be cancelled too: answered, and no longer waiting",
          shown is True and c6.get("state") == "cancelled" and len(results(6)) == 1
          and "6" not in (ag.state.get("close_waits") or {}), json.dumps([shown, c6]))

    # 6. an install the person's own IO Store app runs (as them)
    j7 = install(7, scope="user")
    w._set_scope_note("ST.T7", person_only=True)       # winget installs it only for one person: their app runs it
    t7, out7 = run_in_thread(j7)
    handed = wait_for(lambda: w.person_job is not None)
    w.person_job_update(7, sid, "running")
    c7 = w.cancel(907, sid, "Asha")
    told = wait_for(lambda: w.person_job_stopping(7, sid), 3)
    w.person_job_update(7, sid, "done", {"exit_code": -1, "output": "Cancelled.", "cancelled": True})
    t7.join(5)
    check("An install the person's own IO Store app runs: their app is told to stop winget (at its next question), "
          "and the job ends as cancelled",
          handed and c7.get("state") == "stopping" and told and not t7.is_alive() and len(results(7)) == 1
          and results(7)[0]["details"].get("problem") == "cancelled", json.dumps([handed, c7, told, results(7)])[:400])

    # 7. the person's app stops winget when the agent says so
    killed: list = []

    class Proc:
        pid = 4242

        def __init__(self, *a, **kw):
            self.out = kw.get("stdout")

        def wait(self, timeout=None):
            if killed:
                return 1
            time.sleep(min(timeout or 0, 0.05))
            raise subprocess.TimeoutExpired("winget", timeout)
    asks: list = []

    def ask(op, data):
        asks.append((op, data))
        return {"ok": True, "stop": op == "person_job_progress"}
    keep_stop, keep_kill = personjob.STOP_CHECK_SECONDS, personjob._kill_tree
    personjob.STOP_CHECK_SECONDS = 0.1
    personjob._kill_tree = lambda pid: killed.append(pid)
    try:
        res = personjob.run({"id": 8, "action": "install", "winget_id": "ST.Mine", "name": "Mine"}, ask,
                            types.SimpleNamespace(info=lambda *a: None), popen=Proc, winget=lambda: "winget.exe",
                            seconds=30)
    finally:
        personjob.STOP_CHECK_SECONDS, personjob._kill_tree = keep_stop, keep_kill
    check("The person's IO Store app asks the agent every few seconds while winget runs, and ends winget (and what it "
          "started) when Cancel was pressed; it says so",
          killed == [4242] and res.get("cancelled") is True and asks[-1][0] == "person_job_done"
          and any(op == "person_job_progress" for op, _ in asks), json.dumps([killed, res, [a for a, _ in asks]])[:400])
    shutil.rmtree(tmp, ignore_errors=True)


# =========================================================================== the programs' names
def names_part(args) -> None:
    sys.path.insert(0, args.package_src)
    import exebrand
    d = exebrand.version_info("IO Store", "5.0.0-rc.39", file_name="IOStore.exe")
    v = exebrand.read_version_strings(d)
    check("IO Store's version information: Task Manager's name (IO Store), the company, the version, written the way "
          "Windows reads it",
          v.get("FileDescription") == "IO Store" and v.get("CompanyName") == "Info Origin"
          and v.get("ProductVersion") == "5.0.0-rc.39" and v.get("OriginalFilename") == "IOStore.exe"
          and v.get("_translation") == (0x0409, 0x04B0) and v["_fixed"][0] == 0xFEEF04BD
          and v["_fixed"][2:4] == ((5 << 16) | 0, (0 << 16) | 39) and struct.unpack_from("<H", d)[0] == len(d),
          json.dumps({k: x for k, x in v.items() if not k.startswith("_")}))
    ico = Path(args.app_src) / "iostore_app" / "ui" / "io-store.ico"
    icons, group = exebrand.icon_resources(ico.read_bytes())
    check("IO Store's icon goes in whole: every size of io-store.ico, listed in one icon group",
          len(icons) >= 6 and struct.unpack_from("<HHH", group) == (0, 1, len(icons))
          and len(group) == 6 + 14 * len(icons), f"{len(icons)} pictures")
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st15e-"))
    try:
        (tmp / "signed.exe").write_bytes(fake_pe(True))
        (tmp / "plain.exe").write_bytes(fake_pe(False))
        had = exebrand.strip_signature(tmp / "signed.exe")
        after = exebrand.security_directory((tmp / "signed.exe").read_bytes()[:4096])
        check("python.org's signature is taken off the copies (it would no longer match); a program without one is "
              "left as it is",
              had and after[1:] == (0, 0) and (tmp / "signed.exe").read_bytes() == fake_pe(False)
              and exebrand.strip_signature(tmp / "plain.exe") is False)
        if os.name == "nt":
            base = Path(sys.base_prefix)               # this PC's Python itself (not the build environment's launcher)
            got = exebrand.make(base / "pythonw.exe", tmp / "IOStore.exe", "IO Store", "5.0.0-rc.39", ico)
            got2 = exebrand.make(base / "python.exe", tmp / "IOStoreAgent.exe", "IO Store Agent", "5.0.0-rc.39", ico)
            kept = exebrand._manifests(tmp / "IOStoreAgent.exe")
            sig = exebrand.security_directory((tmp / "IOStoreAgent.exe").read_bytes()[:4096])
            check("On this PC: a copy of this PC's Python gets IO Store's name, version and icon (Windows reads IO Store "
                  "and IO Store Agent back), keeps Python's manifest (asInvoker: never an admin window) and has no "
                  "broken signature (the package build then starts both)",
                  got == "IO Store" and got2 == "IO Store Agent" and bool(kept)
                  and any(b"asInvoker" in m[2] for m in kept) and sig[1:] == (0, 0),
                  json.dumps([got, got2, len(kept), sig]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# =========================================================================== the files
def files_part(args) -> None:
    agent = Path(args.agent_src) / "iostore_agent"
    app = Path(args.app_src) / "iostore_app"
    pkg = Path(args.package_src)
    wa, wk, aa = read(agent / "winact.py"), read(agent / "work.py"), read(agent / "appapi.py")
    js, win, pj = read(app / "ui" / "app.js"), read(app / "window.py"), read(app / "personjob.py")
    check("The agent's program runner ends winget, an installer or a command as SYSTEM (and what they started) within "
          "a second when Cancel is pressed, only for the job thread",
          wa.count("if jobstop.asked():") == 3 and "jobstop.JobCancelled()" in wa and "jobstop.shielded()" in wa
          and "jobstop.use(self._cev())" in wk and "class JobCancelled(BaseException)" in read(agent / "jobstop.py"))
    check("The IO Store app has Cancel next to Installing, Updating, Starting soon and Updates when you close it (the "
          "app's page, the Updates page, the store's Now), asks first while the installer runs, and calls the agent",
          js.count("cancelBtn(") >= 5 and '"cancel_install"' in js and "Keep going" in js and "Stop it" in js
          and "def cancel_install(" in win and '"cancel_install": AppApi.op_cancel_install' in aa
          and '"can_cancel"' in aa and "STOP_CHECK_SECONDS" in pj)
    try:
        subprocess.run(["node", "-e", "new Function(require('fs').readFileSync(process.argv[1],'utf8'))",
                        str(app / "ui" / "app.js")], check=True, capture_output=True, timeout=60)
        js_ok = True
    except FileNotFoundError:
        js_ok = None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        js_ok = False
    if js_ok is not None:
        check("The page's script is valid JavaScript", js_ok)
    drawer = read(PANEL / "shell" / "Drawer.tsx")
    if drawer:
        check("The panel's History says Cancelled by <person>", '"Cancelled by " + r.cancelled_by' in drawer)
    wd, bp = read(pkg / "IOStore-Watchdog.ps1"), read(pkg / "build_package.py")
    check("The laptop package: IOStore.exe and IOStoreAgent.exe are made and started once in the build; the service "
          "runs IOStoreAgent.exe and the app IOStore.exe (python.exe and pythonw.exe for a package from before rc.39); "
          "the watchdog ends them by their names too",
          "exebrand.make(" in bp and '("pythonw.exe", "IOStore.exe", "IO Store")' in bp
          and '("python.exe", "IOStoreAgent.exe", "IO Store Agent")' in bp and "IOStoreAgent.exe does not start" in bp
          and "python\\IOStoreAgent.exe" in wd and "function Get-IOAppExe" in wd
          and "'IOStoreAgent', 'IOStore', 'python', 'pythonw'" in wd and "(Get-IOAppExe $InstallDir)" in wd
          and "not python.exe; setting it up again' 'OK'" in wd)
    check("The agent starts the app as IOStore.exe; the app starts its parts with it too",
          'with_name("IOStore.exe")' in read(agent / "agent.py") and '"IOStore.exe"' in read(app / "winbits.py"))
    check("The changed files are plain ASCII",
          all(all(ord(c) < 128 for c in t) for t in (wa, wk, aa, js, win, pj, wd, bp, read(pkg / "exebrand.py"))))
    if args.scripts:
        sd = Path(args.scripts)
        runner = next(iter(sorted(sd.glob("Run-Step*.ps1"), reverse=True)), None)
        rt = read(runner) if runner else ""
        rs = read(sd / "Resume-IOStore.ps1")
        check("The step runner and Resume-IOStore.ps1 know IO Store's own programs (the app of IO Store from Intune is "
              "IOStore.exe from rc.39)",
              rt.count("'^(pythonw?|IOStore)\\.exe$'") == 2 and "python\\IOStore.exe" in rt
              and "python\\IOStore.exe" in rs, runner.name if runner else "no Run-Step script")


def fake(args) -> int:
    tag = "".join(secrets.choice("ABCDEF") for _ in range(6))
    if args.base:
        server_part(args, tag)
    if args.server_only:              # on the VM: the server's part (the agent, the app and the package are not there)
        check("The panel's History says Cancelled by <person> (the built panel)",
              "Cancelled by " in read(ROOT / "iostore_server" / "web" / "assets" / "panel.js"))
    else:
        agent_part(args, tag)
        names_part(args)
        files_part(args)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--app-src", default=str(ROOT.parent / "app"))
    p.add_argument("--package-src", default=str(ROOT.parent / "package"))
    p.add_argument("--scripts", default="")
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
