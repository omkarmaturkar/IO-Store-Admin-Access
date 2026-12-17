"""Step 6z2 self-test: an update of an app that is open waits and runs when the app is closed, like the Microsoft
Store (for every app: IO Store apps and every other app, for everyone and in a person's own profile). Close and
update closes the app the normal way, updates it and opens it again. IT can set a deadline after which an open app is
closed for its update (with a warning).

    python tests\\selftest_step6z2.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6z2.py laptop --data C:\\IOStore\\dev\\data --work C:\\IOStore\\dev\\selftest-6z2
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the server's, the agent's and the IO Store app's own code with made-up apps, programs and jobs. Nothing
changes on this PC (the demo data gets two made-up jobs).
Part B: this PC, for real: a small test app (made here, in its own folder) is found open, closed the normal way,
left open when it asks to save, ended at a deadline, and opened again. Nothing is installed or updated.
"""

from __future__ import annotations

import argparse
import json
import secrets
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

from iostore_server import approvals, policy, updates  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, now_utc  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SID = "s-1-12-1-7777-6-34-9"
OTHER_SID = "s-1-12-1-7777-6-34-10"
CALLER = {"sid": SID.upper(), "account": "AzureAD\\SelfTest", "upn": "st@example.invalid", "display_name": "Self Test"}


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ago(**kw) -> str:
    return _iso(datetime.now(timezone.utc) - timedelta(**kw))


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import openapps
    from iostore_agent import work as workmod
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work
    from iostore_app import closeapp, notices

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A only runs against the demo data folder.")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6z2-"))
    caller = dict(CALLER)

    # ------------------------------------------------------------ which folders are an app's own
    git = {"InstallLocation": "C:\\Program Files\\Git\\",
           "DisplayIcon": "C:\\Program Files\\Git\\mingw64\\share\\git\\git-for-windows.ico",
           "UninstallString": '"C:\\Program Files\\Git\\unins000.exe"'}
    node = {"DisplayIcon": "C:\\Program Files\\nodejs\\node.exe", "UninstallString": "MsiExec.exe /X{1234-5678}"}
    vc = {"DisplayIcon": "C:\\ProgramData\\Package Cache\\{c157}\\VC_redist.x64.exe",
          "UninstallString": '"C:\\ProgramData\\Package Cache\\{c157}\\VC_redist.x64.exe" /uninstall'}
    tool = {"DisplayIcon": "C:\\Apps2\\Contoso Tool\\bin\\tool.exe,0"}
    shared = [openapps.is_app_folder(f) for f in (
        "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData", "C:\\Users\\st\\AppData\\Local",
        "C:\\Users\\st\\AppData\\Local\\Programs", "C:\\Windows\\System32", "\\\\server\\share\\app", "C:\\",
        "C:\\Users\\st", "C:\\Program Files\\WindowsApps")]
    check("An app's own folders come from its entry in Windows (install folder, icon, uninstaller); never Windows' "
          "own folders, a folder many apps share, a person's profile, an installer cache or a network path",
          openapps.folders_of(git) == ["C:\\Program Files\\Git"]
          and openapps.folders_of(node) == ["C:\\Program Files\\nodejs"] and openapps.folders_of(vc) == []
          and openapps.folders_of(tool) == ["C:\\Apps2\\Contoso Tool"]
          and openapps.folders_of({}, {"root": "C:\\Program Files\\WindowsApps\\Contoso.Board_1.0.0.0_x64__abc"})
          == ["C:\\Program Files\\WindowsApps\\Contoso.Board_1.0.0.0_x64__abc"]
          and not any(shared),
          json.dumps([openapps.folders_of(git), openapps.folders_of(node), openapps.folders_of(vc),
                      openapps.folders_of(tool), shared]))

    # ------------------------------------------------------------ the agent, with made-up programs
    open_now: list[dict] = []
    posted: list[tuple[str, dict]] = []
    stopped: list[int] = []
    runs: list[str] = []

    def programs_in(folders):
        return [p for p in open_now if any(p["path"].lower().startswith(f.lower() + "\\") for f in folders)]
    winget_answer = {"code": 0}

    def install_winget(wid, args_="", on_progress=None):
        runs.append("install " + wid)
        return {"ok": True, "exit_code": 0, "message": "Installed"}

    def upgrade_winget(wid, on_progress=None):
        runs.append("upgrade " + wid)
        if winget_answer["code"]:
            return {"ok": False, "exit_code": winget_answer["code"], "message": "The app is open on the laptop.",
                    "problem": "app_open"}
        return {"ok": True, "exit_code": 0, "message": "Updated"}

    acts = types.SimpleNamespace(admin_remove=lambda s: None, programs_in=programs_in, install_winget=install_winget,
                                 upgrade_winget=upgrade_winget, stop_process=lambda pid: stopped.append(pid) or True)

    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1, "updates": {"if_open": "wait", "close_after_days": 3}}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0}
            self.collector = types.SimpleNamespace(w=types.SimpleNamespace(), user=lambda: {"sid": SID})
            self.client = types.SimpleNamespace(post=lambda path, data: posted.append((path, data)) or {"ok": True})
            self.app = None

        def _save_state(self):
            pass
    ag = Agent()
    wk = Work(ag, actions=acts)
    entries = {"m64:node": node, "m64:gitish": git,
               f"u:{SID}:mine": {"InstallLocation": "C:\\Users\\st\\AppData\\Local\\Programs\\Mine"}}
    workmod._appicons = lambda: types.SimpleNamespace(_entry=lambda k, s: (entries.get(k, {}), None))
    wk.set_catalog([{"id": 41, "name": "Node.js", "winget_id": "OpenJS.NodeJS", "updates": "person"},
                    {"id": 43, "name": "Mine App", "winget_id": "ST.Mine", "for_person": True, "updates": "person"}])
    wk.set_machine_apps([
        {"key": "m64:node", "name": "Node.js", "version": "26.13.1", "scope": "machine"},
        {"key": "m64:gitish", "name": "Gitish", "version": "2.47.1", "scope": "machine"},
        {"key": f"u:{SID}:mine", "name": "Mine App", "version": "4.0", "scope": "user"}])
    wk._set("updates_found", {"utc": _ago(), "ok": True, "message": "", "rows": [
        {"app_id": 41, "sid": "", "installed": "26.13.1", "available": "26.15.0", "seen": "26.13.1"}]})
    api = AppApi(ag, wk)
    node_job = {"id": 9101, "kind": "install", "payload": {"app_id": 41, "name": "Node.js", "source": "winget",
                                                           "scope": "machine", "winget_id": "OpenJS.NodeJS",
                                                           "update": {"from": "26.13.1", "to": "26.15.0", "auto": False}}}
    open_now[:] = [{"pid": 501, "path": "C:\\Program Files\\nodejs\\node.exe", "name": "node.exe", "session": 1}]
    res = wk.run_job(node_job)
    wait_posts = [d for p, d in posted if p == "/api/agent/jobs/9101/waiting"]
    row = {a["id"]: a for a in api._for_app(wk.catalog(), SID)}[41]
    check("An update of an app that is open does not start: it waits (the installer is not run), the server is told "
          "once, and the Updates page shows it waits for the app to close",
          res.get("waiting") is True and runs == [] and len(wait_posts) == 1 and wait_posts[0]["programs"] == ["node.exe"]
          and not any(p.endswith("/result") for p, _d in posted) and (row.get("wait_close") or {}).get("job_id") == 9101
          and wk.close_wait_ids() == [9101] and not wk.busy_apps(),
          json.dumps([res, wait_posts, row.get("wait_close")]))
    wk.close_waits_round()
    check("While the app stays open the update keeps waiting (looked at every 15 seconds)",
          wk.jobs.empty() and runs == [] and wk.close_wait_ids() == [9101])

    # ------------------------------------------------------------ Close and update
    r = api.handle({"op": "close_for_update", "data": {"job_id": 9101}}, caller)
    now_list = wk.close_now_for(SID)
    check("Close and update: the person's own IO Store app is asked to close it (the app's folder, not forced); "
          "the page shows Closing",
          r.get("ok") and len(now_list) == 1 and now_list[0]["folders"] == ["C:\\Program Files\\nodejs"]
          and now_list[0]["forced"] is False and wk.close_waits_for(SID)[41]["closing"] is True
          and wk.close_now_for(OTHER_SID) == [], json.dumps([r, now_list]))
    tok = now_list[0]["token"]
    r2 = api.handle({"op": "closed_for_update", "data": {"job_id": 9101, "token": tok, "still_open": ["node.exe"]}},
                    caller)
    view = wk.close_waits_for(SID)[41]
    check("When the app stays open (it asks to save work), the person is told; nothing is forced",
          r2.get("ok") and view["still_open"] == ["node.exe"] and not view["closing"] and stopped == []
          and wk.close_now_for(SID) == [], json.dumps(view))
    bad = api.handle({"op": "closed_for_update", "data": {"job_id": 9101, "token": "9101#99", "still_open": []}}, caller)
    check("Only the IO Store app that was asked can say it closed the app", bad.get("ok") is False)
    open_now[:] = []
    wk.close_waits_round()
    queued = not wk.jobs.empty()
    busy_now = wk.busy_apps().get(41)
    job = wk.jobs.get_nowait() if queued else None
    res2 = wk.run_job(job) if job else {}
    results = [d for p, d in posted if p == "/api/agent/jobs/9101/result"]
    done = wk.close_done_for(SID)
    check("Once the app is closed the update runs at once (the page shows Updating), is answered, and the person's "
          "IO Store app is told it ended (it opens the app again)",
          queued and busy_now == "installing" and res2.get("ok") and runs == ["install OpenJS.NodeJS"]
          and len(results) == 1 and results[0]["ok"] and wk.close_wait_ids() == []
          and done == [{"job_id": 9101, "ok": True, "name": "Node.js"}], json.dumps([res2, done]))

    # ------------------------------------------------------------ winget says it is in use
    runs.clear()
    winget_answer["code"] = -1978334975
    other_job = {"id": 9102, "kind": "other_update", "payload": {"winget_id": "Git.Gitish", "name": "Gitish",
                                                                 "scope": "machine", "from": "2.47.1", "to": "2.56.1"}}
    res3 = wk.run_job(other_job)
    rec = (ag.state.get("close_waits") or {}).get("9102") or {}
    wk.close_waits_round()
    early = wk.jobs.empty()
    with ag.state_lock:
        rec["retry_utc"] = _ago(minutes=1)
    winget_answer["code"] = 0
    wk.close_waits_round()
    job = wk.jobs.get_nowait() if not wk.jobs.empty() else None
    res4 = wk.run_job(job) if job else {}
    check("Other apps too: when winget says the app is in use although none of its programs is open, the update "
          "waits and is tried again after 30 minutes (not at once), then runs",
          res3.get("waiting") and rec.get("tries") == 1 and early and res4.get("ok")
          and runs == ["upgrade Git.Gitish", "upgrade Git.Gitish"] and wk.close_wait_ids() == [],
          json.dumps([res3, rec, res4]))
    winget_answer["code"] = -1978334975
    runs.clear()
    third = {"id": 9103, "kind": "other_update", "payload": {"winget_id": "Git.Gitish", "name": "Gitish",
                                                             "scope": "machine", "from": "2.47.1", "to": "2.56.1"}}
    wk.run_job(third)
    with ag.state_lock:
        ag.state["close_waits"]["9103"]["tries"] = 6
        ag.state["close_waits"]["9103"]["retry_utc"] = _ago(minutes=1)
    wk.close_waits_round()
    job = wk.jobs.get_nowait() if not wk.jobs.empty() else None
    res5 = wk.run_job(job) if job else {}
    winget_answer["code"] = 0
    fails = [d for p, d in posted if p == "/api/agent/jobs/9103/result"]
    check("After 6 tries winget still says it is in use: the update is answered as not done (the person can try "
          "again)", res5.get("ok") is False and len(fails) == 1 and wk.close_wait_ids() == [], json.dumps(res5))

    # ------------------------------------------------------------ IT's deadline, the 30 days, a restart
    open_now[:] = [{"pid": 777, "path": "C:\\Program Files\\Git\\git-bash.exe", "name": "git-bash.exe", "session": 1}]
    due = {"id": 9104, "kind": "other_update", "payload": {"winget_id": "Git.Gitish", "name": "Gitish",
                                                           "scope": "machine", "from": "2.47.1", "to": "2.56.1",
                                                           "auto": True}}
    wk.run_job(due)
    ag.state["policy"]["updates"] = {"if_open": "close", "close_after_days": 2}
    with ag.state_lock:
        ag.state["close_waits"]["9104"]["since"] = _ago(days=2, minutes=5)
    wk.close_waits_round()
    nowf = wk.close_now_for(SID)
    view = wk.close_waits_for(SID).get(wk.other_key("Git.Gitish", ""), {})
    st = {"close_waits": [{"job_id": 9104, "name": "Gitish", "auto": True, "close_at": view.get("close_at"),
                           "since_utc": view.get("since_utc")}]}
    _first, mem = notices.compare({}, st, None)
    found, _mem2 = notices.compare(mem, st, None)
    check("IT's deadline (an app still open 2 days after its update came): everyone's IO Store app gets the time it "
          "is closed, 15 minutes later, and a notification says so once; an automatic update shows no other "
          "notification",
          len(nowf) == 1 and nowf[0]["forced"] and view.get("close_at") and stopped == []
          and [n["title"] for n in _first] == ["Gitish closes at " + notices.clock(view["close_at"]) + " to update"]
          and found == [], json.dumps([nowf, [n["title"] for n in _first]]))
    with ag.state_lock:
        ag.state["close_waits"]["9104"]["close"]["at"] = _ago(minutes=6)
    wk.close_waits_round()
    check("When the IO Store app has not closed it 5 minutes after that time, the agent ends the app's programs",
          stopped == [777], json.dumps(stopped))
    ag.state["policy"]["updates"] = {"if_open": "wait", "close_after_days": 3}
    with ag.state_lock:
        ag.state["close_waits"]["9104"]["since"] = _ago(days=31)
    wk.close_waits_round()
    expired = [d for p, d in posted if p == "/api/agent/jobs/9104/result"]
    check("An update waits at most 30 days; then it is answered as not done (the app stayed open)",
          len(expired) == 1 and expired[0]["ok"] is False and "stayed open for 30 days" in expired[0]["message"]
          and wk.close_wait_ids() == [], json.dumps(expired))

    # a person's own app: only they see it; after a restart the update still waits
    open_now[:] = [{"pid": 888, "path": "C:\\Users\\st\\AppData\\Local\\Programs\\Mine\\mine.exe", "name": "mine.exe",
                    "session": 1}]
    mine_job = {"id": 9105, "kind": "install", "payload": {"app_id": 43, "name": "Mine App", "source": "winget",
                                                           "scope": "user", "user_sid": SID, "winget_id": "ST.Mine",
                                                           "update": {"from": "4.0", "to": "5.0", "auto": False}}}
    wk.run_job(mine_job)
    seen_me, seen_other = wk.close_waits_for(SID), wk.close_waits_for(OTHER_SID)
    wk._set("job_running", {"id": 9105, "kind": "install"})
    posted.clear()
    wk.on_start()
    check("An update in a person's own profile waits too, and only that person sees it; after the agent restarts it "
          "still waits (not failed as stopped)",
          43 in seen_me and seen_other == {} and wk.close_wait_ids() == [9105]
          and not any(p.endswith("/result") for p, _d in posted) and ag.state.get("job_running") is None,
          json.dumps([list(seen_me), seen_other]))

    # ------------------------------------------------------------ the server
    with db.conn() as c:
        dev = c.execute("SELECT id, name FROM devices ORDER BY id LIMIT 1").fetchone()
    device = {"id": dev["id"], "name": dev["name"]}
    tag = "".join(secrets.choice("ABCDEFGH") for _ in range(6))
    jids = []
    with db.tx() as c:
        for wid in (f"ST.Wait{tag}", f"ST.Gone{tag}"):
            cur = c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, "
                            "sent_utc) VALUES(?,?,?,?,?,?,?,?)",
                            (dev["id"], "other_update", json.dumps({"winget_id": wid, "name": wid, "scope": "machine",
                                                                    "from": "1.0", "to": "2.0"}),
                             "sent", _ago(hours=3), "self-test", _ago(hours=-20), _ago(hours=3)))
            jids.append(cur.lastrowid)
    w = approvals.job_waiting(db, device, jids[0], {"app": f"Wait{tag}", "programs": ["wait.exe"]})
    approvals.expire_jobs(db)
    approvals.fail_interrupted(db, dev["id"], 30, None, [jids[0]])
    with db.conn() as c:
        st1 = c.execute("SELECT status, details FROM jobs WHERE id=?", (jids[0],)).fetchone()
        st2 = c.execute("SELECT status FROM jobs WHERE id=?", (jids[1],)).fetchone()
        ev = c.execute("SELECT summary FROM events WHERE type='STORE_UPDATE_WAITING' ORDER BY seq DESC LIMIT 1").fetchone()
    try:
        with db.tx() as c:
            cur = c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, "
                            "sent_utc) VALUES(?,?,?,?,?,?,?,?)", (dev["id"], "install", json.dumps({"app_id": 1}),
                                                                  "sent", now_utc(), "self-test", now_utc(), now_utc()))
            plain = cur.lastrowid
        approvals.job_waiting(db, device, plain, {"app": "x"})
        refused = False
    except approvals.RequestError:
        refused = True
    check("Server: an update the laptop keeps until its app is closed stays open (not failed after 2 hours, nor when "
          "the agent restarts), is in the activity log once; other jobs still fail; only updates can wait",
          w.get("ok") and st1["status"] == "sent" and approvals.waits_for_close(st1["details"])
          and st2["status"] == "failed" and ev and f"Wait{tag}" in ev["summary"] and refused,
          json.dumps([st1["status"], st2["status"], ev["summary"] if ev else None]))
    approvals.job_result(db, device, jids[0], {"ok": True, "message": f"Wait{tag}: Updated"})
    with db.tx() as c:
        c.execute("UPDATE jobs SET status='cancelled' WHERE id=?", (plain,))

    # ------------------------------------------------------------ IT's rule in Settings
    old = updates.get(db)
    try:
        updates.save(db, {"wait_days": old["wait_days"], "if_open": "close", "close_after_days": 5}, "self-test")
        got = updates.get(db)
        pol = policy.for_agent(None, None, None, got, None)["updates"]
        errs = []
        for bad_ in ({"wait_days": 3, "if_open": "kill"}, {"wait_days": 3, "if_open": "close", "close_after_days": 0},
                     {"wait_days": 3, "if_open": "close", "close_after_days": 31}):
            try:
                updates.save(db, bad_, "self-test")
                errs.append("taken")
            except updates.UpdatesError:
                errs.append("refused")
        updates.save(db, {"wait_days": 2}, "self-test")          # an older panel page: the rule is kept
        kept = updates.get(db)
        check("Settings, App updates: an open app waits (standard) or is closed after 1 to 30 days; laptops get the "
              "rule; wrong values are refused; an older panel page keeps it",
              got["if_open"] == "close" and got["close_after_days"] == 5 and pol["if_open"] == "close"
              and pol["close_after_days"] == 5 and errs == ["refused"] * 3 and kept["if_open"] == "close"
              and updates.DEFAULT["if_open"] == "wait", json.dumps([got, pol, errs]))
    finally:
        updates.save(db, {"wait_days": old["wait_days"], "if_open": old.get("if_open", "wait"),
                          "close_after_days": old.get("close_after_days", 3)}, "self-test")

    # ------------------------------------------------------------ the IO Store app closes and reopens
    progs = {11: "C:\\Program Files\\Git\\git-bash.exe", 12: "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
             13: "C:\\Other\\notes.exe"}
    wins = {11: [1001], 13: [1003]}
    asked, ended = [], []
    clockv = [0.0]

    def post(hwnd):
        asked.append(hwnd)
        if hwnd == 1001 and not keep_open[0]:
            progs.pop(11, None)
            wins.pop(11, None)

    def end(pid):
        ended.append(pid)
        progs.pop(pid, None)
        wins.pop(pid, None)
        return True

    def sleep(sec):
        clockv[0] += sec
    keep_open = [False]
    kw = dict(programs=lambda: dict(progs), windows=lambda: {k: list(v) for k, v in wins.items()}, post=post, end=end,
              sleep=sleep, clock=lambda: clockv[0])
    r1 = closeapp.close_programs(["C:\\Program Files\\Git"], **kw)
    check("Close and update closes the app's windows the normal way (like the X button), then ends its helpers; "
          "another app is never touched",
          r1 == {"closed": ["C:\\Program Files\\Git\\git-bash.exe"], "ended": ["bash.exe"], "still_open": []}
          and asked == [1001] and ended == [12] and 13 in progs, json.dumps(r1))
    progs.update({11: "C:\\Program Files\\Git\\git-bash.exe", 12: "C:\\Program Files\\Git\\usr\\bin\\bash.exe"})
    wins[11] = [1001]
    keep_open[0] = True
    asked.clear()
    ended.clear()
    r2 = closeapp.close_programs(["C:\\Program Files\\Git"], **kw)
    check("An app that asks to save work is left open (the person finishes there); nothing of it is ended",
          r2["still_open"] == ["git-bash.exe"] and ended == [], json.dumps(r2))
    r3 = closeapp.close_programs(["C:\\Program Files\\Git"], force=True, **kw)
    check("At IT's deadline it is ended after a minute", sorted(ended) == [11, 12] and r3["still_open"] == [],
          json.dumps(r3))
    started = []
    o1 = closeapp.reopen(["C:\\Program Files\\Git\\git-bash.exe"], "Git", start=started.append, exists=lambda p: True)
    closeapp._shortcut_for = lambda name: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Contoso.lnk"
    o2 = closeapp.reopen(["C:\\Users\\st\\AppData\\Local\\Contoso\\app-1.2\\contoso.exe"], "Contoso",
                         start=started.append, exists=lambda p: False)
    check("After the update the app opens again: its program, or its Start menu shortcut when the update moved it",
          o1 == ["C:\\Program Files\\Git\\git-bash.exe"] and o2 and o2[0].endswith("Contoso.lnk"), json.dumps(started))
    st = {"close_waits": [{"job_id": 7, "name": "Git", "auto": False, "close_at": None, "since_utc": _ago()}]}
    n0, m0 = notices.compare({}, {"close_waits": []}, None)
    n1, m1 = notices.compare(m0, st, None)
    n2, _m2 = notices.compare(m1, st, None)
    check("A notification says once that an update the person asked for waits until the app is closed",
          n0 == [] and [n["title"] for n in n1] == ["Git updates when you close it"] and n2 == [],
          json.dumps([n["title"] for n in n1]))

    # ------------------------------------------------------------ the pages
    root = Path(__file__).resolve().parent.parent
    ajs = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    win = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
    tray = (Path(args.app_src) / "iostore_app" / "tray.py").read_text(encoding="utf-8")
    pjs = panelsrc.source()          # the panel's React source (src/server/panel-src)
    check("The IO Store app: an update waiting for its app says so with Close and update (and IT's deadline); the "
          "Update dialog no longer says to close the app first; the small icon next to the clock closes and reopens",
          'call("close_for_update", w.job_id)' in ajs and "Updates when you close it" in ajs
          and 'h("p", null, "Close " + (names.length === 1' not in ajs and "def close_for_update" in win
          and '"close_now"' in tray and '"close_done"' in tray)
    check("The panel: Settings, App updates has the rule for open apps; a laptop's page and History show an update "
          "waiting for its app to close",
          'if_open: v.ifOpen === "close" ? "close" : "wait"' in pjs and "Waits until the app is closed" in pjs
          and "Update waits until the app is closed" in pjs)
    files = [Path(args.agent_src) / "iostore_agent" / f for f in ("work.py", "appapi.py", "winact.py", "openapps.py",
                                                                    "agent.py")]
    files += [Path(args.app_src) / "iostore_app" / f for f in ("closeapp.py", "tray.py", "notices.py", "window.py",
                                                                "ui/app.js", "ui/app.css")]
    files += [root / "iostore_server" / f for f in ("approvals.py", "updates.py", "otherupdates.py", "app.py",
                                                   "web/assets/panel.js")]
    files += [p_ for p_ in panelsrc.SRC.rglob("*.ts*")]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in f.read_text(encoding="utf-8"))
                                                    for f in files))
    return finish(db, "Step 6z2 self-test A")


# =========================================================================== Part B
TEST_APP = r'''
using System;
using System.Windows.Forms;
public static class Program {
    [STAThread]
    public static void Main(string[] args) {
        Form f = new Form();
        f.Text = "IO Store self-test app";
        f.Width = 420; f.Height = 160;
        bool ask = args.Length > 0 && args[0] == "--ask";
        if (ask) { f.FormClosing += (s, e) => { e.Cancel = true; }; }
        Application.Run(f);
    }
}
'''


def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import openapps, winact
    from iostore_app import closeapp, pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    folder = Path(args.work) / "Contoso Self Test App"
    folder.mkdir(parents=True, exist_ok=True)
    exe = folder / "SelfTestApp.exe"
    src = Path(args.work) / "SelfTestApp.cs"
    src.write_text(TEST_APP, encoding="utf-8")
    ps = ("$ErrorActionPreference='Stop'; Add-Type -TypeDefinition ([IO.File]::ReadAllText('%s')) -Language CSharp "
          "-OutputAssembly '%s' -OutputType WindowsApplication -ReferencedAssemblies System.Windows.Forms"
          % (str(src).replace("'", "''"), str(exe).replace("'", "''")))
    if exe.exists():
        exe.unlink()
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                       capture_output=True, text=True, timeout=120)
    check("A small test app is made in its own folder (Windows' own C# compiler)", exe.is_file(),
          (r.stderr or r.stdout or "")[-300:])
    if not exe.is_file():
        return finish(db, "Step 6z2 self-test B")
    check("Its folder counts as an app's own folder", openapps.is_app_folder(str(folder)))

    def running() -> list[dict]:
        return winact.programs_in([str(folder)])

    def wait_for(cond, seconds=20) -> bool:
        end_at = time.monotonic() + seconds
        while time.monotonic() < end_at:
            if cond():
                return True
            time.sleep(0.5)
        return cond()
    p = subprocess.Popen([str(exe)])
    seen = wait_for(lambda: len(running()) == 1)
    found = running()
    check("The agent finds it open (a program from the app's folder, in your session)",
          seen and found and found[0]["pid"] == p.pid and found[0]["session"] >= 1, json.dumps(found))
    wait_for(lambda: closeapp._windows().get(p.pid), 15)
    r1 = closeapp.close_programs([str(folder)], log=None)
    check("Close and update closes it the normal way (its window is asked to close, like the X button)",
          wait_for(lambda: not running(), 10) and r1["closed"] == [str(exe)] and not r1["still_open"], json.dumps(r1))
    started = closeapp.reopen(r1["closed"], "Contoso Self Test App")
    check("After the update it opens again", started == [str(exe)] and wait_for(lambda: len(running()) == 1),
          json.dumps(started))
    for x in running():
        winact.stop_process(int(x["pid"]))
    wait_for(lambda: not running(), 10)

    p2 = subprocess.Popen([str(exe), "--ask"])
    wait_for(lambda: closeapp._windows().get(p2.pid), 15)
    r2 = closeapp.close_programs([str(folder)], wait_seconds=5)
    check("An app that does not close (it asks to save work) is left open, and that is said",
          r2["still_open"] == ["SelfTestApp.exe"] and len(running()) == 1, json.dumps(r2))
    r3 = closeapp.close_programs([str(folder)], force=True, wait_seconds=5)
    check("At IT's deadline it is ended", wait_for(lambda: not running(), 10) and not r3["still_open"], json.dumps(r3))

    try:
        st = pipeclient.ask("status", {}, 15)
    except pipeclient.AgentUnavailable as exc:
        st = {"ok": False, "error": exc.message}
    check("The agent on this PC tells the IO Store app about updates waiting for an app to close",
          st.get("ok") and all(k in st for k in ("close_now", "close_done", "close_waits")),
          json.dumps({k: st.get(k) for k in ("close_now", "close_done", "close_waits", "error")}))
    try:
        s2 = pipeclient.ask("store", {"fresh": True}, 60)
    except pipeclient.AgentUnavailable:
        s2 = {}
    waiting = [a.get("name") for a in (s2.get("apps") or []) if a.get("wait_close")] + \
        [o.get("name") for o in ((s2.get("others") or {}).get("apps") or []) if o.get("wait_close")]
    print("      Updates waiting for their app to close now: " + (", ".join(waiting) if waiting else "none"))
    return finish(db, "Step 6z2 self-test B")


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
    b.add_argument("--work", required=True)
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
