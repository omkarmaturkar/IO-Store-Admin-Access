"""Step 6z4 self-test: an update of an app that is not in the IO Store ends the way the Microsoft Store's does. The
person who pressed Update gets a notification (updated, with its new version, or why not); its Update button does not
come back (an install listed twice, for everyone and in a person's own list, is cleared from both); an update check
runs soon after, so the Updates page is right. A person's own copy is removed only when Windows lists a newer copy
for everyone (winget's "already installed" alone is not enough). An update of an IO Store app says "updated", not
"installed". When the server answers again after a short break, the agent sends what waited at once.

    python tests\\selftest_step6z4.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only: the agent's, the IO Store app's and the server's own code with made-up apps. Nothing changes on this PC.
The real check is an update from the IO Store app's Updates page (the next step after this one).
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import approvals, otherupdates  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SID = "s-1-12-1-7777-6-35-10"
OTHER = "s-1-12-1-7777-6-35-11"
ALREADY = -1978335135          # 0x8A150061: winget says the package is already installed


def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import agent as agentmod
    from iostore_agent.work import Work, plain_name
    from iostore_app import notices

    cfg = load(args.data)
    db = Database(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6z4-"))

    # ------------------------------------------------------------ the server answers again: what waited goes now
    stub = types.SimpleNamespace(state={"net": {"state": "down", "since_utc": "x"}}, net_lock=threading.Lock(),
                                 away_until=99.0, next={"heartbeat": 50.0, "flush": 50.0}, app=None,
                                 work=types.SimpleNamespace(next_poll=50.0), kick=threading.Event())
    stub.send_now = lambda: agentmod.Agent.send_now(stub)
    agentmod.Agent.note_net(stub, "ok")
    check("When the server answers again after a short break, the agent sends its reports and events and fetches its "
          "jobs at once (not up to a minute later)",
          stub.next == {"heartbeat": 0.0, "flush": 0.0} and stub.work.next_poll == 0.0 and stub.kick.is_set()
          and stub.away_until == 0.0, json.dumps(stub.next))
    stub.kick.clear()
    stub.next = {"heartbeat": 50.0, "flush": 50.0}
    agentmod.Agent.note_net(stub, "ok")
    check("While the connection stays fine nothing is sent early", stub.next["heartbeat"] == 50.0 and not stub.kick.is_set())

    # ------------------------------------------------------------ a made-up laptop
    machine: dict[str, dict] = {}
    person_apps = {f"u:{SID}:py315": {"key": f"u:{SID}:py315", "name": "Contoso Lang 3.15.2 (64-bit)",
                                      "version": "3.15.2150.0", "scope": "user"}}
    installs: list[dict] = []
    answer: dict = {}

    def install_winget(wid, args_="", timeout=3600, on_progress=None, as_system=False):
        installs.append({"id": wid, "as_system": as_system})
        if on_progress:
            on_progress("Installing")
        if answer.get("adds"):
            machine.update(answer["adds"])
        return {k: v for k, v in answer.items() if k != "adds"}
    acts = types.SimpleNamespace(admin_remove=lambda s: None, install_winget=install_winget)

    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0}
            self.collector = types.SimpleNamespace(
                w=types.SimpleNamespace(user_apps=lambda sid: list(person_apps.values()),
                                        machine_apps=lambda: list(machine.values())), user=lambda: {"sid": SID})
            self.client = types.SimpleNamespace(post=lambda path, data: {"ok": True})
            self.app = None

        def _save_state(self):
            pass
    ag = Agent()
    wk = Work(ag, actions=acts)
    wk.set_catalog([])
    wk.set_machine_apps(list(person_apps.values()))

    def run_with_tray(job) -> tuple[dict, list[dict]]:
        handed: list[dict] = []
        box: dict = {}
        t = threading.Thread(target=lambda: box.setdefault("r", wk.run_job(job)))
        t.start()
        end = time.monotonic() + 30
        while t.is_alive() and time.monotonic() < end:
            pj = wk.person_job_for(SID)
            if pj and pj not in handed:
                handed.append(pj)
                wk.person_job_update(pj["id"], SID, "running")
                wk.person_job_update(pj["id"], SID, "done", {"exit_code": 0, "output": "removed"})
            time.sleep(0.05)
        t.join(5)
        return box.get("r") or {}, handed

    def job(jid):
        return {"id": jid, "kind": "other_update", "payload": {
            "winget_id": "Contoso.Lang.3.15", "name": "Contoso Lang 3.15.2 (64-bit)", "scope": "user", "user_sid": SID,
            "from": "3.15.2", "to": "3.15.3", "auto": False}}

    # ------------------------------------------------------------ "already installed" alone never removes your copy
    answer.clear()
    answer.update({"ok": True, "exit_code": ALREADY, "message": "Already installed"})
    r1, h1 = run_with_tray(job(9301))
    check("When winget says it is already installed but Windows lists no newer copy for everyone, nothing is "
          "removed: the person keeps their own copy, and the update is reported as not done (with the reason)",
          not r1.get("ok") and h1 == [] and (r1.get("details") or {}).get("problem") == "not_for_everyone"
          and "your own copy is kept" in r1.get("message", ""), json.dumps([r1, h1])[:700])
    machine["m64:{CONTOSO-LANG}"] = {"key": "m64:{CONTOSO-LANG}", "name": "Contoso Lang 3.15.3 (64-bit)",
                                     "version": "3.15.3150.0", "scope": "machine"}
    r2, h2 = run_with_tray(job(9302))
    check("When winget says it is already installed and Windows does list a newer copy for everyone (the same name "
          "without its version), the person's own older copy is removed",
          r2.get("ok") and [h["action"] for h in h2] == ["remove_own"] and (r2.get("details") or {}).get("moved"),
          json.dumps([r2, h2])[:700])
    machine.clear()
    answer.clear()
    answer.update({"ok": True, "exit_code": 0, "message": "Installed",
                   "adds": {"m64:{NEW}": {"key": "m64:{NEW}", "name": "Contoso Lang 3.15.3 (64-bit)",
                                         "version": "3.15.3150.0", "scope": "machine"}}})

    # ------------------------------------------------------------ the rows: an install listed twice goes from both
    row = {"id": "Contoso.Lang.3.15", "name": "Contoso Lang 3.15.2 (64-bit)", "installed": "3.15.2",
           "available": "3.15.3"}
    other_person = dict(row)
    wk.state["others_found"] = {"utc": "2026-12-16T08:00:00Z", "rows": [dict(row), {"id": "Contoso.Zip", "name": "Zip",
                                                                                  "installed": "1", "available": "2"}]}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    wk.state["person_others"] = {SID: {"utc": now, "rows": [dict(row)]}, OTHER: {"utc": now, "rows": [other_person]}}
    key = wk.other_key("Contoso.Lang.3.15", SID)
    wk.asked_by[key] = SID                    # the person pressed Update (appapi.op_update_other)
    wk.upd["soon"] = 0.0
    shown_texts: list[str] = []
    real_progress = wk._set_progress
    wk._set_progress = lambda k, text, now=False: shown_texts.append(text) or real_progress(k, text, now=now)
    r3, h3 = run_with_tray(job(9303))
    wk._set_progress = real_progress
    rows_now = [(r["id"], r.get("sid")) for r in wk.other_rows()]
    check("After the update its row goes from the person's list and from the list for everyone (the same install, "
          "listed twice), so the Update button does not come back; another person's own copy stays (another install); "
          "other apps stay",
          r3.get("ok") and ("Contoso.Lang.3.15", SID) not in rows_now and ("Contoso.Lang.3.15", "") not in rows_now
          and ("Contoso.Lang.3.15", OTHER) in rows_now and ("Contoso.Zip", "") in rows_now, json.dumps(rows_now))
    check("An update check runs about 20 seconds after an install, update or uninstall, so the Updates page is right",
          0 < wk.upd["soon"] - time.monotonic() <= 21, f"{wk.upd['soon'] - time.monotonic():.0f} s")
    check("While it runs, the IO Store app shows Installing for everyone, then Removing your old copy",
          [h["action"] for h in h3] == ["remove_own"] and "Installing for everyone" in shown_texts
          and "Removing your old copy" in shown_texts
          and shown_texts.index("Installing for everyone") < shown_texts.index("Removing your old copy"),
          json.dumps(shown_texts))

    # ------------------------------------------------------------ the notification, like the Microsoft Store
    notes = wk.update_notes(SID)
    check("The person who pressed Update is told how it ended: the app's name without its old version, the new "
          "version, installed for everyone; nobody else is told",
          len(notes) == 1 and notes[0]["name"] == "Contoso Lang 3.15 (64-bit)" and notes[0]["version"] == "3.15.3"
          and notes[0]["ok"] and notes[0]["moved"] and wk.update_notes(OTHER) == [], json.dumps(notes))
    mem: dict = {}
    first, mem = notices.compare(mem, {"updates_done": []}, None)
    shown, mem = notices.compare(mem, {"updates_done": notes}, None)
    again, mem = notices.compare(mem, {"updates_done": notes}, None)
    failed = [{"id": "f1", "name": "Contoso Lang 3.15 (64-bit)", "ok": False, "version": "3.15.3", "moved": False,
               "message": "winget could not download the installer. Check the internet."}]
    bad, mem = notices.compare(mem, {"updates_done": failed}, None)
    check("The small icon next to the clock shows one notification when it is done (once), and one with the reason "
          "when it is not",
          first == [] and again == [] and [n["title"] for n in shown] == ["Contoso Lang 3.15 (64-bit) is updated"]
          and "3.15.3" in shown[0]["text"] and "everyone" in shown[0]["text"]
          and [n["title"] for n in bad] == ["Contoso Lang 3.15 (64-bit) could not be updated"]
          and "download" in bad[0]["text"], json.dumps(shown + bad))
    auto = {"id": 9304, "kind": "other_update", "payload": dict(job(9304)["payload"], auto=True, winget_id="Contoso.Zip",
                                                                name="Zip", scope="machine", user_sid="")}
    wk.x.upgrade_winget = lambda wid, on_progress=None: {"ok": True, "exit_code": 0, "message": "Updated"}
    wk.run_job(auto)
    check("An automatic update (IT's rule) is not announced", wk.update_notes(SID) == notes,
          json.dumps(wk.update_notes(SID)))
    check("The app's name loses only its own old version (as on the Updates page)",
          plain_name("Python 3.15.2 (64-bit)", "3.15.2") == "Python 3.15 (64-bit)" and plain_name("Git", "2.56.1.2")
          == "Git" and plain_name("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51.36231",
                                  "14.51.36231.0") == "Microsoft Visual C++ 2015-2022 Redistributable (x64)")

    # ------------------------------------------------------------ an IO Store app's update says "updated"
    rows0, mem2 = notices.compare({}, None, [{"id": 1, "kind": "app", "status": "approved", "ok": None,
                                              "app_name": "Contoso Board", "update": True}])
    rows1, mem2 = notices.compare(mem2, None, [{"id": 1, "kind": "app", "status": "done", "ok": True,
                                                "app_name": "Contoso Board", "update": True}])
    rows2, _m = notices.compare({}, None, [{"id": 2, "kind": "app", "status": "approved", "ok": None,
                                            "app_name": "Contoso Board"}])
    rows3, _m = notices.compare(_m, None, [{"id": 2, "kind": "app", "status": "done", "ok": True,
                                            "app_name": "Contoso Board"}])
    check("An update of an IO Store app ends with 'is updated'; a new install still with 'is installed'",
          [n["title"] for n in rows1] == ["Contoso Board is updated"]
          and [n["title"] for n in rows3] == ["Contoso Board is installed"], json.dumps(rows1 + rows3))

    # ------------------------------------------------------------ the server
    with db.tx() as c:
        dev = c.execute("SELECT id FROM devices ORDER BY id LIMIT 1").fetchone()
        did = dev["id"]
        c.execute("DELETE FROM other_updates WHERE device_id=? AND wkey='contoso.lang.3.15'", (did,))
        for s in ("", SID, OTHER):
            c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                      "available_version, found_utc) VALUES(?,?,?,?,?,?,?,?)",
                      (did, "contoso.lang.3.15", "Contoso.Lang.3.15", s, "Contoso Lang 3.15.2 (64-bit)",
                       "3.15.2" if s != OTHER else "3.15.1", "3.15.3", now))
    otherupdates.after_job(db, {"id": did}, {"winget_id": "Contoso.Lang.3.15", "user_sid": SID, "from": "3.15.2",
                                             "to": "3.15.3"}, True, "", {})
    with db.conn() as c:
        left = sorted(r["user_sid"] for r in c.execute("SELECT user_sid FROM other_updates WHERE device_id=? AND "
                                                         "wkey='contoso.lang.3.15'", (did,)))
    check("The server also clears both rows of the same install (the panel and the next Update click agree); another "
          "person's own copy stays", left == [OTHER], json.dumps(left))
    with db.tx() as c:
        c.execute("DELETE FROM other_updates WHERE device_id=? AND wkey='contoso.lang.3.15'", (did,))
        jid = approvals._new_job(c, did, "install", {"app_id": 0, "name": "Contoso Board",
                                                     "update": {"from": "1", "to": "2", "auto": False}}, "self-test")
        rid = int(c.execute("INSERT INTO requests(kind, device_id, app_name, status, created_utc, ok, job_id) "
                            "VALUES('app',?,?,'done',?,1,?)", (did, "Contoso Board", now, jid)).lastrowid)
        jid2 = approvals._new_job(c, did, "install", {"app_id": 0, "name": "Contoso Board"}, "self-test")
        rid2 = int(c.execute("INSERT INTO requests(kind, device_id, app_name, status, created_utc, ok, job_id) "
                             "VALUES('app',?,?,'done',?,1,?)", (did, "Contoso Board", now, jid2)).lastrowid)
    got = {r["id"]: r["update"] for r in approvals.list_requests(db, "", ids=[rid, rid2])}
    with db.tx() as c:
        c.execute("DELETE FROM requests WHERE id IN (?,?)", (rid, rid2))
        c.execute("DELETE FROM jobs WHERE id IN (?,?)", (jid, jid2))
    check("The server tells the IO Store app which of your requests were updates", got == {rid: True, rid2: False},
          json.dumps(got))

    # ------------------------------------------------------------ the pages and files
    root = Path(__file__).resolve().parent.parent
    ajs = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    check("The Update dialog of other apps says a notification comes when it is done",
          '"You get a notification when " + (list.length === 1' in ajs)
    t6u = (root / "tests" / "selftest_step6u.py").read_text(encoding="utf-8")
    check("The Step 6u check waits up to 3 minutes for the server to have the list", "for _ in range(90):" in t6u)
    files = [Path(args.agent_src) / "iostore_agent" / f for f in ("work.py", "agent.py", "appapi.py")]
    files += [Path(args.app_src) / "iostore_app" / f for f in ("notices.py", "ui/app.js")]
    files += [root / "iostore_server" / f for f in ("approvals.py", "otherupdates.py")]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in f.read_text(encoding="utf-8"))
                                                    for f in files))
    shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6z4 self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    args = p.parse_args()
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
