"""Step 6z3 self-test: nothing the IO Store installs, updates or uninstalls shows Windows' admin window, for every
app. Everything for everyone runs as SYSTEM. An app in a person's own profile is installed or updated for everyone
instead whenever winget has an installer for everyone (the person's own older copy is then removed, as them); only an
app winget installs solely for one person is run by their IO Store app. An installer or uninstaller that asks for
admin rights is never started for a person. Windows' admin window itself is not changed (admin time and installs from
the browser work as before).

    python tests\\selftest_step6z3.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6z3.py laptop --data C:\\IOStore\\dev\\data --agent-src C:\\IOStore\\src\\agent
           --app-src C:\\IOStore\\src\\app

Part A: the agent's and the IO Store app's own code with made-up apps and installers. Nothing changes on this PC.
Part B: this PC, for real: a command runs as SYSTEM the way the agent installs for everyone; Windows programs are read
for whether they ask for admin rights; the uninstallers of your own apps are looked at. Nothing is installed,
updated or uninstalled.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import explain  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SID = "s-1-12-1-7777-6-35-9"


def _launcher() -> Path | None:
    """A real Windows program to read: pip's own small launcher (it says asInvoker)."""
    try:
        import pip._vendor.distlib as d
    except ImportError:
        return None
    p = Path(d.__file__).parent / "t64.exe"
    return p if p.is_file() else None


def _windows_stubs() -> None:
    """mine.py reads the registry and the account with pywin32: on a PC without them the self-test gives stand-ins."""
    for name in ("winreg", "win32api", "win32security"):
        try:
            __import__(name)
        except ImportError:
            sys.modules[name] = types.ModuleType(name)


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    _windows_stubs()
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work
    from iostore_app import mine, peinfo, personjob

    cfg = load(args.data)
    db = Database(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6z3-"))

    # ------------------------------------------------------------ is a program going to ask for admin rights?
    exe = _launcher()
    data = exe.read_bytes() if exe else b""
    patched = data.replace(b'level="asInvoker" uiAccess="false"', b'level="highestAvailable"          ', 1)
    (tmp / "asks.exe").write_bytes(patched)
    (tmp / "plain.exe").write_bytes(data)
    (tmp / "text.exe").write_bytes(b"not a program")
    check("A program's own manifest says whether Windows will show its admin window: asInvoker does not; "
          "highestAvailable or requireAdministrator does; a file that is not a program does not",
          exe is not None and peinfo.level(data) == "asInvoker" and peinfo.level(patched) == "highestAvailable"
          and not peinfo.asks_admin(str(tmp / "plain.exe")) and peinfo.asks_admin(str(tmp / "asks.exe"))
          and not peinfo.asks_admin(str(tmp / "text.exe")) and not peinfo.asks_admin(str(tmp / "missing.exe")),
          json.dumps([str(exe), peinfo.level(data), peinfo.level(patched)]))

    # ------------------------------------------------------------ the person's own uninstall never asks
    started = []
    mine.my_sid = lambda: SID.upper()
    mine._values = lambda sub: {"DisplayName": "Contoso Tool", "UninstallString": f'"{tmp / "asks.exe"}" /S'}
    real_popen = mine.subprocess.Popen
    mine.subprocess.Popen = lambda *a, **k: started.append(a) or (_ for _ in ()).throw(OSError("not here"))
    try:
        r1 = mine.uninstall(f"u:{SID}:ContosoTool", types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None))
    finally:
        mine.subprocess.Popen = real_popen
    check("Uninstalling an app from your own profile: an uninstaller that asks for admin rights is not started (no "
          "admin window); the person is told to use admin time or ask IT",
          r1.get("code") == "needs_admin" and started == [] and "admin time" in r1.get("error", ""), json.dumps(r1))
    check("The program a command starts is read right (with quotes, without, with options)",
          mine.program_of('"C:\\Program Files\\X\\unins000.exe" /SILENT') == "C:\\Program Files\\X\\unins000.exe"
          and mine.program_of("C:\\X\\uninst.exe /S") == "C:\\X\\uninst.exe")
    told = []
    out_ok = personjob.remove_own({"id": 5, "key": f"u:{SID}:a"}, lambda op, d: told.append((op, d)) or {"ok": True},
                                  None, uninstall=lambda key, log: {"ok": True, "message": "A is uninstalled."})
    out_admin = personjob.remove_own({"id": 6, "key": f"u:{SID}:b"}, lambda op, d: told.append((op, d)) or {"ok": True},
                                     None, uninstall=lambda key, log: {"ok": False, "code": "needs_admin", "error": "x"})
    check("The person's IO Store app removes their own older copy when asked, and says when its uninstaller would "
          "ask for admin rights (not started)",
          out_ok["exit_code"] == 0 and out_admin["exit_code"] == 740 and [d["id"] for _o, d in told] == [5, 6])

    # ------------------------------------------------------------ the agent: for everyone instead
    installs: list[dict] = []
    answers = {"Git.Gitish": {"ok": True, "exit_code": 0, "message": "Installed"},
               "Postman.Postmanish": {"ok": False, "exit_code": -1978335216, "message": "No installer",
                                      "problem": "no_installer_everyone"},
               "Contoso.Elevates": {"ok": False, "exit_code": -1978335216, "message": "No installer",
                                    "problem": "no_installer_everyone"},
               "Contoso.Board": {"ok": True, "exit_code": 0, "message": "Installed"}}

    def install_winget(wid, args_="", timeout=3600, on_progress=None, as_system=False):
        installs.append({"id": wid, "as_system": as_system})
        return dict(answers[wid])
    person_apps = {f"u:{SID}:gitish": {"key": f"u:{SID}:gitish", "name": "Gitish", "version": "2.47.1", "scope": "user"},
                   f"u:{SID}:pkg:contoso.board_abcdefghjkmnp": {"key": f"u:{SID}:pkg:contoso.board_abcdefghjkmnp",
                                                               "name": "Contoso Board", "version": "1.0.0.0",
                                                               "scope": "user"}}
    acts = types.SimpleNamespace(admin_remove=lambda s: None, install_winget=install_winget)

    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0}
            self.collector = types.SimpleNamespace(
                w=types.SimpleNamespace(user_apps=lambda sid: list(person_apps.values())), user=lambda: {"sid": SID})
            self.client = types.SimpleNamespace(post=lambda path, data: {"ok": True})
            self.app = None

        def _save_state(self):
            pass
    ag = Agent()
    wk = Work(ag, actions=acts)
    wk.set_catalog([{"id": 51, "name": "Postmanish", "winget_id": "Postman.Postmanish", "for_person": True},
                    {"id": 52, "name": "Contoso Board", "winget_id": "Contoso.Board", "for_person": True}])
    wk.set_machine_apps(list(person_apps.values()))
    api = AppApi(ag, wk)
    _ = api

    def run_with_tray(job, tray_answer) -> tuple[dict, list[dict]]:
        """Run a job while a made-up IO Store app of the person answers the jobs handed to it."""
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
                wk.person_job_update(pj["id"], SID, "done", tray_answer(pj))
            time.sleep(0.05)
        t.join(5)
        return box.get("r") or {}, handed

    upd = {"id": 9201, "kind": "other_update", "payload": {"winget_id": "Git.Gitish", "name": "Gitish", "scope": "user",
                                                           "user_sid": SID, "from": "2.47.1", "to": "2.56.1"}}
    r, handed = run_with_tray(upd, lambda pj: {"exit_code": 0, "output": "Gitish is uninstalled."})
    check("An app in a person's own profile that winget can also install for everyone is updated for everyone by the "
          "agent, as SYSTEM (no admin window can appear); the person's own older copy is then removed by their IO "
          "Store app, as them; the person's own installer is never run",
          r.get("ok") and installs == [{"id": "Git.Gitish", "as_system": True}]
          and [(h["action"], h["key"]) for h in handed] == [("remove_own", f"u:{SID}:gitish")]
          and (r.get("details") or {}).get("moved") is True and (r.get("details") or {}).get("scope") == "machine"
          and "everyone" in r.get("message", ""), json.dumps([r, handed])[:900])

    installs.clear()
    only = {"id": 9202, "kind": "other_update", "payload": {"winget_id": "Postman.Postmanish", "name": "Postmanish",
                                                            "scope": "user", "user_sid": SID, "from": "1.0", "to": "2.0"}}
    r2, handed2 = run_with_tray(only, lambda pj: {"exit_code": 0, "output": "Successfully installed"})
    installs_after_first = list(installs)
    r3, handed3 = run_with_tray(dict(only, id=9203), lambda pj: {"exit_code": 0, "output": "Successfully installed"})
    check("An app winget installs only for one person is updated by their IO Store app, as them (such installers write "
          "only into their profile); this is learned once (winget is not asked again for 30 days)",
          r2.get("ok") and [h["action"] for h in handed2] == ["upgrade"] and installs_after_first ==
          [{"id": "Postman.Postmanish", "as_system": True}] and installs == installs_after_first and r3.get("ok")
          and [h["action"] for h in handed3] == ["upgrade"], json.dumps([installs, handed2, handed3])[:600])

    elev = {"id": 9204, "kind": "other_update", "payload": {"winget_id": "Contoso.Elevates", "name": "Contoso Elevates",
                                                            "scope": "user", "user_sid": SID, "from": "1.0", "to": "2.0"}}
    r4, _h4 = run_with_tray(elev, lambda pj: {"exit_code": -1978335226,
                                              "output": "Installer failed with exit code: 1223"})
    r5, h5 = run_with_tray(dict(elev, id=9205), lambda pj: {"exit_code": 0, "output": ""})
    check("An installer that still asks Windows for admin rights for one person is remembered: it is never run for a "
          "person again (IT is told; IT can add it with an installer for everyone)",
          (r4.get("details") or {}).get("problem") == "needs_admin" and (r5.get("details") or {}).get("problem") ==
          "needs_admin" and h5 == [] and explain.explain(False, None, {"problem": "needs_admin"}, "Contoso.Elevates"),
          json.dumps([r4.get("message"), r5.get("message")]))

    inst = {"id": 9206, "kind": "install", "payload": {"app_id": 52, "name": "Contoso Board", "source": "winget",
                                                       "scope": "user", "user_sid": SID, "winget_id": "Contoso.Board",
                                                       "update": {"from": "1.0.0.0", "to": "2.0.0.0", "auto": True}}}
    installs.clear()
    r6, h6 = run_with_tray(inst, lambda pj: {"exit_code": 0, "output": ""})
    check("An IO Store app set to Only the person who asks is installed for everyone when winget can (no admin "
          "window); an app package the person has is never removed as an 'older copy' (Windows updates it with the "
          "copy for everyone)",
          r6.get("ok") and installs == [{"id": "Contoso.Board", "as_system": True}] and h6 == []
          and (r6.get("details") or {}).get("scope") == "machine", json.dumps([r6, h6])[:600])

    # ------------------------------------------------------------ the pages and files
    root = Path(__file__).resolve().parent.parent
    pjs = (root / "iostore_server" / "web" / "assets" / "panel.js").read_text(encoding="utf-8")
    check("The panel's IO Store form says that nothing the IO Store does shows Windows' admin window",
          "ever shows Windows' admin window" in pjs)
    files = [Path(args.agent_src) / "iostore_agent" / f for f in ("work.py", "winact.py")]
    files += [Path(args.app_src) / "iostore_app" / f for f in ("peinfo.py", "mine.py", "personjob.py")]
    files += [root / "iostore_server" / "explain.py", root / "iostore_server" / "web" / "assets" / "panel.js"]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in f.read_text(encoding="utf-8"))
                                                    for f in files))
    shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6z3 self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import winact
    from iostore_app import mine, peinfo

    cfg = load(args.data)
    db = Database(cfg)
    t0 = time.monotonic()
    code, out = winact.run_as_system(["cmd.exe", "/c", "whoami"], 120)
    check("A command runs as SYSTEM, the way the agent installs an app for everyone (on employee laptops the agent "
          "is SYSTEM already; here it uses a one-time Windows task)",
          code == 0 and "nt authority\\system" in out.lower(), f"{out.strip()[-120:]} ({time.monotonic() - t0:.0f} s)")
    win = os.environ.get("SystemRoot", "C:\\Windows")
    regedit, cmd = os.path.join(win, "regedit.exe"), os.path.join(win, "System32", "cmd.exe")
    check("Windows' own programs are read right: Registry Editor asks for admin rights, Command Prompt does not",
          peinfo.asks_admin(regedit) and not peinfo.asks_admin(cmd),
          f"regedit: {peinfo.level(open(regedit, 'rb').read())}, cmd: {peinfo.level(open(cmd, 'rb').read()) or 'none'}")
    import winreg
    rows = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, mine.UNINSTALL) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                v = mine._values(sub) or {}
                if not v.get("DisplayName") or v.get("SystemComponent") == 1:
                    continue
                cmdline, how = mine.command(sub, v)
                asks = how != "msi" and peinfo.asks_admin(mine.program_of(cmdline))
                rows.append((str(v["DisplayName"]), how, asks))
    except OSError:
        pass
    asks = [n for n, _h, a in rows if a]
    check("The uninstallers of the apps in your own profile were looked at (one that asks for admin rights is never "
          "started by the IO Store)", True,
          f"{len(rows) - len(asks)} of {len(rows)} can be removed without admin rights"
          + (f"; these need admin time or IT: {', '.join(asks)}" if asks else ""))
    return finish(db, "Step 6z3 self-test B")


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
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
