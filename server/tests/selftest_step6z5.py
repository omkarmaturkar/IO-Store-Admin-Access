"""Step 6z5 self-test: the IO Store's notifications are Windows' own (toasts, with IO Store's name and icon, a click
opens the right page), and the Updates page lists what was updated (Recently updated, 30 days) and says so in the
window when an update ends. When Windows has IO Store's notifications turned off, the Updates page says how to turn
them on. For testing alone, an IT owner can let IT approve their own requests for a few days (it turns off by itself).
The app's menu no longer shows the version; the panel's Add an app form opens at its top (the winget ID).

    python tests\\selftest_step6z5.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6z5.py laptop --data C:\\IOStore\\dev\\data --agent-src C:\\IOStore\\src\\agent
           --app-src C:\\IOStore\\src\\app

Part A: the app's and the agent's own code with made-up parts. Nothing changes on this PC.
Part B: this PC, for real: IO Store is set up as a sender of Windows notifications for you, Windows says whether it
may show them, and one test notification is shown ("IO Store test notification"). Nothing is installed.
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
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SID = "s-1-12-1-7777-6-35-20"
OTHER = "s-1-12-1-7777-6-35-21"


class _Stub(types.ModuleType):
    """A stand-in for a pywin32 module on a PC without it: any name is a number (constants) or does nothing."""

    def __getattr__(self, name):
        if name == "error":
            return OSError
        if name.isupper() or name.startswith(("WM_", "NIF", "IDI_", "LR_", "IMAGE_", "MF_", "TPM_", "SM_")):
            return 1024
        return lambda *a, **k: 0


def _windows_stubs() -> None:
    for name in ("pywintypes", "win32api", "win32con", "win32gui", "win32event", "winerror", "winreg",
                 "win32security", "win32file", "win32pipe", "win32process", "win32ts", "win32profile",
                 "ntsecuritycon", "pythoncom"):
        try:
            __import__(name)
        except ImportError:
            sys.modules[name] = _Stub(name)
    import ctypes
    if not hasattr(ctypes, "WinDLL"):          # not Windows: the app's modules load Windows DLLs when imported
        ctypes.WinDLL = lambda *a, **k: _Stub("dll")
        ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE


class FakeReg:
    """A made-up HKEY_CURRENT_USER for toast.register."""
    HKEY_CURRENT_USER = "HKCU"
    REG_SZ, REG_DWORD, KEY_SET_VALUE = 1, 4, 2

    def __init__(self):
        self.values: dict[tuple[str, str], object] = {}

    class _Key:
        def __init__(self, reg, path):
            self.reg, self.path = reg, path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, path):
        if not any(p == path for p, _n in self.values):
            raise OSError("no key")
        return self._Key(self, path)

    def CreateKeyEx(self, root, path, reserved, access):
        return self._Key(self, path)

    def QueryValueEx(self, key, name):
        if (key.path, name) not in self.values:
            raise OSError("no value")
        return self.values[(key.path, name)], 1

    def SetValueEx(self, key, name, reserved, kind, value):
        self.values[(key.path, name)] = value


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    _windows_stubs()
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work
    from iostore_app import toast

    cfg = load(args.data)
    db = Database(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6z5-"))

    # ------------------------------------------------------------ the notification itself
    check("A click on a notification opens a page of the IO Store: only its known pages, never a path or a command",
          [toast.page_of(u) for u in ("iostore:updates", "IOSTORE://requests/", "iostore:updates?x=1",
                                      "iostore:C:\\Windows\\x.exe", "http://x/updates", "iostore:", "")]
          == ["updates", "requests", "updates", "", "", "", ""])
    xml = toast.toast_xml('Tool <1> & "2" is updated', "It is version 3 now.", "updates")
    root = ElementTree.fromstring(xml)
    texts = [x.text for x in root.iter("text")]
    check("The notification is Windows' own kind (a title and a line; a click opens the page); text from apps is "
          "written safely (never read as markup)",
          root.get("activationType") == "protocol" and root.get("launch") == "iostore:updates"
          and texts == ['Tool <1> & "2" is updated', "It is version 3 now."]
          and ElementTree.fromstring(toast.toast_xml("x", "y", "nope")).get("launch") == "iostore:store", xml)
    reg = FakeReg()
    first = toast.register("C:\\Py\\pythonw.exe", "C:\\IOStore\\src\\app\\IOStore.pyw", "C:\\ui\\io-store-256.png",
                           "C:\\ui\\io-store.ico", winreg=reg)
    again = toast.register("C:\\Py\\pythonw.exe", "C:\\IOStore\\src\\app\\IOStore.pyw", "C:\\ui\\io-store-256.png",
                           "C:\\ui\\io-store.ico", winreg=reg)
    cmd = reg.values.get(("Software\\Classes\\iostore\\shell\\open\\command", ""))
    check("IO Store is set up for the person as a sender of notifications (its name and icon, listed in Windows' "
          "notification settings) and for iostore: links; only what changed is written again",
          len(first) == 7 and again == [] and reg.values[("Software\\Classes\\AppUserModelId\\InfoOrigin.IOStore",
                                                           "DisplayName")] == "IO Store"
          and reg.values[("Software\\Classes\\AppUserModelId\\InfoOrigin.IOStore", "ShowInSettings")] == 1
          and cmd == '"C:\\Py\\pythonw.exe" "C:\\IOStore\\src\\app\\IOStore.pyw" --page-uri "%1"', json.dumps(first))

    def popen_ok(args_, **kw):
        Path(args_[-1]).write_text(json.dumps({"ok": True, "setting": "enabled", "quiet": "accepts", "error": ""}))
        return types.SimpleNamespace(returncode=0)

    def popen_off(args_, **kw):
        Path(args_[-1]).write_text(json.dumps({"ok": False, "setting": "off_for_app", "quiet": "accepts",
                                               "error": toast.SETTING_TEXT["off_for_app"]}))
        return types.SimpleNamespace(returncode=3)
    seen_args: list = []
    r_ok = toast.run_helper("show", {"title": "T", "text": "x", "page": "updates"}, "py.exe",
                            popen=lambda a, **k: seen_args.append(a) or popen_ok(a, **k))
    r_off = toast.run_helper("check", None, "py.exe", popen=popen_off)
    r_gone = toast.run_helper("check", None, "py.exe", popen=lambda a, **k: types.SimpleNamespace(returncode=1))
    r_fail = toast.run_helper("check", None, "py.exe", popen=lambda a, **k: (_ for _ in ()).throw(OSError("blocked")))
    check("The notification is shown by a short separate process (a problem in Windows never stops the small icon); "
          "its answer says shown, turned off in Windows (and where), or why not",
          r_ok.get("ok") and r_ok["exit_code"] == 0 and seen_args[0][1] == "-I" and seen_args[0][3] == "show"
          and not r_off.get("ok") and r_off["setting"] == "off_for_app" and "Settings" in r_off["error"]
          and not r_gone.get("ok") and "no answer" in r_gone["error"] and "not started" in r_fail["error"],
          json.dumps([r_ok, r_off, r_gone, r_fail])[:600])
    check("Only show and check are known to the helper", toast.main(["nothing"]) == 2)

    # ------------------------------------------------------------ the small icon: Windows' notification first
    try:
        from iostore_app import tray
        tray_ok = True
    except Exception as exc:  # noqa: BLE001
        tray_ok, tray = False, exc
    if tray_ok:
        lines: list[str] = []
        log = types.SimpleNamespace(info=lambda *a: lines.append("I " + (a[0] % a[1:])),
                                    warning=lambda *a: lines.append("W " + (a[0] % a[1:])),
                                    exception=lambda *a: lines.append("E " + a[0]))
        t = object.__new__(tray.Tray)
        t.log, t.toasts, t.notes, t.stop, t.notify_state, t.hwnd = log, __import__("queue").Queue(), \
            __import__("queue").Queue(), threading.Event(), "", 0
        answers = iter([{"ok": True, "setting": "enabled"}, {"ok": False, "setting": "off_for_app"},
                        {"ok": False, "setting": "off_for_app"}, {"ok": False, "setting": "unknown", "error": "boom"}])
        t.notify = lambda title, n: next(answers)
        real_gui = tray.win32gui
        tray.win32gui = types.SimpleNamespace(PostMessage=lambda *a: None)
        try:
            for i in range(4):
                t.toasts.put((f"N{i}", {"text": "x", "page": "updates"}))
            th = threading.Thread(target=t.show_notes)
            th.start()
            end = time.monotonic() + 10
            while not t.toasts.empty() and time.monotonic() < end:
                time.sleep(0.05)
            time.sleep(0.3)
            t.stop.set()
            th.join(5)
        finally:
            tray.win32gui = real_gui
        balloons = []
        while not t.notes.empty():
            balloons.append(t.notes.get())
        check("The small icon shows Windows' own notification; when Windows has them off for IO Store it says so once "
              "in its log; only when the new way fails is the old balloon used",
              lines[0] == "I Notification shown: N0" and sum(1 for x in lines if "did not show" in x) == 1
              and [b[:2] for b in balloons] == [("balloon", "N3")], json.dumps([lines, [b[:2] for b in balloons]]))
    else:
        check("The small icon's code loads", False, str(tray))

    # ------------------------------------------------------------ the agent: Recently updated
    acts = types.SimpleNamespace(admin_remove=lambda s: None,
                                 upgrade_winget=lambda wid, on_progress=None: dict(next(upg)),
                                 install_winget=lambda wid, a="", timeout=3600, on_progress=None, as_system=False:
                                 {"ok": True, "exit_code": 0, "message": "Installed"})
    upg = iter([{"ok": True, "exit_code": 0, "message": "Updated"},
                {"ok": False, "exit_code": -1978335231, "message": "winget could not read its package list."},
                {"ok": True, "exit_code": 0, "message": "Updated"}])
    machine = {"m64:{VC}": {"key": "m64:{VC}", "name": "Contoso Runtime (x64) - 14.51.36231", "version": "14.51.36231.0",
                            "scope": "machine"}}

    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0}
            self.collector = types.SimpleNamespace(
                w=types.SimpleNamespace(user_apps=lambda sid: [], machine_apps=lambda: list(machine.values())),
                user=lambda: {"sid": SID})
            self.client = types.SimpleNamespace(post=lambda path, data: {"ok": True})
            self.app = None

        def _save_state(self):
            pass
    ag = Agent()
    wk = Work(ag, actions=acts)
    wk.set_catalog([{"id": 61, "name": "Contoso Board", "winget_id": "Contoso.Board"}])
    wk.set_machine_apps(list(machine.values()))
    api = AppApi(ag, wk)
    upd = {"id": 9401, "kind": "other_update", "payload": {
        "winget_id": "Contoso.Runtime.x64", "name": "Contoso Runtime (x64) - 14.51.36231", "scope": "machine",
        "user_sid": "", "from": "14.51.36231.0", "to": "14.52.37029.0", "auto": False}}
    wk.asked_by[wk.other_key("Contoso.Runtime.x64", "")] = SID
    wk.run_job(upd)
    wk.run_job({"id": 9402, "kind": "other_update", "payload": dict(upd["payload"], winget_id="Contoso.Zip",
                                                                     name="Contoso Zip", **{"from": "1", "to": "2"})})
    wk.run_job({"id": 9403, "kind": "other_update", "payload": dict(upd["payload"], winget_id="Their.Tool",
                                                                     name="Their Tool", scope="user", user_sid=OTHER,
                                                                     **{"from": "1", "to": "2"})})
    wk.run_job({"id": 9404, "kind": "install", "payload": {"app_id": 61, "name": "Contoso Board", "source": "winget",
                                                           "winget_id": "Contoso.Board", "scope": "machine",
                                                           "update": {"from": "1.0", "to": "2.0", "auto": True}}})
    wk.run_job({"id": 9405, "kind": "install", "payload": {"app_id": 61, "name": "Contoso Board", "source": "winget",
                                                           "winget_id": "Contoso.Board", "scope": "machine"}})
    mine = api._recent(SID)
    names = [(e["name"], e["ok"]) for e in mine]
    vc = next((e for e in mine if e["name"] == "Contoso Runtime (x64)"), {})
    check("Recently updated: each update that ended here, newest first, with its name (without the old version), "
          "from and to which version, when, done or why not; an install that is not an update is not listed",
          names == [("Contoso Board", True), ("Contoso Zip", False), ("Contoso Runtime (x64)", True)]
          and vc.get("from") == "14.51.36231.0" and vc.get("to") == "14.52.37029.0" and vc.get("utc")
          and "package list" in (mine[1].get("why") or ""), json.dumps(mine)[:900])
    check("Each keeps where its icon is (its entry in Windows before the update; an IO Store app by its number), "
          "whether you asked for it, and whether it came by itself",
          vc.get("key") == "m64:{VC}" and vc.get("you_asked") is True and mine[0].get("app_id") == 61
          and mine[0].get("auto") is True and vc.get("auto") is False, json.dumps([vc, mine[0]])[:600])
    check("Another person's own app is never listed for you (it is listed for them)",
          [e["name"] for e in api._recent(OTHER)] == ["Contoso Board", "Their Tool", "Contoso Zip",
                                                      "Contoso Runtime (x64)"]
          and "Their Tool" not in [e["name"] for e in api._recent(SID)])
    old = dict(ag.state["update_log"][0], id="old", utc="2026-01-01T00:00:00Z")
    ag.state["update_log"].append(old)
    for i in range(70):
        wk._log_update({"kind": "other_update", "payload": {"name": f"App {i}", "from": "1", "to": "2"}},
                       {"ok": True}, "", [])
    check("It keeps 30 days and at most 60 updates (kept on disk, so it stays after a restart)",
          len(ag.state["update_log"]) == 60 and all(e["id"] != "old" for e in ag.state["update_log"]))

    # ------------------------------------------------------------ testing: IT approves its own requests
    from iostore_server import approvals, selfapproval
    bad = []
    for v in (31, -1, True, "7", None):
        try:
            selfapproval.save(db, v, "self-test")
            bad.append(v)
        except selfapproval.SelfApprovalError:
            pass
    try:
        selfapproval.save(db, 0, "self-test")
        try:
            approvals._refuse_self(db, "Self Test 6z5", None, None, "approve a request")
            refused = ""
        except approvals.RequestError as exc:
            refused = exc.message
        _was, now = selfapproval.save(db, 7, "self-test")
        left = (time.mktime(time.strptime(now, "%Y-%m-%dT%H:%M:%SZ")) - time.mktime(time.gmtime())) / 86400
        allowed = approvals._refuse_self(db, "Self Test 6z5", None, None, "approve a request") is None
        with db.conn() as c:
            logged = c.execute("SELECT summary FROM events WHERE type='SELF_APPROVED_TESTING' AND actor=? ORDER BY "
                               "seq DESC LIMIT 1", ("Self Test 6z5",)).fetchone()
        db.set_setting(selfapproval.KEY, "2026-01-01T00:00:00Z", "self-test")
        ended = selfapproval.until(db)
    finally:
        selfapproval.save(db, 0, "self-test")
    check("Normally nobody approves their own request; the refusal says an IT owner can allow it for testing",
          "yourself" in refused and "Settings, Admin time" in refused, refused)
    check("Testing: an IT owner allows it for 1 to 30 days (other values refused); then an own approval goes ahead "
          "and is in the activity log as a warning; it turns off by itself when the time is up",
          bad == [] and 6.9 < left <= 7.01 and allowed and logged and "testing" in logged["summary"] and ended == "",
          json.dumps([bad, round(left, 2), dict(logged) if logged else None]))
    import urllib.error
    import urllib.request
    try:
        urllib.request.urlopen(urllib.request.Request(args.base + "/api/admin/settings/self-approval", method="POST",
                                                      data=b'{"days": 7}', headers={"Content-Type": "application/json"}),
                               timeout=10)
        st = 200
    except urllib.error.HTTPError as exc:
        st = exc.code
    pjs = panelsrc.source()          # the panel's React source (src/server/panel-src)
    check("Only a signed-in IT owner changes it (signed out: refused); Settings, Admin time has the switch and every "
          "panel page shows a warning while it is on",
          st == 401 and "Testing: approve your own requests" in pjs and 'id="selfBanner"' in pjs
          and 'setSelfUntil(d.self_approval_until || "")' in pjs, str(st))

    # ------------------------------------------------------------ the pages and files
    app_dir = Path(args.app_src) / "iostore_app"
    ajs = (app_dir / "ui" / "app.js").read_text(encoding="utf-8")
    check("The Updates page lists Recently updated (with the version, when, done or why not) and says it in the "
          "window when an update ends; the Update dialog says where to find it",
          '"Recently updated"' in ajs and "function tellRecent()" in ajs and "function recentRow(e)" in ajs
          and "listed under Recently updated on the Updates page" in ajs and "tellOthers" not in ajs)
    check("The Installed page no longer clears the other apps of the Updates page (both used the same name)",
          "S.instAllowed = !!r.allowed" in ajs and "S.others = !!r.allowed" not in ajs)
    check("When Windows has IO Store's notifications off, the Updates page says so with Open notification settings",
          'call("notifications")' in ajs and "Open notification settings" in ajs
          and 'call("notification_settings")' in ajs)
    html = (app_dir / "ui" / "index.html").read_text(encoding="utf-8")
    check("The IO Store app's menu no longer shows its version at the bottom; My laptop shows it quietly (for IT "
          "support)", 'id="version"' not in html and '$("version")' not in ajs and '"IO Store version " + S.about.version'
          in ajs)
    check("Add an app in the panel: the form opens at its top (Where it comes from, then the winget ID), with the "
          "cursor in the winget ID, not further down at the name",
          "const first = cur.current.source === \"winget\" ? widRef.current : nameRef.current;" in pjs
          and 'box.scrollIntoView({ block: "start" });' in pjs)
    win = (app_dir / "window.py").read_text(encoding="utf-8")
    main_py = (app_dir / "main.py").read_text(encoding="utf-8")
    tray_py = (app_dir / "tray.py").read_text(encoding="utf-8")
    check("The window can ask whether notifications are allowed and open Windows' settings; a click on a "
          "notification opens the IO Store's page; the small icon sets IO Store up when it starts",
          "def notifications(self)" in win and "ms-settings:notifications" in win and "--page-uri" in main_py
          and "page_of(" in main_py and "self.register()" in tray_py and "toast.run_helper" in tray_py)
    files = [app_dir / f for f in ("toast.py", "tray.py", "main.py", "window.py", "ui/app.js", "ui/app.css",
                                   "ui/index.html")]
    files += [Path(args.agent_src) / "iostore_agent" / f for f in ("work.py", "appapi.py")]
    files += [Path(__file__).resolve().parent.parent / "iostore_server" / f
              for f in ("selfapproval.py", "approvals.py", "app.py", "audit.py", "web/assets/panel.js")]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in f.read_text(encoding="utf-8"))
                                                    for f in files))
    shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6z5 self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.app_src)
    import winreg

    from iostore_app import toast, winbits

    cfg = load(args.data)
    db = Database(cfg)
    done = toast.register(winbits.pythonw(), str(winbits.LAUNCHER), str(winbits.UI / "io-store-256.png"),
                          str(winbits.ICON))
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\iostore\shell\open\command") as k:
            cmd = winreg.QueryValueEx(k, "")[0]
    except OSError:
        cmd = ""
    check("IO Store is set up for you as a sender of Windows notifications, and a click on one opens the IO Store",
          "--page-uri" in cmd and "IOStore.pyw" in cmd, f"{len(done)} value(s) written now; {cmd}")
    t0 = time.monotonic()
    st = toast.run_helper("check", None, winbits.pythonw(), timeout=30)
    setting = str(st.get("setting") or "")
    check("Windows lets IO Store show notifications on this PC", setting == "enabled",
          f"{setting}; Windows notification state: {st.get('quiet')}"
          + (f"; {toast.SETTING_TEXT.get(setting) or st.get('error')}" if setting != "enabled" else "")
          + f" ({time.monotonic() - t0:.1f} s)")
    shown = toast.run_helper("show", {"title": "IO Store test notification",
                                      "text": "If you can see this, IO Store notifications work. Click it to open "
                                              "the Updates page.", "page": "updates"}, winbits.pythonw(), timeout=30)
    check("A test notification was handed to Windows (look at the bottom right of the screen, or click the clock: "
          "'IO Store test notification')", bool(shown.get("ok")),
          f"exit code {shown.get('exit_code')}" + (f"; {shown.get('error')}" if shown.get("error") else ""))
    return finish(db, "Step 6z5 self-test B")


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
