"""Self-test, Step 10 (5.0.0-rc.29): installs for everyone start at once on the PC where IO Store is built.

    part A (nothing real is run: Windows, winget and Task Scheduler are pretended):
    python tests\\selftest_step10.py fake --data C:\\IOStore\\dev\\demo-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

    part B (this PC: winget runs as SYSTEM through a one-time Windows task, and its package lists are brought up
    to date; nothing is installed):
    python tests\\selftest_step10.py laptop --data C:\\IOStore\\dev\\demo-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

On employee laptops the agent is SYSTEM. On the PC where IO Store is built it runs as a person, so an install for
everyone runs winget as SYSTEM through a one-time Windows task (run_as_system). There SYSTEM's own package list was
never brought up to date, so each such install first waited minutes for it. Checked here: both lists are kept up to
date (SYSTEM's and the agent's own account's), SYSTEM runs App Installer's own winget.exe (not the person's alias),
the IO Store app sees Downloading 45 MB of 150 MB and Installing on that route too, and IT sees how long each step
took. On employee laptops nothing changes (checked too).

Also: an app installed only for the person (like Postman) is uninstalled by the IO Store window itself. The page
used to wait for one long call; when its answer never came back it showed "Uninstalling..." for ever. Now the
window starts the uninstall in the background and answers at once, the page asks its state every 2 seconds, every
step is written in window.log, and with no answer the page says so instead of spinning (minejobs.py).
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import types
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

WIN_MODULES = ("pywintypes", "win32api", "win32con", "win32net", "win32process", "win32security", "pythoncom",
               "win32com", "win32com.client", "win32netcon", "win32service", "win32ts", "winreg", "win32event",
               "win32file", "win32pipe", "win32job", "win32profile", "win32gui", "win32evtlog")
ALIAS = r"C:\Users\Person\AppData\Local\Microsoft\WindowsApps\winget.exe"


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def test_log(name: str):
    log = logging.getLogger(name)
    log.setLevel(logging.INFO)
    h = Lines()
    log.addHandler(h)
    log.propagate = False
    return log, h


def wait_done(jobs, key: str, seconds: float) -> dict | None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        s = jobs.state()
        if key in s.get("done", {}):
            return s["done"][key]
        time.sleep(0.3)
    return None


def load_winact(agent_src: str):
    """The agent's real winact. Where Windows' modules are missing (Linux, the build sandbox) they are pretended:
    every Windows call of the code checked here is replaced in the test anyway."""
    sys.path.insert(0, agent_src)
    try:
        from iostore_agent import backstop, winact
        return winact, backstop
    except ImportError:
        pass
    for name in WIN_MODULES:
        sys.modules.setdefault(name, mock.MagicMock(name=name))
    import ctypes
    if not hasattr(ctypes, "windll"):
        ctypes.windll = mock.MagicMock(name="windll")
        ctypes.WinDLL = mock.MagicMock(name="WinDLL")
    for name in [n for n in sys.modules if n == "iostore_agent" or n.startswith("iostore_agent.")]:
        del sys.modules[name]
    from iostore_agent import backstop, winact
    return winact, backstop


# =========================================================================== part A: a pretend Windows
class PretendWindows:
    """Task Scheduler, PowerShell and winget, pretended. A task's command 'runs' in a thread: it writes its output
    bit by bit (like winget does) and then the exit code, the way run.cmd does."""

    def __init__(self, winact, backstop, root: Path):
        self.w, self.b, self.root = winact, backstop, root
        self.calls: list[list[str]] = []        # what ran directly (not as SYSTEM)
        self.system: list[str] = []             # the command lines the SYSTEM tasks ran
        self.tasks: list[str] = []
        self.ps_calls = 0
        self.ps_answer = ""
        self.account = "AzureAD\\Person"
        self.own_update_code = 0
        self.system_codes: dict[str, int] = {}
        self.saved = {n: getattr(winact, n) for n in ("running_as", "_run", "find_winget")}
        self.saved_task_set = backstop.task_set
        self.saved_root = os.environ.get("SystemRoot")
        (root / "Temp").mkdir(parents=True, exist_ok=True)

    def __enter__(self):
        os.environ["SystemRoot"] = str(self.root)
        self.w.running_as = lambda: self.account
        self.w.find_winget = lambda: ALIAS
        self.w._run = self.run
        self.b.task_set = self.task_set
        self.w._APP_INSTALLER.update(path="", tried=None)
        return self

    def __exit__(self, *exc):
        for n, f in self.saved.items():
            setattr(self.w, n, f)
        self.b.task_set = self.saved_task_set
        if self.saved_root is None:
            os.environ.pop("SystemRoot", None)
        else:
            os.environ["SystemRoot"] = self.saved_root
        self.w._APP_INSTALLER.update(path="", tried=None)
        return False

    def task_set(self, name: str, xml: str):
        self.tasks.append(name)
        return True, "SUCCESS"

    def run(self, cmd, timeout, on_output=None, keep=12):
        cmd = [str(x) for x in cmd]
        self.calls.append(cmd)
        self.last_on_output = on_output
        if cmd[0].lower().startswith("powershell"):
            self.ps_calls += 1
            return (0, self.ps_answer + "\r\n") if self.ps_answer else (0, "")
        if cmd[:2] == ["schtasks", "/Run"]:
            self._start(cmd[3])
            return 0, "SUCCESS: Attempted to run the scheduled task."
        if cmd[:2] == ["schtasks", "/Delete"]:
            return 0, "SUCCESS"
        if "source" in cmd and "update" in cmd:
            return self.own_update_code, "Updating all sources...\nUpdating source: winget\nDone"
        return 0, ""

    def _start(self, name: str) -> None:
        folders = sorted((self.root / "Temp").glob("iostore-sys-*"), key=lambda p: p.stat().st_mtime)
        script = (folders[-1] / "run.cmd").read_bytes().decode("ascii")
        m = re.search(r'^(.*) > "([^"]+)" 2>&1\r\necho %ERRORLEVEL% > "([^"]+)"', script.split("@echo off\r\n", 1)[1])
        line, out, done = m.group(1), m.group(2), m.group(3)
        self.system.append(line)
        threading.Thread(target=self._command, args=(line, out, done), daemon=True).start()

    def _command(self, line: str, out: str, done: str) -> None:
        if " install " in f" {line} ":
            bits = [("Found 7-Zip [7zip.7zip] Version 24.08\r\n", 0.2),
                    ("This application is licensed to you by its owner.\r\n", 0.2),
                    ("Downloading https://www.7-zip.org/a/7z2408-x64.exe\r\n", 0.2),
                    ("  1.00 MB / 2.00 MB\r", 1.3), ("  2.00 MB / 2.00 MB\r\n", 0.3),
                    ("Successfully verified installer hash\r\n", 0.3),
                    ("Starting package install...\r\n", 1.3), ("Successfully installed\r\n", 0.1)]
            code = self.system_codes.get("install", 0)
        elif "source update" in line or ("source" in line and "update" in line):
            bits = [("Updating source: winget\r\n", 0.5), ("Done\r\n", 0.1)]
            code = self.system_codes.get("update", 0)
        else:
            bits = [("first\r\n", 1.6), ("second\r\n", 0.1)]
            code = 0
        with open(out, "wb") as f:
            for text, wait in bits:
                f.write(text.encode("utf-8"))
                f.flush()
                time.sleep(wait)
        with open(done, "w", encoding="ascii") as f:
            f.write(f"{code} \r\n")


def fake(args) -> int:
    cfg = load(args.data)
    db = Database(cfg)
    winact, backstop = load_winact(args.agent_src)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st10a-"))
    try:
        apps = tmp / "WindowsApps"
        pkg = apps / "Microsoft.DesktopAppInstaller_1.28.240.0_x64__8wekyb3d8bbwe"
        pkg.mkdir(parents=True)
        (pkg / "winget.exe").write_bytes(b"MZ")
        sysroot = tmp / "Windows"

        # ---- a command as SYSTEM tells what it printed while it runs
        with PretendWindows(winact, backstop, sysroot) as pw:
            seen: list[tuple[float, str]] = []
            t0 = time.monotonic()
            code, out = winact.run_as_system(["cmd.exe", "/c", "echo first & echo second"], 60,
                                             lambda text: seen.append((time.monotonic(), text)))
            end = time.monotonic()
            got = "".join(t for _, t in seen)
            first = next((t for t, x in seen if "first" in x), None)
            check("On the PC where IO Store is built, a command run as SYSTEM (one-time Windows task) tells what it "
                  "prints while it runs, so people see progress there too",
                  code == 0 and "first" in got and "second" in got and first is not None and end - first >= 0.8,
                  f"first line {first - t0:.1f} s after the start, finished after {end - t0:.1f} s" if first else got[:80])
            check("Its exit code and last lines still come back, and its one-time task is removed",
                  code == 0 and "second" in out and len(pw.tasks) == 1
                  and any(c[:2] == ["schtasks", "/Delete"] for c in pw.calls), out.strip()[-60:])
            code2, out2 = winact.run_as_system(["cmd.exe", "/c", "echo first & echo second"], 60)
            check("Without a progress reader (Fix a problem) it works as before", code2 == 0 and "second" in out2)

        # ---- SYSTEM runs App Installer's own winget.exe, found once
        with PretendWindows(winact, backstop, sysroot) as pw:
            pw.ps_answer = str(pkg)
            a = winact.system_winget(ALIAS)
            b = winact.system_winget(ALIAS)
            check("SYSTEM runs App Installer's own winget.exe there, not the person's alias in their profile (the same "
                  "program the agent runs on employee laptops)", a == str(pkg / "winget.exe") and b == a,
                  a.replace(str(tmp), "...")[-90:])
            check("Its folder is asked from Windows once and then remembered", pw.ps_calls == 1, f"{pw.ps_calls} time(s)")
            (pkg / "winget.exe").unlink()
            pkg2 = apps / "Microsoft.DesktopAppInstaller_1.29.10.0_x64__8wekyb3d8bbwe"
            pkg2.mkdir()
            (pkg2 / "winget.exe").write_bytes(b"MZ")
            pw.ps_answer = str(pkg2)
            c = winact.system_winget(ALIAS)
            check("When App Installer was updated (its old folder is gone), the new folder is asked for",
                  c == str(pkg2 / "winget.exe") and pw.ps_calls == 2, c.replace(str(tmp), "...")[-60:])
            winact._APP_INSTALLER.update(path="", tried=None)
            pw.ps_answer = ""
            d = winact.system_winget(ALIAS)
            e = winact.system_winget(ALIAS)
            check("Not found: the alias is used, and Windows is not asked again for 10 minutes",
                  d == ALIAS and e == ALIAS and pw.ps_calls == 3, f"asked {pw.ps_calls - 2} time(s)")
            pw.account = "SYSTEM"
            check("On employee laptops (the agent is SYSTEM) winget is found as before, nothing is asked",
                  winact.system_winget(ALIAS) == ALIAS and pw.ps_calls == 3)
            pkg2_exe = pkg2 / "winget.exe"

        # ---- an install for everyone on the PC where IO Store is built: live progress and step times
        with PretendWindows(winact, backstop, sysroot) as pw:
            pw.ps_answer = str(pkg2)
            texts: list[str] = []
            res = winact.install_winget("7zip.7zip", "", 120, on_progress=texts.append, as_system=True)
            steps = {s.get("step"): s.get("seconds") for s in res.get("steps") or []}
            check("An install for everyone there shows people Downloading 1 MB of 2 MB and Installing while it runs "
                  "(before: Installing only, for minutes)",
                  res.get("ok") is True and "Downloading 1 MB of 2 MB" in texts and "Installing" in texts,
                  " > ".join(dict.fromkeys(texts)))
            check("IT sees how long each step took on that route too (History in the panel)",
                  "Downloading" in steps and "Installing" in steps and "Getting ready" in steps,
                  ", ".join(f"{k} {v} s" for k, v in steps.items()))
            line = pw.system[-1] if pw.system else ""
            check("The task ran App Installer's own winget.exe, for everyone (--scope machine), silently",
                  str(pkg2_exe) in line and "--scope machine" in line and "--silent" in line and ALIAS not in line,
                  line.replace(str(tmp), "...")[:160])
            pw.system_codes["install"] = -1978335216
            res2 = winact.install_winget("Postman.Postman", "", 120, on_progress=None, as_system=True)
            check("winget's answer still decides (an app that installs only for one person is not installed for "
                  "everyone)", res2.get("ok") is False and res2.get("exit_code") == -1978335216 and res2.get("steps"),
                  f"{res2.get('exit_code')}: {str(res2.get('message'))[:80]}")

        # ---- both package lists are kept up to date there
        with PretendWindows(winact, backstop, sysroot) as pw:
            pw.ps_answer = str(pkg2)
            r = winact.update_source(120)
            direct = [c for c in pw.calls if "source" in c and "update" in c]
            check("Bringing winget's package list up to date there does SYSTEM's list (the one installs for everyone "
                  "use) and the agent's own account's list",
                  r.get("ok") is True and len(pw.system) == 1 and "source update --name winget" in pw.system[0]
                  and str(pkg2_exe) in pw.system[0] and len(direct) == 1 and direct[0][0] == ALIAS,
                  str(r.get("message")))
            pw.system_codes["update"] = 1
            r2 = winact.update_source(120)
            check("When SYSTEM's list could not be brought up to date, the agent's log says which list and why",
                  r2.get("ok") is False and "SYSTEM's list: winget ended with code 1" in str(r2.get("message"))
                  and "this account's list: up to date" in str(r2.get("message")), str(r2.get("message")))
        with PretendWindows(winact, backstop, sysroot) as pw:
            pw.account = "SYSTEM"
            r3 = winact.update_source(120)
            check("On employee laptops (the agent is SYSTEM) it is done as before: one winget, no Windows task",
                  r3.get("ok") is True and not pw.tasks and len(pw.calls) == 1 and pw.calls[0][0] == ALIAS
                  and r3.get("message") == "up to date", str(r3.get("message")))
            got_reader = []
            pw.run = None
            winact._run = lambda cmd, timeout, on_output=None, keep=12: (got_reader.append(on_output), (0, "x"))[1]
            winact.run_as_system(["cmd.exe", "/c", "ver"], 30, print)
            check("There a command as SYSTEM runs directly and its progress reader is kept", got_reader == [print])

        # ---- an app only in the person's own profile: uninstalled in the background, never spinning for ever
        if args.app_src:
            sys.path.insert(0, args.app_src)
            from iostore_app.minejobs import MineJobs, notice_for
            log, lines = test_log("selftest10.mine")
            after = []

            def slow(key, log_):
                time.sleep(1.5)
                return {"ok": True, "message": "Postman is uninstalled."}
            jobs = MineJobs(slow, log, after=lambda k, n, r: after.append((k, n, r.get("ok"))))
            t0 = time.monotonic()
            r = jobs.start("u:s-1-12-1-5:Postman", "Postman")
            quick = time.monotonic() - t0
            s1 = jobs.state()
            check("Uninstall from the person's own profile: the window answers at once and does it in the background "
                  "(the page no longer waits for one long answer)",
                  r.get("ok") and r.get("started") and quick < 0.5 and s1.get("busy") == ["u:s-1-12-1-5:Postman"],
                  f"answered in {quick:.2f} s")
            again = jobs.start("u:s-1-12-1-5:Postman", "Postman")
            check("Asked twice while it runs: it is not started twice", again.get("already") is True)
            d = wait_done(jobs, "u:s-1-12-1-5:Postman", 10)
            check("The page gets how it ended when it asks (once), with the app's name",
                  d is not None and d.get("ok") and d.get("name") == "Postman" and not jobs.state()["done"]
                  and not jobs.state()["busy"], str(d)[:100])
            check("After it ends, the window is told which app, its name and how it ended (the agent reads the installed "
                  "apps again, and Windows shows a notification)", after == [("u:s-1-12-1-5:Postman", "Postman", True)],
                  str(after))
            n_ok = notice_for("Postman", {"ok": True, "message": "Postman x64 12.41.3 is uninstalled."})
            n_bad = notice_for("Postman", {"ok": False, "error": "Postman is still installed (its uninstaller ended with code 1)."})
            n_none = notice_for("", {"ok": False})
            check("The Windows notification has the same words as when the agent uninstalls an app: Postman is "
                  "uninstalled / It is removed from this laptop; not done: why; a click opens Installed",
                  n_ok == {"title": "Postman is uninstalled", "text": "It is removed from this laptop.", "page": "installed"}
                  and n_bad["title"] == "Postman could not be uninstalled" and "still installed" in n_bad["text"]
                  and n_none["title"] == "The app could not be uninstalled" and n_none["text"], f"{n_ok} | {n_bad['title']}")
            check("window.log says it was asked and how it ended",
                  any("asked: u:s-1-12-1-5:Postman" in x for x in lines.lines)
                  and any("ended: u:s-1-12-1-5:Postman: done" in x for x in lines.lines), " | ".join(lines.lines)[:160])

            def broken(key, log_):
                raise RuntimeError("registry")
            jobs2 = MineJobs(broken, log)
            jobs2.start("u:s-1-12-1-5:Bad", "Bad")
            d2 = wait_done(jobs2, "u:s-1-12-1-5:Bad", 10)
            check("An error inside still gives the page an answer (and is written in window.log)",
                  d2 is not None and d2.get("ok") is False and d2.get("code") == "internal"
                  and any("failed: u:s-1-12-1-5:Bad" in x for x in lines.lines), str(d2)[:100])
            check("No app given: refused at once", jobs2.start("", "")["ok"] is False)

            js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
            check("The page starts it with a 20-second limit, then asks its state every 2 seconds",
                  'callWithin(20000, "uninstall_mine", a.key, a.name)' in js and 'callWithin(15000, "mine_state")' in js
                  and "setInterval(mineTick, 2000)" in js and 'call("uninstall_mine"' not in js)
            check("With no answer 4 times in a row, the spinner stops and the person is told to open the window "
                  "again (never Uninstalling... for ever)", "mineFails >= 4" in js and "lost track of the uninstall" in js)
            check("A reloaded page finds running uninstalls again", "minePoll();                         // own-profile" in js)
            win = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
            mine_src = (Path(args.app_src) / "iostore_app" / "mine.py").read_text(encoding="utf-8")
            check("The window has the background uninstall and its state for the page",
                  "def mine_state(self)" in win and "MineJobs(mine.uninstall" in win)
            check("When it ends, the window asks Windows to show the notification (the same helper as the small icon "
                  "next to the clock) and writes in window.log whether it was shown",
                  "after=self._mine_ended" in win and 'toast.run_helper("show", n, winbits.pythonw())' in win
                  and "Notification shown: %s" in win and "Windows did not show the notification" in win)
            check("Every early answer of the uninstall is written in window.log (none is silent any more)",
                  all(x in mine_src for x in ("it is not an app in the person's own profile", "belongs to another person",
                                              "was not installed in the person's own profile any more",
                                              "it has no uninstall command", "could not be started: %s",
                                              "did not finish within 30 minutes", "ended (exit code %s)")))
            node = shutil.which("node") or ("/opt/node22/bin/node" if os.path.exists("/opt/node22/bin/node") else "")
            if node:
                import subprocess
                r = subprocess.run([node, "--check", str(Path(args.app_src) / "iostore_app" / "ui" / "app.js")],
                                   capture_output=True, text=True, timeout=60)
                check("The page's script is valid JavaScript", r.returncode == 0, (r.stderr or "")[-120:])

        # ---- the IO Store window keeps the list fresh before winget's own 15 minutes
        text = (Path(args.agent_src) / "iostore_agent" / "appapi.py").read_text(encoding="utf-8")
        m = re.search(r"^WARM_APP_SECONDS = (\d+) \* 60", text, re.M)
        minutes = int(m.group(1)) if m else 0
        check("Opening the IO Store brings winget's package list up to date when it is 12 minutes old or more "
              "(winget does it by itself before an install at 15 minutes, which takes minutes when the list is old)",
              minutes == 12, f"{minutes} minutes")
        work = (Path(args.agent_src) / "iostore_agent" / "work.py").read_text(encoding="utf-8")
        check("The agent's warm-up still runs 3 minutes after it starts and every 6 hours",
              "WARM_FIRST_SECONDS = 180" in work and "WARM_EVERY_SECONDS = 6 * 3600" in work)
    except Exception as exc:  # noqa: BLE001 - the result says where it stopped
        import traceback
        check("The self-test ran to its end", False, f"{type(exc).__name__}: {exc} | "
              + traceback.format_exc().strip().splitlines()[-3][:200])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 10 self-test, part A")


# =========================================================================== part B (Windows, this PC)
def laptop(args) -> int:
    cfg = load(args.data)
    db = Database(cfg)
    winact, _backstop = load_winact(args.agent_src)
    try:
        me = winact.running_as()
        exe = winact.find_winget() or ""
        check("winget is on this PC", bool(exe), exe[-80:])
        if me == "SYSTEM":
            check("This test runs as a person (on the PC where IO Store is built)", False, "it runs as SYSTEM")
            return finish(db, "Step 10 self-test, part B")
        sw = winact.system_winget(exe)
        check("App Installer's own winget.exe is found for SYSTEM (not the alias in this person's profile)",
              "Microsoft.DesktopAppInstaller_" in sw and sw.lower().endswith("winget.exe") and os.path.isfile(sw), sw[-100:])
        t0 = time.monotonic()
        code, out = winact.run_as_system([sw, "--version"], 180)
        check("SYSTEM runs it through a one-time Windows task", code == 0 and out.strip().startswith("v"),
              f"{out.strip()[-30:]} ({time.monotonic() - t0:.0f} s)")
        seen: list[tuple[float, str]] = []
        t0 = time.monotonic()
        code, out = winact.run_as_system(["cmd.exe", "/c", "echo first& ping -n 4 127.0.0.1 >nul& echo second"], 120,
                                         lambda text: seen.append((time.monotonic(), text)))
        end = time.monotonic()
        first = next((t for t, x in seen if "first" in x), None)
        check("What it prints is read while it runs (people see Downloading ... of ... on this PC too)",
              code == 0 and first is not None and end - first >= 1.5 and "second" in out,
              f"first line after {first - t0:.1f} s, finished after {end - t0:.1f} s" if first else f"code {code}")
        t0 = time.monotonic()
        r = winact.update_source(600)
        took = time.monotonic() - t0
        check("winget's package lists are brought up to date: SYSTEM's (installs for everyone) and this account's",
              r.get("ok") is True, f"{r.get('message')} in {took:.0f} s")
        if args.app_src:
            laptop_mine(args)
        t0 = time.monotonic()
        code, out = winact.run_as_system([sw, "search", "--id", "7zip.7zip", "--exact", "--source", "winget",
                                          "--accept-source-agreements", "--disable-interactivity"], 300)
        took = time.monotonic() - t0
        check("Then SYSTEM's winget answers at once (an install for everyone no longer waits minutes first)",
              code == 0 and "7zip.7zip" in out and took < 60, f"{took:.0f} s")
    except Exception as exc:  # noqa: BLE001
        import traceback
        check("The self-test ran to its end", False, f"{type(exc).__name__}: {exc} | "
              + traceback.format_exc().strip().splitlines()[-3][:200])
    return finish(db, "Step 10 self-test, part B")


def laptop_mine(args) -> None:
    """A harmless test entry in this person's own installed-apps list (HKCU), whose quiet uninstall command only
    deletes that entry: uninstalled through the window's background uninstall, the real way (mine.py)."""
    import winreg
    sys.path.insert(0, args.app_src)
    from iostore_app import mine
    from iostore_app.minejobs import MineJobs
    sub = "IOStoreSelfTest10"
    path = mine.UNINSTALL + "\\" + sub
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
        winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "IO Store self-test app (Step 10)")
        winreg.SetValueEx(k, "QuietUninstallString", 0, winreg.REG_SZ,
                          f'reg.exe delete "HKCU\\{path}" /f')
    try:
        log, lines = test_log("selftest10.mine.laptop")
        jobs = MineJobs(mine.uninstall, log)
        key = f"u:{mine.my_sid()}:{sub}"
        t0 = time.monotonic()
        r = jobs.start(key, "IO Store self-test app")
        quick = time.monotonic() - t0
        d = wait_done(jobs, key, 180)
        took = time.monotonic() - t0
        check("An app in this person's own profile is uninstalled in the background, as them: the window answered "
              "at once and the page gets how it ended",
              r.get("started") and quick < 1 and d is not None and d.get("ok") is True and mine._values(sub) is None,
              f"answered in {quick:.2f} s, done in {took:.0f} s: {(d or {}).get('message')}")
        check("window.log has each step (asked, uninstalling, ended)",
              any("asked" in x for x in lines.lines) and any("Uninstalling IO Store self-test app" in x for x in lines.lines)
              and any(": done" in x for x in lines.lines), " | ".join(lines.lines)[-200:])
        # the window's own ending (the same code the IO Store window runs): ONE notification is shown
        from iostore_app.window import Api
        wlog, wlines = test_log("selftest10.window.laptop")
        Api(wlog)._mine_ended(key, "IO Store self-test app (Step 10)", d or {"ok": True})
        check("When it ends, Windows shows the notification 'IO Store self-test app (Step 10) is uninstalled' (look at "
              "the bottom right of the screen), and window.log says so",
              any("Notification shown: IO Store self-test app (Step 10) is uninstalled" in x for x in wlines.lines),
              " | ".join(wlines.lines)[-200:])
    finally:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
        except OSError:
            pass


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake", "laptop"])
    p.add_argument("--base", default="")
    p.add_argument("--data", required=True)
    p.add_argument("--agent-src", required=True)
    p.add_argument("--app-src", default="")
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
