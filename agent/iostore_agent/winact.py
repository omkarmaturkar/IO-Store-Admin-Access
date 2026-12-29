"""Things the agent changes on the laptop (Windows only), each one because IT said so:

    install an app        with winget (Windows Package Manager) or an installer file from the IO Store
    uninstall an app      with winget, or with what Windows knows about it (msiexec /x, the app's silent uninstaller)
    admin time            add the person's account to Administrators, and remove it (and anyone added) again
    programs              stop a program that is not allowed ("Reset this PC", turning BitLocker off)

In production the agent runs as SYSTEM, so installs are for all users and the person never gets admin
rights for them. While we build, the agent runs in an administrator window, which works the same way.
"""

from __future__ import annotations

import ctypes
import glob
import os
import re
import shutil
import subprocess
import tempfile
import time
from ctypes import wintypes

import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32con
import win32net
import win32process
import win32security

from . import jobstop
from .apptext import same_id_other_case, silent_from
from .winsys import ADMINS_SID, CREATE_NO_WINDOW, wmi_query

SYSTEM_SID = "S-1-5-18"
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
ERROR_MEMBER_NOT_IN_ALIAS = 1377
ERROR_MEMBER_IN_ALIAS = 1378

# winget's exit codes in plain words, and what it prints while it runs: wingettext.py (also used by the self-tests)
from .wingettext import (WINGET_CODES, WINGET_MANY_PACKAGES, WINGET_NO_PACKAGE, WINGET_TRY_WINDOWS,  # noqa: E402,F401
                         WINGET_UNINSTALL_CODES, Progress, full_id, install_answer, installer_in, parse_export,
                         parse_search, parse_show, parse_upgrades, problem_of, signed32, tail, upgrade_answer)
WHOLE = 400            # lines kept of winget show and winget search: the name is on the first line, the table under it
SHOW_WHOLE = 3000      # lines kept of winget show for Check: long release notes come before the installer

MSI_CODES = {
    0: (True, "Installed"),
    3010: (True, "Installed. Windows needs a restart to finish."),
    1641: (True, "Installed. Windows is restarting to finish."),
    1602: (False, "The installer was cancelled."),
    1603: (False, "The installer failed (error 1603). The installer log has the details."),
    1618: (False, "Another installation is running. Try again in a few minutes."),
    1619: (False, "The installer file could not be opened."),
    1620: (False, "The installer file is not a valid Windows Installer file."),
    1625: (False, "A Windows policy does not allow this install."),
    1633: (False, "This installer is not for this kind of Windows (32 or 64 bit)."),
    1639: (False, "The install options are not valid for msiexec. Check them in the panel (IO Store, Change)."),
}
MSI_UNINSTALL_CODES = {
    0: (True, "Uninstalled"),
    3010: (True, "Uninstalled. Windows needs a restart to finish."),
    1641: (True, "Uninstalled. Windows is restarting to finish."),
    1605: (True, "It was not installed any more"),                 # ERROR_UNKNOWN_PRODUCT
    1614: (True, "It was not installed any more"),                 # ERROR_PRODUCT_UNINSTALLED
    1602: (False, "The uninstall was cancelled."),
    1603: (False, "The uninstall failed (error 1603). Close the app and try again."),
    1618: (False, "Another installation is running. Try again in a few minutes."),
    1612: (False, "Windows can't find the app's installer files (error 1612), so it can't uninstall it this way. "
                  "IT can add an uninstall command for this app."),
}
EXE_UNINSTALL_CODES = {
    0: (True, "Uninstalled"),
    3010: (True, "Uninstalled. Windows needs a restart to finish."),
    1641: (True, "Uninstalled. Windows is restarting to finish."),
}
GUID_RE = re.compile(r"\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}", re.IGNORECASE)
MSIEXEC_RE = re.compile(r"^\s*\"?(?:[A-Z]:\\[^\"]*\\)?msiexec(?:\.exe)?\"?\s+/[IXFix]\s*\"?(\{[0-9A-F-]{36}\})",
                        re.IGNORECASE)
# who may change a program the agent runs as SYSTEM: SYSTEM, Administrators, TrustedInstaller, CREATOR OWNER
SAFE_WRITERS = {"S-1-5-18", "S-1-5-32-544", "S-1-3-0",
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
WRITE_RIGHTS = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000



def _tail(raw: bytes, lines: int = 12) -> str:
    """The last lines of what a program printed, without winget's spinner (- \\ | /) and progress bars. A line of
    dashes is kept: it is the line under a table's header (winget list, winget search need it)."""
    text = raw.decode("utf-8", "replace")
    out = []
    for line in re.split(r"[\r\n]+", text):
        line = line.strip()
        if not line or (not re.fullmatch(r"-{3,}", line) and re.fullmatch(r"[-\\|/ \u2588\u2592\u2591.]+", line)) \
                or re.search(r"\d+(\.\d+)? [KMG]B / ", line):
            continue  # progress bars and spinners
        out.append(line[:1000])
    return "\n".join(out[-lines:])


def _kill_tree(pid: int) -> None:
    """Stop a program and everything it started (an installer that hangs)."""
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=60,
                       creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass


def _stop(p) -> None:
    """End a program that is still running and everything it started, and wait a moment for it."""
    _kill_tree(p.pid)
    try:
        p.wait(30)
    except subprocess.TimeoutExpired:
        pass


def _run(cmd, timeout: int, on_output=None, keep: int = 12) -> tuple[int, str]:
    """Run a program and wait until IT has ended.

    Its output goes to a temporary file, not a pipe: installers often leave helper programs running (an
    updater, a service, the app itself) that keep a pipe open, and waiting for the pipe would then wait
    for ever although the install has finished. When the time is up, the program and everything it
    started are stopped. keep: how many of the last lines come back (winget show and search need all of them).

    on_output(text): called about every second with what the program printed since (so the IO Store app can
    show Downloading 45 MB of 150 MB). The file is then read through a second handle of its own: moving the
    position of the program's handle would make the program write in the wrong place.

    Cancel (rc.39): in the job thread, the person's Cancel ends the program and everything it started within a
    second, and jobstop.JobCancelled goes up to the job."""
    if on_output is None:
        with tempfile.TemporaryFile() as out:
            try:
                p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     creationflags=CREATE_NO_WINDOW)
            except OSError as exc:
                return -1, f"The program could not be started: {exc}"
            end = time.monotonic() + timeout
            while True:
                try:
                    code = p.wait(1)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if jobstop.asked():
                    _stop(p)
                    raise jobstop.JobCancelled()
                if time.monotonic() >= end:
                    _stop(p)
                    return -1, f"Stopped after {timeout // 60} minutes without finishing."
            out.seek(0)
            data = out.read()
        return signed32(code), _tail(data, keep)
    fd, path = tempfile.mkstemp(prefix="iostore-run-", suffix=".txt")
    chunks: list[bytes] = []
    code = None
    try:
        with os.fdopen(fd, "wb") as out, open(path, "rb") as rd:
            try:
                p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     creationflags=CREATE_NO_WINDOW)
            except OSError as exc:
                return -1, f"The program could not be started: {exc}"
            end = time.monotonic() + timeout
            while True:
                try:
                    code = p.wait(1)
                except subprocess.TimeoutExpired:
                    code = None
                new = rd.read()
                if new:
                    chunks.append(new)
                    try:
                        on_output(new.decode("utf-8", "replace"))
                    except Exception:  # noqa: BLE001 - showing progress must never stop an install
                        pass
                if code is not None:
                    break
                if jobstop.asked():
                    _stop(p)
                    raise jobstop.JobCancelled()
                if time.monotonic() >= end:
                    _stop(p)
                    return -1, f"Stopped after {timeout // 60} minutes without finishing."
            rest = rd.read()
            if rest:
                chunks.append(rest)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass                 # a helper the installer left running still has it open: Windows cleans Temp
    return signed32(code), _tail(b"".join(chunks), keep)


# --------------------------------------------------------------------------- installs
def _version_key(path: str) -> tuple:
    m = re.search(r"DesktopAppInstaller_([0-9.]+)_", path)
    return tuple(int(x) for x in m.group(1).split(".")) if m else (0,)


def find_winget() -> str | None:
    """winget.exe. SYSTEM has no winget on its PATH, so the App Installer folder is searched first."""
    base = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WindowsApps")
    found = glob.glob(os.path.join(base, "Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe", "winget.exe"))
    for path in sorted(found, key=_version_key, reverse=True):
        if os.path.isfile(path):
            return path
    return shutil.which("winget")


def winget_version() -> str:
    exe = find_winget()
    if not exe:
        return ""
    code, out = _run([exe, "--version"], 60)
    return out.strip().splitlines()[-1] if code == 0 and out.strip() else ""


def split_args(text: str) -> list[str]:
    """IT's install options for winget, split the way Windows splits a command line (rc.38): spaces separate options,
    except inside double quotes, and the quotes themselves are taken away. So
        --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools"
    gives winget two options, the second one whole and without quotes; Python then quotes it once when it starts
    winget. Before rc.38 the quotes stayed in the option, so winget passed one quoted word to the installer (the
    C++ Build Tools then installed nothing). Backslashes stay as they are (paths)."""
    out: list[str] = []
    cur: list[str] = []
    quoted = started = False
    for ch in str(text or ""):
        if ch == '"':
            quoted, started = not quoted, True
        elif ch in " \t" and not quoted:
            if started:
                out.append("".join(cur))
            cur, started = [], False
        else:
            cur.append(ch)
            started = True
    if started:
        out.append("".join(cur))
    return out


def _winget_install(exe: str, winget_id: str, extra_args: str, timeout: int, progress: Progress | None = None,
                    on_progress=None) -> dict:
    cmd = [exe, "install", "--id", winget_id, "--exact", "--source", "winget", "--scope", "machine", "--silent",
           "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
    cmd += split_args(extra_args) if extra_args else []

    def seen(text: str) -> None:
        if progress is not None and progress.feed(text) and on_progress is not None:
            on_progress(progress.text)
    code, out = _run(cmd, timeout, seen if progress is not None else None)
    ok, message = install_answer(code, "machine")
    res = {"ok": ok, "exit_code": code, "message": message, "output": out,
           "command": "winget " + " ".join(cmd[1:])}
    if not ok:
        res["problem"] = "start_failed" if out.startswith("The program could not be started") else problem_of(code)
    return res


_SYSTEM_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>IO Store: one command as SYSTEM, removed when it has run (only on the PC where IO Store is built)</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>6</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>cmd.exe</Command>
      <Arguments>{script}</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def _xml_escape(text: str) -> str:
    from xml.sax.saxutils import escape
    return escape(text)


def _feed_new(path: str, pos: int, on_output) -> int:
    """What a command run as SYSTEM added to its output file since pos: given to on_output (live progress, like
    _run's). Read through a handle of its own; a file that can't be read yet is read on the next round."""
    try:
        with open(path, "rb") as f:
            f.seek(pos)
            data = f.read(1024 * 1024)
    except OSError:
        return pos
    if data:
        try:
            on_output(data.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - showing progress must never stop an install
            pass
    return pos + len(data)


def run_as_system(cmd: list[str], timeout: int, on_output=None) -> tuple[int, str]:
    """Run a command as SYSTEM and wait for it (the agent on employee laptops is SYSTEM already; on the PC where IO
    Store is built it runs as a person, so this uses a one-time Windows scheduled task that runs as SYSTEM). The
    output comes back like _run's. on_output(text): what the command printed since the last call, about every
    second (so the IO Store app shows Downloading 45 MB of 150 MB there too)."""
    if running_as() == "SYSTEM":
        return _run(cmd, timeout, on_output)
    folder = tempfile.mkdtemp(prefix="iostore-sys-", dir=os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"))
    out, done, script = (os.path.join(folder, n) for n in ("out.txt", "done.txt", "run.cmd"))
    line = subprocess.list2cmdline(cmd)
    with open(script, "w", encoding="ascii", errors="replace", newline="") as f:
        f.write(f'@echo off\r\n{line} > "{out}" 2>&1\r\necho %ERRORLEVEL% > "{done}"\r\n')
    name = "IOStore-AsSystem-" + os.path.basename(folder)[-8:]
    try:
        # made from Task Scheduler XML: no trigger (/Run starts it), and it also starts on battery (a task made with
        # schtasks /SC does not start while a laptop runs on battery, so the command would never run)
        from . import backstop
        ok, text = backstop.task_set(name, _SYSTEM_TASK_XML.format(script=_xml_escape(f'/c "{script}"')))
        if not ok:
            return -1, "The program could not be started as SYSTEM: " + text[-300:]
        _run(["schtasks", "/Run", "/TN", name], 60)
        end = time.monotonic() + timeout
        seen = 0
        while time.monotonic() < end and not os.path.exists(done):
            time.sleep(1)
            if on_output is not None:
                seen = _feed_new(out, seen, on_output)
            if jobstop.asked():                   # Cancel: the task and what it started end (finally removes it)
                with jobstop.shielded():
                    _run(["schtasks", "/End", "/TN", name], 60)
                raise jobstop.JobCancelled()
        if not os.path.exists(done):
            return -1, f"Stopped after {timeout // 60} minutes without finishing."
        time.sleep(0.5)
        if on_output is not None:
            _feed_new(out, seen, on_output)
        try:
            with open(done, encoding="ascii", errors="replace") as f:
                rc = int((f.read().strip() or "-1").split()[0])
        except (OSError, ValueError):
            rc = -1
        try:
            with open(out, "rb") as f:
                data = f.read()
        except OSError:
            data = b""
        return signed32(rc), _tail(data, 12)
    finally:
        with jobstop.shielded():
            _run(["schtasks", "/Delete", "/TN", name, "/F"], 60)
        shutil.rmtree(folder, ignore_errors=True)


def install_winget(winget_id: str, extra_args: str = "", timeout: int = 3600, on_progress=None,
                   as_system: bool = False) -> dict:
    """Install a winget package for all users, as SYSTEM, silently. The ID must match exactly (with --exact,
    winget also compares capital letters). When winget has no package with the ID, the laptop searches for it:
    if winget knows the same ID with other capital letters, it installs that one and says so (winget_id_used),
    and the server corrects the ID in the IO Store. Otherwise the answer says what is wrong with the ID
    (winget_problem), so the server can take the app out of people's IO Store at once.

    on_progress(text): what to show people now (Getting ready, Downloading 45 MB of 150 MB, Installing).
    The answer has "steps": how long each step took (for IT: where the time went)."""
    exe = find_winget()
    if not exe:
        return {"ok": False, "exit_code": None, "problem": "no_winget",
                "message": "winget (App Installer) is not on this laptop. Install App Installer from Microsoft."}
    progress = Progress()
    if as_system and running_as() != "SYSTEM":   # only on the PC where IO Store is built (see run_as_system)
        cmd = [system_winget(exe), "install", "--id", winget_id, "--exact", "--source", "winget", "--scope", "machine",
               "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
        cmd += split_args(extra_args) if extra_args else []

        def seen(text: str) -> None:
            if progress.feed(text) and on_progress is not None:
                on_progress(progress.text)
        code, out = run_as_system(cmd, timeout, seen)
        ok, message = install_answer(code, "machine")
        res = {"ok": ok, "exit_code": code, "message": message, "output": out, "command": "winget " + " ".join(cmd[1:])
               + " (as SYSTEM)", "steps": progress.steps()}
        if not ok:
            res["problem"] = problem_of(code)
        return res
    res = _winget_install(exe, winget_id, extra_args, timeout, progress, on_progress)
    if res["exit_code"] == WINGET_NO_PACKAGE:
        code, out = _run([exe, "search", "--id", winget_id, "--source", "winget", "--accept-source-agreements",
                          "--disable-interactivity"], 300, keep=WHOLE)
        right = same_id_other_case(out, winget_id)
        if right:
            res = _winget_install(exe, right, extra_args, timeout, progress, on_progress)
            res["winget_id_used"] = right
            res["message"] = f"{res['message']} (winget ID {right}: the ID in the IO Store had other capital letters)"
        else:
            res["winget_problem"] = "no_package"
            res["suggestions"] = parse_search(out, 5)
    elif res["exit_code"] == WINGET_MANY_PACKAGES:
        res["winget_problem"] = "many_packages"
    res["steps"] = progress.steps()
    return res


_APP_INSTALLER: dict = {"path": "", "tried": None}    # App Installer's own winget.exe (see system_winget)
APP_INSTALLER_RETRY = 600


def system_winget(exe: str) -> str:
    """winget.exe for a command that runs as SYSTEM through run_as_system (only on the PC where IO Store is built).
    The agent there runs as a person, and Windows doesn't let a person list App Installer's folder, so find_winget()
    gives their own App Installer alias (in their profile). SYSTEM runs App Installer's own winget.exe instead: the
    same program the agent runs on employee laptops. Its folder is asked from Windows (Get-AppxPackage) once, and
    again when App Installer was updated (the old folder is gone) or after 10 minutes when it wasn't found."""
    if running_as() == "SYSTEM":
        return exe
    path = _APP_INSTALLER["path"]
    if path and os.path.isfile(path):
        return path
    tried = _APP_INSTALLER["tried"]
    if not path and tried is not None and time.monotonic() - tried < APP_INSTALLER_RETRY:
        return exe
    _APP_INSTALLER["tried"] = time.monotonic()
    _APP_INSTALLER["path"] = ""
    code, out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                      "Get-AppxPackage -Name Microsoft.DesktopAppInstaller | Where-Object { $_.InstallLocation -and "
                      "(Test-Path -LiteralPath (Join-Path $_.InstallLocation 'winget.exe')) } | "
                      "Sort-Object { [version]$_.Version } -Descending | Select-Object -First 1 -ExpandProperty "
                      "InstallLocation"], 120)
    lines = [x.strip() for x in (out or "").splitlines() if x.strip()]
    found = os.path.join(lines[-1], "winget.exe") if code == 0 and lines else ""
    if found and os.path.isfile(found):
        _APP_INSTALLER["path"] = found
        return found
    return exe


def _ended_text(code: int) -> str:
    return "up to date" if code == 0 else f"winget ended with code {code} (0x{code & 0xFFFFFFFF:08X})"


def update_source(timeout: int = 600) -> dict:
    """Bring winget's package list (the winget source) up to date, as SYSTEM, in the background. Then an install
    soon after does not wait for it (winget brings a list older than 15 minutes up to date by itself first, and that
    takes minutes when the list is old).

    On the PC where IO Store is built the agent runs as a person, and SYSTEM keeps a list of its own: the installs
    for everyone run winget as SYSTEM there (run_as_system). So both lists are brought up to date: SYSTEM's and the
    agent's own account's (its update checks, Check and uninstalls use that one)."""
    exe = find_winget()
    if not exe:
        return {"ok": False, "message": "winget is not on this laptop"}
    args = ["source", "update", "--name", "winget"]
    if running_as() != "SYSTEM":
        code, out = run_as_system([system_winget(exe)] + args, timeout)
        own, own_out = _run([exe] + args, timeout)
        ok = code == 0 and own == 0
        return {"ok": ok, "exit_code": code if code != 0 else own, "output": (out + "\n" + own_out).strip(),
                "message": "up to date (SYSTEM's list and this account's)" if ok else
                           f"SYSTEM's list: {_ended_text(code)}; this account's list: {_ended_text(own)}"}
    code, out = _run([exe] + args, timeout)
    return {"ok": code == 0, "exit_code": code, "message": _ended_text(code), "output": out}


def installer_info(winget_id: str, timeout: int = 120) -> dict:
    """rc.47: the version winget offers now and its installer's link, for the download size (sizes.py). The
    installer for everyone on a laptop first (how the IO Store installs), else the one winget picks."""
    exe = find_winget()
    if not exe:
        return {"found": False, "why": "winget is not on this laptop"}
    base = ["show", "--id", winget_id, "--exact", "--source", "winget", "--accept-source-agreements",
            "--disable-interactivity"]
    for extra in (["--scope", "machine"], []):
        code, out = _run([exe] + base + extra, timeout, keep=SHOW_WHOLE)
        if code != 0:
            if extra:
                continue
            return {"found": False, "why": problem_of(code) or f"winget show ended with {code}"}
        got = parse_show(out)
        if got.get("installer_url"):
            return {"found": True, "version": got.get("version", ""), "installer_url": got["installer_url"],
                    "installer_type": got.get("installer_type", "")}
    return {"found": False, "why": "winget shows no installer link for this package"}


def check_winget(winget_id: str, timeout: int = 600) -> dict:
    """What winget knows about a package ID, for IT before the app goes in the IO Store (panel: Check):
    found or not (with the IDs winget does know, when not), the exact ID, name, version, publisher, and whether
    it installs for everyone on a laptop (as SYSTEM, how the IO Store installs) and for one person."""
    started = time.monotonic()
    exe = find_winget()
    if not exe:
        return {"found": False, "problem": "no_winget", "seconds": 0,
                "message": "winget (App Installer) is not on this laptop."}
    base = ["show", "--id", winget_id, "--exact", "--source", "winget", "--accept-source-agreements",
            "--disable-interactivity"]
    code, out = _run([exe] + base, timeout, keep=SHOW_WHOLE)
    res: dict = {"winget_id": winget_id, "exit_code": code}
    if code == 0:
        res.update(parse_show(out))
        res["found"] = True
        # installed on this laptop already (for everyone)? winget list gives the name Windows lists it by (How
        # Windows lists it) and its version; the agent then takes the installed app's own icon as the logo
        c3, o3 = _run([exe, "list", "--id", res.get("id") or winget_id, "--exact", "--source", "winget",
                       "--accept-source-agreements", "--disable-interactivity"], timeout, keep=WHOLE)
        row = (parse_search(o3, 1) or [None])[0] if c3 == 0 else None
        if row and row["id"].lower() == (res.get("id") or winget_id).lower():
            res["installed_name"], res["installed_version"] = row["name"].rstrip("\u2026").strip(), row["version"]
        # winget show ends with 0 also when no installer fits the scope: what it printed says it
        for scope, key in (("machine", "everyone"), ("user", "person")):
            c2, o2 = _run([exe] + base + ["--scope", scope], timeout, keep=WHOLE)
            res[key] = installer_in(o2) if c2 == 0 else False if (c2 & 0xFFFFFFFF) in (0x8A150010, 0x8A150056) else None
    else:
        res["found"] = False
        res["problem"] = problem_of(code) or "unknown"
        if code == WINGET_NO_PACKAGE:
            words = [winget_id] + ([winget_id.split(".")[-1]] if "." in winget_id else [])
            for q in words:
                _c, sout = _run([exe, "search", q, "--source", "winget", "--accept-source-agreements",
                                 "--disable-interactivity"], timeout, keep=WHOLE)
                res["suggestions"] = parse_search(sout, 8)
                if res["suggestions"]:
                    break
        res["output"] = out[-1500:]
    res["seconds"] = int(time.monotonic() - started)
    return res


UPDATE_SHOW_MAX = 40       # winget show calls in one update check (each takes a second or two)
UPGRADES_WHOLE = 1200      # lines kept of winget list --upgrade-available when every app is read


def _export_ids(exe: str, timeout: int) -> dict:
    """The whole IDs and versions of the winget packages installed here (winget export, as SYSTEM)."""
    fd, path = tempfile.mkstemp(prefix="iostore-export-", suffix=".json")
    os.close(fd)
    try:
        _run([exe, "export", "-o", path, "--include-versions", "--source", "winget", "--accept-source-agreements",
              "--disable-interactivity"], timeout)
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            return parse_export(f.read(4 * 1024 * 1024))
    except OSError:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def all_upgrades(exe: str, rows: list[dict], timeout: int, export=None) -> list[dict]:
    """Every row of winget list --upgrade-available, made whole: a shortened ID (or installed version) from winget
    export, a shortened newer version from winget show. [{"id", "name", "installed", "available"}]; a row that can't
    be made whole is left out."""
    out, known = [], None
    for r in rows:
        wid, inst, avail = r["id"], r["version"], r["available"]
        if wid.endswith("\u2026") or inst.endswith("\u2026"):
            if known is None:
                known = export(exe, timeout) if export else _export_ids(exe, timeout)
            if wid.endswith("\u2026"):
                wid = full_id(wid, known)
            if not wid:
                continue
            if inst.endswith("\u2026"):
                inst = known.get(wid.lower(), ("", ""))[1]
        out.append({"id": wid, "name": r["name"], "installed": inst,
                    "available": "" if avail.endswith("\u2026") else avail})
    for o in [x for x in out if not x["available"]][:UPDATE_SHOW_MAX]:
        code, text = _run([exe, "show", "--id", o["id"], "--exact", "--source", "winget", "--accept-source-agreements",
                           "--disable-interactivity"], min(timeout, 300), keep=WHOLE)
        o["available"] = parse_show(text).get("version", "") if code == 0 else ""
    return [o for o in out if o["available"] and o["installed"] and not o["installed"].startswith("<")]


def check_updates(list_ids: list[str], show_ids: list[str], timeout: int = 600, everything: bool = False) -> dict:
    """Which of these winget packages have a newer version, for the daily update check (no install, nothing changes).
    list_ids: installed for everyone. "winget list --upgrade-available" (as SYSTEM) lists them with the newer
    version; winget compares the versions itself. show_ids: installed only in a person's own profile, which SYSTEM's
    winget does not see: "winget show" gives the newest version, and the agent compares it with the version Windows
    lists. A package whose row winget shortened (a long ID or version) is asked with winget show too.
    everything: also every other app winget lists with a newer version ("all", see all_upgrades), for the apps
    that are not in the IO Store.
    {"ok", "message", "found": {id (lower case): {"installed", "available"}}, "newest": {id: version}, "seconds"}"""
    started = time.monotonic()
    exe = find_winget()
    if not exe:
        return {"ok": False, "message": "winget (App Installer) is not on this laptop.", "found": {}, "newest": {},
                "seconds": 0}
    want = {i.lower(): i for i in list_ids if i}
    ask_show = {i.lower(): i for i in show_ids if i}
    found: dict = {}
    every: list = []
    if want or everything:
        code, out = _run([exe, "list", "--upgrade-available", "--source", "winget", "--accept-source-agreements",
                          "--disable-interactivity"], timeout, keep=UPGRADES_WHOLE if everything else WHOLE)
        got = parse_upgrades(out)
        if code not in (0, WINGET_NO_PACKAGE) and not got["rows"]:
            return {"ok": False, "message": f"winget list ended with code {code} (0x{code & 0xFFFFFFFF:08X}).",
                    "found": {}, "newest": {}, "seconds": int(time.monotonic() - started), "output": out[-1500:]}
        if not got["table"] and not got["none"] and out.strip():
            ask_show.update(want)       # winget printed something else (another language): ask each package
        for r in got["rows"]:
            rid = r["id"].lower()
            key = rid if rid in want else None
            if key is None and rid.endswith("\u2026"):
                hits = [k for k in want if k.startswith(rid[:-1])]
                key = hits[0] if len(hits) == 1 else None
            if key is None:
                continue
            if r["cut"]:
                ask_show[key] = want[key]
            else:
                found[key] = {"installed": r["version"], "available": r["available"]}
        if everything:
            every = all_upgrades(exe, got["rows"], timeout)
    newest: dict = {}
    for key, wid in list(ask_show.items())[:UPDATE_SHOW_MAX]:
        if key in found:
            continue
        code, out = _run([exe, "show", "--id", wid, "--exact", "--source", "winget", "--accept-source-agreements",
                          "--disable-interactivity"], min(timeout, 300), keep=WHOLE)
        v = parse_show(out).get("version") if code == 0 else ""
        if v:
            newest[key] = v
    res = {"ok": True, "message": "", "found": found, "newest": newest, "seconds": int(time.monotonic() - started)}
    if everything:
        res["all"] = every
    return res


def winget_sites(winget_id: str, timeout: int = 120) -> list[str]:
    """The websites winget names for a package (its Homepage, then its Publisher Url), for the picture of an app
    with no icon in Windows and no website in its entry there. [] when winget does not know it."""
    exe = find_winget()
    if not exe or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,127}", winget_id or ""):
        return []
    code, out = _run([exe, "show", "--id", winget_id, "--exact", "--source", "winget", "--accept-source-agreements",
                      "--disable-interactivity"], timeout, keep=WHOLE)
    if code != 0:
        return []
    d = parse_show(out)
    return [u for u in (str(d.get("homepage") or "").strip(), str(d.get("publisher_url") or "").strip())
            if u.lower().startswith(("http://", "https://")) and len(u) <= 500]


def upgrade_winget(winget_id: str, timeout: int = 3600, on_progress=None) -> dict:
    """Update an app that is not in the IO Store to winget's newest version, as SYSTEM, silently (winget upgrade:
    it only updates; it never installs an app that is not there). on_progress as for install_winget."""
    exe = find_winget()
    if not exe:
        return {"ok": False, "exit_code": None, "problem": "no_winget",
                "message": "winget (App Installer) is not on this laptop."}
    progress = Progress()
    cmd = [exe, "upgrade", "--id", winget_id, "--exact", "--source", "winget", "--silent",
           "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]

    def seen(text: str) -> None:
        if progress.feed(text) and on_progress is not None:
            on_progress(progress.text)
    code, out = _run(cmd, timeout, seen)
    ok, message, problem = upgrade_answer(code, "machine")
    res = {"ok": ok, "exit_code": code, "message": message, "output": out, "steps": progress.steps(),
           "command": "winget " + " ".join(cmd[1:])}
    if not ok:
        res["problem"] = "start_failed" if out.startswith("The program could not be started") else problem
    return res


def install_file(path: str, extra_args: str = "", timeout: int = 3600) -> dict:
    """An .msi silently with msiexec, or an .exe with the silent options IT gave."""
    if path.lower().endswith(".msi"):
        log = path + ".log"
        # one command line, so properties IT gives like INSTALLDIR="C:\Program Files\X" reach msiexec as typed
        code, out = _run(f'msiexec.exe /i "{path}" /qn /norestart /l*v "{log}" {extra_args}'.strip(), timeout)
        ok, message = MSI_CODES.get(code, (False, f"The installer ended with code {code}."))
        try:
            with open(log, "r", encoding="utf-16", errors="replace") as f:
                lines = [x.strip() for x in f.readlines() if "error" in x.lower() or "return value 3" in x.lower()]
            out = "\n".join(lines[-8:]) or out
        except OSError:
            pass
        return {"ok": ok, "exit_code": code, "message": message, "output": out}
    code, out = _run(f'"{path}" {extra_args}'.strip(), timeout)
    ok, message = MSI_CODES.get(code, (False, f"The installer ended with code {code}."))
    return {"ok": ok, "exit_code": code, "message": message, "output": out}


def run_commands(lines: list[str], what: str = "setup", stop_on_error: bool = True, timeout_each: int = 900) -> dict:
    """IT's commands for an app ("setup after install", "before uninstall", "uninstall command"), one by one, as
    SYSTEM. Each runs through cmd.exe exactly as IT typed it (so %ProgramFiles% and quotes work). With
    stop_on_error it stops at the first command that does not end with 0 (or 3010: done, restart needed)."""
    failed, outputs = [], []
    for n, line in enumerate(lines, 1):
        code, out = _run(f'cmd.exe /d /s /c "{line}"', timeout_each)
        outputs.append(f"[{n}] exit {code}" + (f": {out}" if out else ""))
        if code not in (0, 3010):
            failed.append(n)
            if stop_on_error:
                return {"ok": False, "step": n, "exit_code": code, "output": "\n".join(outputs)[-2000:],
                        "message": f"{what} command {n} of {len(lines)} failed (code {code})"}
    plural = "s" if len(lines) != 1 else ""
    if failed:
        return {"ok": False, "step": failed[0], "output": "\n".join(outputs)[-2000:],
                "message": f"{what}: command{'s' if len(failed) > 1 else ''} {', '.join(map(str, failed))} of "
                           f"{len(lines)} did not end with 0"}
    return {"ok": True, "message": f"{what} done ({len(lines)} command{plural})", "output": "\n".join(outputs)[-2000:]}


def run_setup(lines: list[str], timeout_each: int = 900) -> dict:
    return run_commands(lines, "setup", True, timeout_each)


# --------------------------------------------------------------------------- uninstalls
def uninstall_winget(winget_id: str, timeout: int = 1800) -> dict:
    """Uninstall with winget, as SYSTEM, silently. "try_windows" in the answer: winget could not do it, use the
    installed-apps entry instead."""
    exe = find_winget()
    if not exe:
        return {"ok": False, "exit_code": None, "try_windows": True, "message": "winget is not on this laptop"}
    cmd = [exe, "uninstall", "--id", winget_id, "--exact", "--source", "winget", "--silent",
           "--accept-source-agreements", "--disable-interactivity"]
    code, out = _run(cmd, timeout)
    ok, message = WINGET_UNINSTALL_CODES.get(code, (False, f"winget ended with code {code} (0x{code & 0xFFFFFFFF:08X})."))  # noqa: E501
    return {"ok": ok, "exit_code": code, "message": message, "output": out,
            "try_windows": (code & 0xFFFFFFFF) in WINGET_TRY_WINDOWS}


def _exe_of(command: str) -> str:
    """The program a command line starts (quoted, or the longest start of it that is a file)."""
    c = command.strip()
    if c.startswith('"'):
        return c[1:].split('"', 1)[0]
    parts = c.split(" ")
    for n in range(len(parts), 0, -1):
        path = " ".join(parts[:n])
        if os.path.isfile(path):
            return path
    return parts[0] if parts else ""


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_ushort)]


_ACL_API = None


def _acl_api():
    """advapi32 calls for reading a file's permissions entry by entry. pywin32 cannot read some kinds of entries
    (for example the conditional ones on Windows' own app folders, type 9), so the raw entries are read here."""
    global _ACL_API
    if _ACL_API is None:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        vp = ctypes.POINTER(ctypes.c_void_p)
        adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, vp, vp, vp, vp, vp]
        adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
        adv.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, vp]
        adv.GetAce.restype = wintypes.BOOL
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, vp]
        adv.ConvertSidToStringSidW.restype = wintypes.BOOL
        adv.IsValidSid.argtypes = [ctypes.c_void_p]
        adv.IsValidSid.restype = wintypes.BOOL
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        _ACL_API = (adv, k32)
    return _ACL_API


def _sid_text(adv, k32, psid: int) -> str:
    if not psid or not adv.IsValidSid(psid):
        return ""
    out = ctypes.c_void_p()
    if not adv.ConvertSidToStringSidW(psid, ctypes.byref(out)) or not out.value:
        return ""
    try:
        return ctypes.wstring_at(out.value)
    finally:
        k32.LocalFree(out.value)


ALLOW_TYPES = (0, 5, 9, 11)         # allow, allow (object), allow (callback = conditional), allow (callback object)
DENY_TYPES = (1, 6, 10, 12)


def file_aces(path: str):
    """The owner and the permission entries of a file or folder: (owner SID, [(type, flags, mask, SID)]).
    The list is None when there is no list at all (everyone may do everything). None when it can't be read."""
    adv, k32 = _acl_api()
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT = 1; OWNER_SECURITY_INFORMATION = 1, DACL_SECURITY_INFORMATION = 4
    if adv.GetNamedSecurityInfoW(path, 1, 0x1 | 0x4, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                                 ctypes.byref(sd)) != 0:
        return None
    try:
        own = _sid_text(adv, k32, owner.value)
        if not dacl.value:
            return own, None
        count = ctypes.c_ushort.from_address(dacl.value + 4).value      # ACL: revision, sbz1, size, AceCount, sbz2
        entries = []
        for i in range(count):
            ace = ctypes.c_void_p()
            if not adv.GetAce(dacl.value, i, ctypes.byref(ace)) or not ace.value:
                return None
            head = _AceHeader.from_address(ace.value)
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            if head.AceType in (0, 1, 9, 10):                   # header, mask, then the SID
                sid = _sid_text(adv, k32, ace.value + 8)
            elif head.AceType in (5, 6, 11, 12):                # header, mask, flags, [2 GUIDs], then the SID
                flags = ctypes.c_uint32.from_address(ace.value + 8).value
                sid = _sid_text(adv, k32, ace.value + 12 + (16 if flags & 1 else 0) + (16 if flags & 2 else 0))
            else:
                sid = ""
            entries.append((head.AceType, head.AceFlags, mask, sid))
        return own, entries
    finally:
        if sd.value:
            k32.LocalFree(sd.value)


def writable_by_others(path: str) -> bool:
    """True when someone who is not SYSTEM or an administrator could change this file or folder (or when it
    can't be checked). Such a program must not be run as SYSTEM: that would give them SYSTEM rights.
    A conditional "allow" entry counts as if its condition were always true (the careful reading)."""
    try:
        got = file_aces(path)
    except (OSError, ValueError, AttributeError):
        return True
    if got is None:
        return True
    owner, entries = got
    if entries is None or owner not in SAFE_WRITERS:
        return True
    for ace_type, ace_flags, mask, sid in entries:
        if ace_type in DENY_TYPES:
            continue
        if ace_type not in ALLOW_TYPES:
            return True                                  # a kind of entry this check does not know: not safe
        if ace_flags & 0x8:                              # inherit-only: does not apply to this file or folder
            continue
        if mask & WRITE_RIGHTS and sid not in SAFE_WRITERS:
            return True
    return False


def uninstall_command(info: dict) -> dict:
    """How to uninstall an installed-apps entry (winsys.uninstall_info) silently:
    {"kind": "msi", "guid"} | {"kind": "exe", "command"} | {"kind": "none", "why"}."""
    for text in (info.get("quiet") or "", info.get("uninstall") or ""):
        m = MSIEXEC_RE.match(text)
        if m:
            return {"kind": "msi", "guid": m.group(1).upper()}
    if info.get("msi") and GUID_RE.fullmatch(info.get("subkey") or ""):
        return {"kind": "msi", "guid": info["subkey"].upper()}
    quiet = info.get("quiet") or "" or silent_from(info.get("uninstall") or "")
    if not quiet:
        return {"kind": "none", "why": f"{info.get('name') or 'This app'} has no silent uninstaller"}
    exe = os.path.expandvars(_exe_of(quiet))
    if not os.path.isfile(exe):
        return {"kind": "none", "why": f"The uninstaller of {info.get('name') or 'this app'} is missing ({exe})"}
    if writable_by_others(exe) or writable_by_others(os.path.dirname(exe)):
        return {"kind": "none", "why": f"The uninstaller of {info.get('name') or 'this app'} is in a folder that "
                                       "people without admin rights can change, so it is not run as SYSTEM"}
    return {"kind": "exe", "command": quiet}


def uninstall_entry(key: str, timeout: int = 1800) -> dict:
    """Uninstall one installed-apps entry (from machine_apps), silently, as SYSTEM."""
    from .winsys import uninstall_info
    info = uninstall_info(key)
    if info is None:
        return {"ok": True, "gone": True, "exit_code": None, "message": "It was not installed any more", "output": ""}
    how = uninstall_command(info)
    if how["kind"] == "msi":
        code, out = _run(f"msiexec.exe /x {how['guid']} /qn /norestart", timeout)
        ok, message = MSI_UNINSTALL_CODES.get(code, (False, f"Windows Installer ended with code {code}."))
    elif how["kind"] == "exe":
        code, out = _run(how["command"], timeout)
        ok, message = EXE_UNINSTALL_CODES.get(code, (False, f"The app's uninstaller ended with code {code}."))
    else:
        return {"ok": False, "exit_code": None, "no_silent": True, "output": "",
                "message": how["why"] + ". IT can add an uninstall command for this app in the panel (IO Store, Change)."}
    return {"ok": ok, "exit_code": code, "message": message, "output": out, "how": how["kind"]}


FAMILY_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)
FULL_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[0-9.]{7,23}_[A-Za-z0-9]{0,10}_[A-Za-z0-9.\-~]{0,40}_[a-z0-9]{13}$",
                     re.IGNORECASE)


def remove_package(family: str, full: str, timeout: int = 900) -> dict:
    """Uninstall an app package (Microsoft Store-type app) installed for everyone, as SYSTEM: no longer added for
    new people (Remove-AppxProvisionedPackage), and removed for every person who has it (Remove-AppxPackage
    -AllUsers)."""
    if not FAMILY_RE.match(family or "") or not FULL_RE.match(full or ""):
        return {"ok": False, "exit_code": None, "message": "This is not an app package.", "output": ""}
    script = ("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              f"Get-AppxProvisionedPackage -Online | Where-Object {{ $_.PackageName -eq '{full}' }} | "
              "Remove-AppxProvisionedPackage -Online | Out-Null;"
              f"Get-AppxPackage -AllUsers | Where-Object {{ $_.PackageFamilyName -eq '{family}' }} | "
              "Remove-AppxPackage -AllUsers")
    code, out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                      script], timeout)
    ok = code == 0
    return {"ok": ok, "exit_code": code, "how": "package", "output": out,
            "message": "Uninstalled for everyone" if ok else f"Windows did not remove the app package (code {code})."}


SID_ARG_RE = re.compile(r"^S-1-[0-9-]{5,120}$", re.IGNORECASE)


def remove_family(family: str, sid: str = "", timeout: int = 900) -> dict:
    """IT uninstalls a Microsoft Store-type app (app package) from the laptop's page in the panel, as SYSTEM.

    Without sid: for everyone (as Settings > Apps for each person), and no longer added for new people. With sid:
    for that one person only (Remove-AppxPackage -User), also when they are not signed in. Exit code 0: removed or
    not there; 3: Windows still lists it afterwards."""
    if not FAMILY_RE.match(family or "") or (sid and not SID_ARG_RE.match(sid)):
        return {"ok": False, "exit_code": None, "message": "This is not an app package.", "output": ""}
    name, pub = family.rsplit("_", 1)
    if sid:
        script = ("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                  f"$f='{family}';$u='{sid.upper()}';"
                  "$p=@(Get-AppxPackage -User $u | Where-Object { $_.PackageFamilyName -eq $f });"
                  "if($p.Count -eq 0){exit 0};"
                  "foreach($x in $p){ Remove-AppxPackage -Package $x.PackageFullName -User $u };"
                  "if(@(Get-AppxPackage -User $u | Where-Object { $_.PackageFamilyName -eq $f }).Count -gt 0){exit 3}")
    else:
        script = ("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                  f"$f='{family}';$n='{name}';$pub='{pub}';"
                  "Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $n -and "
                  "$_.PackageName -like ('*_' + $pub) } | Remove-AppxProvisionedPackage -Online | Out-Null;"
                  "$p=@(Get-AppxPackage -AllUsers | Where-Object { $_.PackageFamilyName -eq $f });"
                  "if($p.Count -eq 0){exit 0};"
                  "foreach($x in $p){ Remove-AppxPackage -Package $x.PackageFullName -AllUsers };"
                  "if(@(Get-AppxPackage -AllUsers | Where-Object { $_.PackageFamilyName -eq $f -and "
                  "@($_.PackageUserInformation | Where-Object { $_.InstallState -eq 'Installed' }).Count -gt 0 }).Count "
                  "-gt 0){exit 3}")
    code, out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                      script], timeout)
    if code == 0:
        return {"ok": True, "exit_code": 0, "how": "package", "output": out,
                "message": "Uninstalled for this person" if sid else "Uninstalled for everyone"}
    text = " ".join(str(out or "").split())[-240:]
    return {"ok": False, "exit_code": code, "how": "package", "output": out,
            "message": ("Windows still lists the app package after removing it. A restart may finish it" if code == 3
                        else f"Windows did not remove the app package (code {code}): {text or 'no reason given'}")}


# --------------------------------------------------------------------------- Administrators group
def _admins_group() -> str:
    return win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(ADMINS_SID))[0]


def backstop_task_set(xml: str) -> tuple[bool, str]:
    """The second clean-up of admin time (backstop.py): make or replace its scheduled task."""
    from . import backstop
    return backstop.task_set(backstop.TASK_NAME, xml)


def backstop_task_exists() -> bool:
    from . import backstop
    return backstop.task_exists(backstop.TASK_NAME)


def backstop_task_delete() -> bool:
    from . import backstop
    return backstop.task_delete(backstop.TASK_NAME)


def admin_add(sid: str) -> bool:
    """Add an account (by SID) to Administrators. False when it already was a member."""
    try:
        win32net.NetLocalGroupAddMembers(None, _admins_group(), 0,
                                         [{"sid": win32security.ConvertStringSidToSid(sid)}])
        return True
    except pywintypes.error as exc:
        if exc.winerror == ERROR_MEMBER_IN_ALIAS:
            return False
        raise


def admin_remove(sid: str) -> bool:
    """Remove a member (by SID) from Administrators. False when it was not a member.

    Works by SID, so it also removes Entra ID accounts and accounts Windows can no longer name."""
    convert = ctypes.windll.advapi32.ConvertStringSidToSidW
    convert.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    convert.restype = wintypes.BOOL
    free = ctypes.windll.kernel32.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    psid = ctypes.c_void_p()
    if not convert(sid, ctypes.byref(psid)):
        raise ctypes.WinError()
    try:
        members = (ctypes.c_void_p * 1)(psid.value)   # LOCALGROUP_MEMBERS_INFO_0: one PSID
        fn = ctypes.windll.netapi32.NetLocalGroupDelMembers
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        rc = fn(None, _admins_group(), 0, members, 1)
        if rc == ERROR_MEMBER_NOT_IN_ALIAS:
            return False
        if rc != 0:
            raise OSError(rc, f"Windows could not remove the member (error {rc}).")
        return True
    finally:
        free(psid)


# --------------------------------------------------------------------------- programs
def pids() -> list[int]:
    return [p for p in win32process.EnumProcesses() if p not in (0, 4)]


def _image_path(handle) -> str:
    fn = ctypes.windll.kernel32.QueryFullProcessImageNameW
    fn.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    fn.restype = wintypes.BOOL
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(1024)
    if fn(int(handle), 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def process_info(pid: int) -> dict | None:
    """Name, path, start time, owner and whether it runs with admin rights. None when it cannot be read."""
    try:
        h = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    except pywintypes.error:
        return None
    try:
        path = _image_path(h)
        created = win32process.GetProcessTimes(h)["CreationTime"]
        sid, elevated = "", False
        try:
            tok = win32security.OpenProcessToken(h, win32con.TOKEN_QUERY)
            try:
                sid = win32security.ConvertSidToStringSid(
                    win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
                elevated = bool(win32security.GetTokenInformation(tok, win32security.TokenElevation))
            finally:
                tok.Close()
        except pywintypes.error:
            pass
        return {"pid": pid, "name": os.path.basename(path).lower() if path else "", "path": path,
                "created": int(created.timestamp()) if hasattr(created, "timestamp") else 0,
                "sid": sid, "elevated": elevated}
    except pywintypes.error:
        return None
    finally:
        h.Close()


def process_cmdline(pid: int) -> str:
    """The command line of a process (WMI; call inside `with com():`)."""
    rows = wmi_query(r"root\cimv2", f"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {int(pid)}")
    return str((rows[0].get("CommandLine") if rows else "") or "")


def stop_process(pid: int) -> bool:
    try:
        h = win32api.OpenProcess(PROCESS_TERMINATE, False, pid)
    except pywintypes.error:
        return False
    try:
        win32api.TerminateProcess(h, 1)
        return True
    except pywintypes.error:
        return False
    finally:
        h.Close()


def session_of(pid: int) -> int | None:
    """The Windows session a process runs in (0: services; 1 and up: people signed in). None when unknown."""
    fn = ctypes.windll.kernel32.ProcessIdToSessionId
    fn.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    fn.restype = wintypes.BOOL
    out = wintypes.DWORD(0)
    return int(out.value) if fn(int(pid), ctypes.byref(out)) else None


def programs_in(folders: list[str]) -> list[dict]:
    """Programs people have open (in a person's session, not services) whose program file is inside one of these
    folders: [{"pid", "path", "name", "session", "sid"}]. An installer stops and starts its own services itself."""
    prefixes = [str(f).rstrip("\\").lower() + "\\" for f in folders if f]
    if not prefixes:
        return []
    out = []
    for pid in pids():
        sess = session_of(pid)
        if not sess:
            continue
        info = process_info(pid)
        path = str((info or {}).get("path") or "")
        if path and any(path.lower().startswith(p) for p in prefixes):
            out.append({"pid": pid, "path": path, "name": os.path.basename(path), "session": sess,
                        "sid": str(info.get("sid") or "")})
    return out


def running_as() -> str:
    """The account the agent runs as (SYSTEM in production)."""
    try:
        tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
        if sid == SYSTEM_SID:
            return "SYSTEM"
        name, domain, _t = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
        return f"{domain}\\{name}"
    except pywintypes.error:
        return "unknown"
