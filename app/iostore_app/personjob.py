"""Install, uninstall or update an app for this person only, as them (Windows only).

Some apps install only into a person's own profile (for example Postman): winget installs such an app for the
account that runs it, so the agent (SYSTEM) can't do it for the person. IT marks these apps "Only the person who
asks" in the panel. When such a request is approved, the agent hands the job to this person's IO Store app: the
small icon next to the clock sees it in the agent's status, and this file runs winget as the person, with no
admin rights (winget install --scope user), tells the agent what to show (Getting ready, Downloading 45 MB of
150 MB, Installing) and how it ended. The agent answers the server; nothing here talks to the server.

Only the job's own person can run it (the agent checks the account of the caller), and the winget ID and the
options come from IT (through the server and the agent), never from this computer.

The same way, it updates an app in the person's own profile that is not in the IO Store (winget upgrade --scope
user), and reads which apps in their profile have a newer version (list_upgrades: winget list --upgrade-available
--scope user), so the IO Store app's Updates page offers them too. SYSTEM's winget can't see a person's own apps.

When the agent updated an app in the person's own profile for everyone instead (it never runs an installer that could
show Windows' admin window), it asks this file to remove the person's own older copy (remove_own: mine.py, as them).

And when IT installs a Microsoft Store-type app (an app package) for everyone, Windows adds it for each person only
when they next sign in: register() adds it for the person signed in now (Add-AppxPackage -RegisterByFamilyName, as
them, no admin rights). The package is already on the laptop; nothing is downloaded.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time

CREATE_NO_WINDOW = 0x08000000
RUN_SECONDS = 60 * 60
PROGRESS_SECONDS = 2.0
STOP_CHECK_SECONDS = 4.0      # while winget runs, the agent is asked at least this often whether Cancel was pressed
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$")
_SIZE = re.compile(r"(\d+(?:\.\d+)?)\s*(KB|MB|GB)\s*/\s*(\d+(?:\.\d+)?)\s*(KB|MB|GB)", re.IGNORECASE)
_BAR = re.compile(r"^[-\\|/ \u2588\u2592\u2591.]+$")
_PERCENT = re.compile(r"(?:^|[\s\u2588\u2592\u2591])(\d{1,3})\s?%\s*$")
LABELS = {"ready": "Getting ready", "download": "Downloading", "verify": "Checking the download",
          "install": "Installing", "uninstall": "Uninstalling"}
FAMILY_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)
REGISTER_SECONDS = 5 * 60
LIST_SECONDS = 10 * 60
LIST_MAX = 256 * 1024             # what winget list printed (the end is kept)
EXPORT_MAX = 2 * 1024 * 1024


def signed32(code: int) -> int:
    code = int(code) & 0xFFFFFFFF
    return code - 0x100000000 if code > 0x7FFFFFFF else code


def _mb(value: str, unit: str) -> float:
    v = float(value)
    return {"KB": v / 1024, "MB": v, "GB": v * 1024}[unit.upper()]


def _size_text(mb: float) -> str:
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{mb:.0f} MB" if mb >= 1 else "less than 1 MB"


class Progress:
    """The same reading of winget's output as the agent's (wingettext.Progress): the step it is in, and how long
    each step took."""

    def __init__(self, first: str = "ready", clock=time.monotonic):
        self.clock = clock
        self.phase = first
        self.marks = [(first, clock())]
        self.done_mb = self.total_mb = 0.0
        self.percent: int | None = None
        self.text = LABELS[first]
        self._rest = ""

    def _go(self, phase: str) -> None:
        if phase != self.phase:
            self.phase = phase
            self.percent = None
            self.marks.append((phase, self.clock()))

    def feed(self, chunk: str) -> bool:
        before = self.text
        parts = re.split(r"[\r\n]", self._rest + (chunk or ""))
        self._rest = parts.pop() if parts else ""
        for line in parts + ([self._rest] if _SIZE.search(self._rest) or _PERCENT.search(self._rest) else []):
            s = line.strip()
            pc = _PERCENT.search(s) if s else None
            if pc and self.phase in ("install", "uninstall") and not _SIZE.search(s):
                self.percent = min(100, int(pc.group(1)))
                continue
            if not s or _BAR.match(s):
                continue
            low = s.lower()
            m = _SIZE.search(s)
            if m and self.phase in ("ready", "download"):
                self._go("download")
                self.done_mb, self.total_mb = _mb(m.group(1), m.group(2)), _mb(m.group(3), m.group(4))
            elif low.startswith("downloading "):
                self._go("download")
            elif "verified installer hash" in low:
                self._go("verify")
            elif low.startswith("starting package install"):
                self._go("install")
            elif low.startswith("starting package uninstall"):
                self._go("uninstall")
        if self.phase == "download" and self.total_mb:
            self.text = f"Downloading {_size_text(self.done_mb)} of {_size_text(self.total_mb)}"
        elif self.phase in ("install", "uninstall") and self.percent is not None:
            self.text = f"{LABELS[self.phase]} {self.percent}%"
        else:
            self.text = LABELS.get(self.phase, "Working")
        return self.text != before

    def steps(self) -> list[dict]:
        end = self.clock()
        out = []
        for i, (phase, t) in enumerate(self.marks):
            stop = self.marks[i + 1][1] if i + 1 < len(self.marks) else end
            out.append({"step": LABELS.get(phase, phase), "seconds": max(0, int(round(stop - t)))})
        return out


def tail(text: str, lines: int = 15) -> str:
    out = []
    for line in re.split(r"[\r\n]+", text or ""):
        line = line.strip()
        if line and not _BAR.match(line) and not re.search(r"\d+(\.\d+)? [KMG]B / ", line):
            out.append(line[:300])
    return "\n".join(out[-lines:])


def find_winget() -> str | None:
    """winget for this person: its App Installer alias in their WindowsApps folder."""
    exe = shutil.which("winget")
    if exe:
        return exe
    local = os.environ.get("LOCALAPPDATA", "")
    path = os.path.join(local, "Microsoft", "WindowsApps", "winget.exe") if local else ""
    return path if path and os.path.exists(path) else None


def command(exe: str, job: dict) -> list[str]:
    wid = str(job.get("winget_id") or "")
    if job.get("action") == "upgrade":
        return [exe, "upgrade", "--id", wid, "--exact", "--source", "winget", "--scope", "user", "--silent",
                "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
    if job.get("action") == "uninstall":
        return [exe, "uninstall", "--id", wid, "--exact", "--source", "winget", "--scope", "user", "--silent",
                "--accept-source-agreements", "--disable-interactivity"]
    cmd = [exe, "install", "--id", wid, "--exact", "--source", "winget", "--scope", "user", "--silent",
           "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
    args = str(job.get("args") or "")
    return cmd + (split_args(args) if args else [])


def split_args(text: str) -> list[str]:
    """IT's install options, split the way Windows splits a command line (rc.38; the same as the agent's): spaces
    separate options except inside double quotes, and the quotes are taken away, so --override "a b c" reaches
    winget as one option without quotes. Backslashes stay as they are."""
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


def _kill_tree(pid: int) -> None:
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=60,
                       creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass


def remove_own(job: dict, ask, log, uninstall=None) -> dict:
    """Remove an app in the person's own profile, as them: their own older copy after the agent updated the app for
    everyone, or an app IT uninstalls from the laptop's page in the panel (silent: never its uninstaller's window).
    exit_code 0: removed; 740: its uninstaller asks for admin rights (not started); 1: not removed."""
    jid = job.get("id")
    if uninstall is None:
        from .mine import uninstall
    key = str(job.get("key") or "")
    r = uninstall(key, log, silent=True) if job.get("silent") else uninstall(key, log)
    code = 0 if r.get("ok") else 740 if r.get("code") == "needs_admin" else 1
    result = {"id": jid, "exit_code": code, "output": str(r.get("message") or r.get("error") or "")[:400]}
    ask("person_job_done", result)
    return result


def run(job: dict, ask, log, popen=subprocess.Popen, winget=find_winget, seconds: int = RUN_SECONDS) -> dict:
    """Run one job the agent handed to this person. ask(op, data) talks to the agent. Returns what was sent."""
    jid = job.get("id")
    own = job.get("action") == "remove_own"            # an entry of the person's own apps: no winget ID needed
    if not isinstance(jid, int) or (not own and not ID_RE.match(str(job.get("winget_id") or ""))):
        return {}
    started = ask("person_job_start", {"id": jid})
    if not started.get("ok"):
        log.info("Job %s is not waiting for this person any more", jid)
        return {}
    if job.get("action") == "remove_own":
        return remove_own(job, ask, log)
    name = str(job.get("name") or job.get("winget_id"))
    exe = winget()
    if not exe:
        result = {"id": jid, "exit_code": None, "no_winget": True,
                  "output": "winget (App Installer) was not found for this person."}
        ask("person_job_done", result)
        return result
    progress = Progress("uninstall" if job.get("action") == "uninstall" else "ready")
    log.info("%s %s for this person (winget, as them)", {"uninstall": "Uninstalling", "upgrade": "Updating"}.get(
        str(job.get("action")), "Installing"), name)
    fd, path = tempfile.mkstemp(prefix="iostore-person-", suffix=".txt")
    cancelled = False
    chunks: list[bytes] = []
    code = None
    told = 0.0
    try:
        with os.fdopen(fd, "wb") as out, open(path, "rb") as rd:
            try:
                proc = popen(command(exe, job), stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             creationflags=CREATE_NO_WINDOW)
            except OSError as exc:
                result = {"id": jid, "exit_code": None, "output": f"winget could not be started: {exc}"}
                ask("person_job_done", result)
                return result
            end = time.monotonic() + seconds
            while True:
                try:
                    code = proc.wait(1)
                except subprocess.TimeoutExpired:
                    code = None
                new = rd.read()
                if new:
                    chunks.append(new)
                fed = bool(new) and progress.feed(new.decode("utf-8", "replace"))
                if code is None and ((fed and time.monotonic() - told >= PROGRESS_SECONDS)
                                     or time.monotonic() - told >= STOP_CHECK_SECONDS):
                    # the progress for the page, and at least every few seconds: was Cancel pressed? (rc.39)
                    told = time.monotonic()
                    if ask("person_job_progress", {"id": jid, "text": progress.text}).get("stop") is True:
                        _kill_tree(proc.pid)
                        chunks.append(b"\nCancelled.")
                        cancelled = True
                        code = -1
                        break
                if code is not None:
                    break
                if time.monotonic() >= end:
                    _kill_tree(proc.pid)
                    chunks.append(f"\nStopped after {seconds // 60} minutes without finishing.".encode())
                    code = -1
                    break
            rest = rd.read()
            if rest:
                chunks.append(rest)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    result = {"id": jid, "exit_code": signed32(code), "steps": progress.steps(),
              "output": tail(b"".join(chunks).decode("utf-8", "replace"))}
    if cancelled:
        result["cancelled"] = True
    log.info("%s for this person ended with code %s", name, result["exit_code"])
    ask("person_job_done", result)
    return result


def _capture(cmd: list[str], seconds: int, popen=subprocess.Popen) -> tuple[int | None, str]:
    """Run a program as this person and return (exit code, what it printed). Its output goes to a file, not a pipe."""
    fd, path = tempfile.mkstemp(prefix="iostore-list-", suffix=".txt")
    try:
        with os.fdopen(fd, "wb") as out:
            try:
                proc = popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             creationflags=CREATE_NO_WINDOW)
            except OSError as exc:
                return None, f"winget could not be started: {exc}"
            try:
                code = proc.wait(seconds)
            except subprocess.TimeoutExpired:
                _kill_tree(proc.pid)
                return None, f"Stopped after {seconds // 60} minutes without finishing."
        with open(path, "rb") as f:
            data = f.read()
        return signed32(code), data[-LIST_MAX:].decode("utf-8", "replace")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def list_upgrades(token: str, ask, log, popen=subprocess.Popen, winget=find_winget, seconds: int = LIST_SECONDS) -> dict:
    """Which apps in this person's own profile have a newer version: winget list --upgrade-available --scope user,
    as them. When winget shortened an ID, winget export gives the whole one. The agent reads what winget printed,
    keeps it for this person, and the IO Store app's Updates page offers the updates. Returns what was sent."""
    exe = winget()
    if not exe:
        result = {"token": token, "exit_code": None, "no_winget": True, "list": ""}
        ask("person_updates", result)
        return result
    started = time.monotonic()
    code, text = _capture([exe, "list", "--upgrade-available", "--source", "winget", "--scope", "user",
                           "--accept-source-agreements", "--disable-interactivity"], seconds, popen)
    result = {"token": token, "exit_code": code, "list": text}
    if "\u2026" in text:
        fd, path = tempfile.mkstemp(prefix="iostore-export-", suffix=".json")
        os.close(fd)
        try:
            _capture([exe, "export", "-o", path, "--include-versions", "--source", "winget",
                      "--accept-source-agreements", "--disable-interactivity"], seconds, popen)
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                result["export"] = f.read(EXPORT_MAX)
        except OSError:
            pass
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    log.info("Read the updates of this person's own apps in %d s (winget ended with %s)",
             int(time.monotonic() - started), code)
    ask("person_updates", result)
    return result


def register(item: dict, ask, log, run=subprocess.run) -> dict:
    """Add an app package that IT installed for everyone for this person now (as them). Tells the agent how it went
    (person_registered)."""
    family, token = str(item.get("family") or ""), str(item.get("token") or "")
    if not FAMILY_RE.match(family):
        return {"ok": False, "message": "not an app package"}
    script = ("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              f"Add-AppxPackage -RegisterByFamilyName -MainPackage '{family}'")
    try:
        res = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                  capture_output=True, timeout=REGISTER_SECONDS, creationflags=CREATE_NO_WINDOW)
        ok = res.returncode == 0
        text = ((res.stderr or b"") + (res.stdout or b"")).decode("utf-8", "replace").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        ok, text = False, f"PowerShell did not finish ({type(exc).__name__})"
    message = "added" if ok else (" ".join(text.split())[:300] or "Windows did not add it")
    log.info("App package %s %s for this person%s", family, "added" if ok else "not added",
             "" if ok else f": {message}")
    ask("person_registered", {"family": family, "token": token, "ok": ok, "message": message})
    return {"ok": ok, "message": message}
