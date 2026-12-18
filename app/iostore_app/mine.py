"""Uninstall an app that is installed only in the person's own profile (Windows only).

Such an app was installed without admin rights, so Windows needs no admin rights to remove it either. It is
uninstalled by the IO Store app itself, as the person, never by the agent as SYSTEM: the person can change the
uninstall command of an app in their own profile, so running it as SYSTEM would give them SYSTEM's rights.

The entry comes from the person's own part of the registry (HKEY_CURRENT_USER), named by the agent's key
u:<the person's SID>:<entry>. Windows Installer apps are removed with msiexec /x (a small progress window, no
questions); other apps with their quiet uninstall command, or a known silent form (Inno Setup, Chrome);
otherwise the app's own uninstaller opens and the person answers it. Done means: the entry is gone.

A Microsoft Store-type app (an app package, key u:<SID>:pkg:<family>) is removed for this person only
(Remove-AppxPackage, as them), as Settings > Apps does. Done means: it is no longer in their package list.

The IO Store never shows Windows' admin window: an uninstaller whose program asks for admin rights (its manifest:
peinfo.py) is not started. The person is told to ask for admin time, or IT.
"""

from __future__ import annotations

import re
import subprocess
import time
import winreg

import win32api
import win32security

from . import peinfo

UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
KEY_RE = re.compile(r"^u:(s-1-[0-9-]+):([^\\/]{1,190})$", re.IGNORECASE)
GUID_RE = re.compile(r"\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}", re.IGNORECASE)
MSIEXEC_RE = re.compile(r"msiexec(?:\.exe)?\"?\s+/[IX]\s*\"?(\{[0-9A-F-]{36}\})", re.IGNORECASE)
INNO_RE = re.compile(r"\\unins\d{3}\.exe\"?$", re.IGNORECASE)
CHROMIUM_RE = re.compile(r"\\setup\.exe\"?\s.*--uninstall\b", re.IGNORECASE)
FAMILY_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)
RUN_SECONDS = 30 * 60
GONE_SECONDS = 90


def my_sid() -> str:
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])


def _values(sub: str) -> dict | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL + "\\" + sub) as k:
            out = {}
            i = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[name] = value
                i += 1
            return out
    except OSError:
        return None


def command(sub: str, v: dict) -> tuple[str, str]:
    """(command line, how): how is msi, quiet or window (the app's own uninstaller opens)."""
    quiet = str(v.get("QuietUninstallString") or "").strip()
    plain = str(v.get("UninstallString") or "").strip()
    for text in (quiet, plain):
        m = MSIEXEC_RE.search(text)
        if m:
            return f"msiexec.exe /x {m.group(1).upper()} /passive /norestart", "msi"
    if v.get("WindowsInstaller") == 1 and GUID_RE.fullmatch(sub):
        return f"msiexec.exe /x {sub.upper()} /passive /norestart", "msi"
    if quiet:
        return quiet, "quiet"
    if INNO_RE.search(plain):
        return f"{plain} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART", "quiet"
    if CHROMIUM_RE.search(plain):
        return (plain if "--force-uninstall" in plain.lower() else f"{plain} --force-uninstall"), "quiet"
    return plain, "window"


def program_of(cmd: str) -> str:
    """The program a command line starts: '"C:\\x\\unins000.exe" /SILENT' -> C:\\x\\unins000.exe."""
    t = (cmd or "").strip()
    if t.startswith('"'):
        end = t.find('"', 1)
        return t[1:end] if end > 0 else ""
    m = re.match(r"^([A-Za-z]:\\.*?\.exe)(?=$|\s)", t, re.IGNORECASE)
    return m.group(1) if m else t.split(" ", 1)[0]


def uninstall(key: str, log, silent: bool = False) -> dict:
    """Uninstall the entry as the person. Answers like the agent: {"ok", "error"|"message", "code"}.

    silent: IT asked from the panel, so an uninstaller that only has a window (questions) is not started."""
    m = KEY_RE.match(str(key or ""))
    if not m:
        log.warning("Not uninstalling %s: it is not an app in the person's own profile", str(key or "")[:120])
        return {"ok": False, "error": "This is not an app in your own profile.", "code": "bad_key"}
    if m.group(1).lower() != my_sid().lower():
        log.warning("Not uninstalling %s: it belongs to another person on this laptop", key)
        return {"ok": False, "error": "This app belongs to another person on this laptop.", "code": "not_mine"}
    sub = m.group(2)
    if sub.lower().startswith("pkg:"):
        return uninstall_package(sub[len("pkg:"):], log)
    v = _values(sub)
    if v is None or not v.get("DisplayName"):
        log.info("%s: it was not installed in the person's own profile any more", sub)
        return {"ok": True, "message": "It was not installed any more."}
    name = str(v["DisplayName"])[:200]
    cmd, how = command(sub, v)
    if not cmd:
        log.warning("Not uninstalling %s: it has no uninstall command", name)
        return {"ok": False, "error": f"{name} has no uninstaller. Ask IT.", "code": "no_uninstaller"}
    if silent and how == "window":
        log.info("Not uninstalling %s for IT: its uninstaller has no silent form (it opens a window)", name)
        return {"ok": False, "code": "no_silent",
                "error": f"{name} has no silent uninstaller, so IT can't remove it without someone at the laptop. The "
                         "person can uninstall it themselves (no admin rights needed): IO Store, My apps."}
    if how != "msi" and peinfo.asks_admin(program_of(cmd)):
        log.info("Not uninstalling %s: its uninstaller asks for admin rights (no admin window from the IO Store)", name)
        return {"ok": False, "code": "needs_admin",
                "error": f"The uninstaller of {name} asks for admin rights, so the IO Store does not start it (it never "
                         "shows Windows' admin window). Ask for admin time to remove it, or ask IT."}
    log.info("Uninstalling %s from the person's own profile (%s): %s", name, how, cmd[:200])
    try:
        proc = subprocess.Popen(cmd, creationflags=0x08000000 if how != "window" else 0)
    except OSError as exc:
        log.warning("The uninstaller of %s could not be started: %s", name, exc)
        return {"ok": False, "error": f"The uninstaller of {name} could not be started ({exc.strerror or exc}).",
                "code": "start_failed"}
    try:
        code = proc.wait(timeout=RUN_SECONDS)
    except subprocess.TimeoutExpired:
        log.warning("The uninstaller of %s did not finish within 30 minutes", name)
        return {"ok": False, "error": f"The uninstaller of {name} did not finish within 30 minutes.", "code": "timeout"}
    log.info("The uninstaller of %s ended (exit code %s): waiting until Windows no longer lists it", name, code)
    end = time.monotonic() + GONE_SECONDS            # some uninstallers start a copy of themselves and end at once
    while time.monotonic() < end:
        if _values(sub) is None:
            log.info("%s uninstalled from the person's own profile (exit code %s)", name, code)
            return {"ok": True, "message": f"{name} is uninstalled."}
        time.sleep(2)
    log.warning("%s is still installed after its uninstaller ended (exit code %s)", name, code)
    if how == "window":
        return {"ok": False, "error": f"{name} is still installed. If its uninstaller asked a question, answer it "
                                      "and try again.", "code": "still_there"}
    return {"ok": False, "error": f"{name} is still installed (its uninstaller ended with code {code}). Restart the "
                                  "laptop and look again, or ask IT.", "code": "still_there"}


def _package(family: str) -> dict | None:
    from . import apppackages
    for a in apppackages.person_packages(my_sid(), own=True):
        if a["family"] == family.lower():
            return a
    return None


def uninstall_package(family: str, log) -> dict:
    """Remove a Microsoft Store-type app (app package) for this person only, as them."""
    if not FAMILY_RE.match(family or ""):
        return {"ok": False, "error": "This is not an app on this laptop.", "code": "bad_key"}
    a = _package(family)
    if a is None:
        return {"ok": True, "message": "It was not installed any more."}
    name = a["name"]
    script = ("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              f"$p=@(Get-AppxPackage -PackageTypeFilter Main | Where-Object {{ $_.PackageFamilyName -eq "
              f"'{a['family_name']}' }});if($p.Count -eq 0){{exit 0}};$p | Remove-AppxPackage")
    log.info("Uninstalling %s (app package %s) for this person", name, a["family_name"])
    try:
        res = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                              "-Command", script], capture_output=True, timeout=RUN_SECONDS, creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"{name} could not be uninstalled ({type(exc).__name__}).", "code": "start_failed"}
    end = time.monotonic() + GONE_SECONDS
    while time.monotonic() < end:
        if _package(family) is None:
            log.info("%s uninstalled for this person", name)
            return {"ok": True, "message": f"{name} is uninstalled."}
        time.sleep(2)
    text = " ".join(((res.stderr or b"") + (res.stdout or b"")).decode("utf-8", "replace").split())[:200]
    log.warning("%s is still installed after Remove-AppxPackage (code %s): %s", name, res.returncode, text)
    return {"ok": False, "error": f"{name} is still installed. Windows said: {text or 'nothing'}. Ask IT.",
            "code": "still_there"}
