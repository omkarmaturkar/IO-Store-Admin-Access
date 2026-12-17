"""Whether an app is open, before the IO Store updates it (work.py: updates that wait for the app to close).

A desktop app's installer writes over the files in the app's folder, and Windows keeps the files of a running
program locked. So, like the Microsoft Store, the IO Store does not update an app that is open: the update waits,
and runs the moment the app is closed (or when the person clicks Close and update, or at IT's deadline).

An app is open when a program in one of its folders runs in a person's session (services, in session 0, are left
to the installer, which stops and starts its own). Its folders come from its entry in Windows' list of installed
apps: the install folder, the folder of its icon file and of its uninstaller (never Windows' own folders, a
folder shared by many apps like Program Files, a user's profile or AppData folder, or an installer cache), and
for an app package its package folder.
"""

from __future__ import annotations

import ntpath
import os
import re

FOLDERS_MAX = 4
LOCAL_RE = re.compile(r"^[a-z]:\\", re.IGNORECASE)
# folders many apps share: an app's own folder is below them, never one of them
SHARED = re.compile(
    r"^[a-z]:(\\(program files( \(x86\))?(\\common files)?|programdata(\\microsoft)?"
    r"|users(\\[^\\]+(\\appdata(\\(local|roaming|locallow)(\\(programs|microsoft|temp|packages))?)?"
    r"|\\(desktop|documents|downloads|onedrive[^\\]*))?)?|tools|apps|program files\\windowsapps))?$",
    re.IGNORECASE)
NEVER = re.compile(r"\\(package cache|installer|temp|tmp|windowsapps\\microsoft\.desktopappinstaller_[^\\]*)(\\|$)",
                   re.IGNORECASE)
NOT_THE_APP = re.compile(r"^(msiexec|rundll32|regsvr32|cmd|powershell|wscript|cscript)\.exe$", re.IGNORECASE)


def _windows_dir() -> str:
    return (os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows").rstrip("\\").lower()


def is_app_folder(folder: str) -> bool:
    """A folder that holds one app's files (not Windows' own, not shared by many apps, not an installer cache)."""
    f = ntpath.normpath(str(folder or "").strip().strip('"')).rstrip("\\")
    if not LOCAL_RE.match(f + "\\") or f.startswith("\\\\") or len(f) < 4:
        return False
    low = f.lower()
    win = _windows_dir()
    if low == win or low.startswith(win + "\\"):
        return False
    return not SHARED.match(f) and not NEVER.search(f)


def _path_of(text: str) -> str:
    """The program or file at the start of a command or icon reference: '"C:\\x\\a.exe",0' -> C:\\x\\a.exe."""
    t = os.path.expandvars(str(text or "").strip())
    if t.startswith('"'):
        end = t.find('"', 1)
        return t[1:end] if end > 0 else ""
    m = re.match(r"^([a-z]:\\.*?\.(?:exe|ico|dll))(?=$|[\s,])", t, re.IGNORECASE)
    return m.group(1) if m else ""


def folders_of(values: dict | None, entry: dict | None = None) -> list[str]:
    """The folders an app's programs run from: values is its entry in Windows' list of installed apps
    (InstallLocation, DisplayIcon, UninstallString); entry is the agent's record of it (an app package's folder:
    "root"). At most FOLDERS_MAX, the most certain first."""
    values = values or {}
    entry = entry or {}
    found: list[str] = []

    def add(folder: str) -> None:
        f = ntpath.normpath(str(folder or "").strip().strip('"')).rstrip("\\")
        if f and is_app_folder(f) and f.lower() not in (x.lower() for x in found):
            found.append(f)
    add(str(entry.get("root") or ""))
    add(os.path.expandvars(str(values.get("InstallLocation") or "")))
    for name in ("DisplayIcon", "UninstallString", "QuietUninstallString"):
        path = _path_of(str(values.get(name) or ""))
        if path and not NOT_THE_APP.match(ntpath.basename(path)):
            folder = ntpath.dirname(path)
            if ntpath.basename(folder).lower() in ("bin", "uninstall", "uninst", "_uninstaller"):
                folder = ntpath.dirname(folder)            # the app's folder, not its bin or uninstaller folder
            add(folder)
    # a folder inside another one adds nothing
    out = [f for f in found if not any(f.lower().startswith(o.lower() + "\\") for o in found if o != f)]
    return out[:FOLDERS_MAX]


def names_of(programs: list[dict]) -> list[str]:
    """The program names to show ("Code.exe"), each once, at most 5."""
    out: list[str] = []
    for p in programs:
        n = str(p.get("name") or ntpath.basename(str(p.get("path") or "")))
        if n and n.lower() not in (x.lower() for x in out):
            out.append(n)
    return out[:5]
