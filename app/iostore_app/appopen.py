r"""Open (rc.40): what the IO Store starts when the person presses Open, like Open in the Microsoft Store.

The Start menu is how people start an app, so Open starts what the Start menu would:

 - an app package (Claude, Windows App): its app, by its Windows app name (shell:AppsFolder\<family>!<app>);
 - any other app: its Start menu shortcut. The one named like the app ("Brother iPrint&Scan.lnk" for Brother
   iPrint&Scan) is best; else one that starts a program in the app's own folder (Git -> Git Bash), named most like
   it. Never an uninstaller, a help file, a web page or a "readme", and never a program outside the Start menu.

The agent looks it up (it knows each app's entry in Windows and its folders); the person's IO Store app starts it
as the person (window.open_app), after checking it is a shortcut in the Start menu or an app package's name.
An app with no Start menu entry (a runtime, a command-line tool) has no Open.
"""

from __future__ import annotations

import ntpath
import os
import re
import threading
import time

from . import appicons

INDEX_SECONDS = 120           # the Start menu is read again after this (and after every install, update or uninstall)
SHORTCUTS_MAX = 1500
DEPTH_MAX = 3
SKIP_NAME = re.compile(
    r"\b(uninstall\w*|uninst|remove|readme|read me|help|manual|documentation|docs|release notes|changelog|change log|"
    r"licen[cs]e|website|web site|home ?page|support|faq|tutorial|getting started|what'?s new|repair|debug|"
    r"safe mode|check for updates?|updater?)\b", re.IGNORECASE)
SKIP_TARGET = re.compile(
    r"(^|\\)(unins\w*|uninstall\w*|uninst\w*|update\w*|setup\w*|installer\w*|msiexec|rundll32|regsvr32)\.exe$"
    r"|\.(url|chm|hlp|txt|pdf|html?|rtf|md|log|ini|xml|json|bat|cmd|ps1|vbs|msi)$", re.IGNORECASE)
AUMID = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}![A-Za-z0-9.\-_]{1,64}$")
APPS_FOLDER = "shell:AppsFolder\\"

_lock = threading.Lock()
_index: dict[str, tuple[float, list]] = {}         # folder -> (when, [(shortcut, plain name, its program)])


def forget() -> None:
    """Read the Start menu again next time (an app was installed, updated or uninstalled)."""
    with _lock:
        _index.clear()


def _read(path: str) -> str:
    try:
        if os.path.getsize(path) > appicons.SHORTCUT_BYTES_MAX:
            return ""
        with open(path, "rb") as f:
            lnk = appicons.parse_lnk(f.read(appicons.SHORTCUT_BYTES_MAX))
    except OSError:
        return ""
    return str((lnk or {}).get("target") or "")


def shortcuts(folder: str, read=_read, walk=os.walk, clock=time.monotonic) -> list[tuple[str, str, str]]:
    """The shortcuts of a Start menu folder (three folders deep): (path, plain name, the program it starts)."""
    now = clock()
    with _lock:
        got = _index.get(folder.lower())
        if got and now - got[0] < INDEX_SECONDS:
            return got[1]
    out: list[tuple[str, str, str]] = []
    for top, dirs, files in walk(folder):
        if top[len(folder):].count("\\") + top[len(folder):].count("/") >= DEPTH_MAX:
            dirs[:] = []
        for f in files:
            if f.lower().endswith(".lnk"):
                path = ntpath.join(top, f)
                out.append((path, appicons.plain(f[:-4]), read(path)))
        if len(out) > SHORTCUTS_MAX:
            break
    with _lock:
        _index[folder.lower()] = (now, out)
    return out


def _inside(path: str, folders: list[str]) -> bool:
    p = ntpath.normcase(ntpath.normpath(path or ""))
    return any(p.startswith(ntpath.normcase(ntpath.normpath(f)).rstrip("\\") + "\\") for f in folders if f)


def pick(names: list[str], folders: list[str], entries: list[tuple[str, str, str]]) -> str:
    """The shortcut Open starts, from the Start menu's shortcuts: (path, plain name, program). Best first:
    named like the app and starting its own program (0), named like it (1), starting a program in its folder and
    named like the start of its name (2), starting a program in its folder (3). The shortest path wins a tie
    (the main shortcut, not one in a subfolder). "" when none."""
    want = [w for w in (appicons.plain(n) for n in names) if len(w) >= 2]
    best, best_rank = "", 9
    for path, plain_name, target in entries:
        stem = ntpath.splitext(ntpath.basename(path))[0]
        if SKIP_NAME.search(stem) or (target and SKIP_TARGET.search(target)):
            continue
        inside = bool(target) and _inside(target, folders)
        if plain_name in want:
            rank = 0 if inside else 1
        elif inside and len(plain_name) >= 3 and any(plain_name.startswith(w) or w.startswith(plain_name) for w in want):
            rank = 2
        elif inside:
            rank = 3
        else:
            continue
        if rank < best_rank or (rank == best_rank and len(path) < len(best)):
            best, best_rank = path, rank
    return best


def find(names: list[str], folders: list[str], menus: list[str]) -> str:
    """The Start menu shortcut Open starts for an app ("" when it has none)."""
    entries: list[tuple[str, str, str]] = []
    for menu in menus:
        if menu and os.path.isdir(menu):
            entries.extend(shortcuts(menu))
    return pick(names, folders, entries)


def package_target(root: str, packages) -> str:
    """An app package's app as the Start menu starts it: shell:AppsFolder\\<family name>!<app id> ("" if none)."""
    m = packages.read_manifest(root)
    parts = packages.parse_full(ntpath.basename((root or "").rstrip("\\")))
    if not m or not parts:
        return ""
    apps = [a for a in m.get("apps") or [] if a.get("listed") and a.get("id")]
    aumid = f"{parts['family_name']}!{apps[0]['id']}" if apps else ""
    return APPS_FOLDER + aumid if aumid and AUMID.match(aumid) else ""


def allowed(target: str, menus: list[str], isfile=os.path.isfile) -> bool:
    """What the person's IO Store app may start for Open: an app package's app name, or a shortcut (.lnk) inside
    one of the Start menu folders (everyone's or the person's own), nothing else."""
    t = target or ""
    if t.startswith(APPS_FOLDER):
        return bool(AUMID.match(t[len(APPS_FOLDER):]))
    if not t.lower().endswith(".lnk") or not appicons.LOCAL_RE.match(t) or ".." in t.replace("\\", "/").split("/"):
        return False
    return _inside(t, menus) and isfile(t)
