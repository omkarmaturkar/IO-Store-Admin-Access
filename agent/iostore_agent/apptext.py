"""Rules about app names and uninstall commands. Plain text only (no Windows calls), so they are the same on the
laptop and in the self-tests.

    same_id_other_case   the winget ID as winget writes it, from winget's own output (Citrix.Workspace for
                         Citrix.workspace)
    silent_from          a silent form of an uninstall command that has none, for uninstallers known for sure
    name_matches         whether an installed-apps entry is the app Windows lists as a name ("How Windows lists it")
    core_key             a name without its version and edition at the end, squashed ("7-Zip 24.08 (x64)" -> 7zip)
"""

from __future__ import annotations

import re

_ID_SPLIT = re.compile(r"[\s\[\]]+")
INNO_RE = re.compile(r"\\unins\d{3}\.exe\"?$", re.IGNORECASE)
CHROMIUM_RE = re.compile(r"\\setup\.exe\"?\s.*--uninstall\b", re.IGNORECASE)


def same_id_other_case(output: str, winget_id: str) -> str:
    """The winget ID as winget writes it, when winget's output shows the same ID with other capital letters
    (for example Citrix.Workspace for Citrix.workspace). '' when there is none, or more than one."""
    want = winget_id.lower()
    found = {t for t in _ID_SPLIT.split(output or "") if t and t != winget_id and t.lower() == want}
    return found.pop() if len(found) == 1 else ""


def silent_from(uninstall: str) -> str:
    """A silent form of an uninstall command that has no quiet form, for the kinds of uninstaller that are known
    for sure: Inno Setup (unins000.exe) and Chromium-based browsers (setup.exe --uninstall, for example Google
    Chrome). '' for any other."""
    u = (uninstall or "").strip()
    if not u:
        return ""
    if INNO_RE.search(u):
        return f"{u} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
    if CHROMIUM_RE.search(u) and "--force-uninstall" not in u.lower():
        return f"{u} --force-uninstall"
    return ""


def _words(text: str | None) -> str:
    return " ".join((text or "").lower().split())


# what may follow an app's name in Windows' list and still be that app: a version, the bitness, a language, an
# edition ("7-Zip 24.08 (x64)", "Mozilla Firefox (x64 en-US)", "MySQL Workbench 8.0 CE", "Git version 2.47").
# Any other word makes it another app: "Windows App Certification Kit" is not "Windows App".
_VERSIONISH = re.compile(r"^(v?\d+[a-z]{0,3}|\d+(x64|x86|bit)|x64|x86|x32|amd64|arm64|arm|aarch64|win64|win32|bit|"
                         r"64bit|32bit|version|release|build|rev)$")
_EDITION = {"user", "machine", "system", "wide", "per", "preview", "beta", "lts", "stable", "edition", "community",
            "professional", "enterprise", "standard", "home", "pro", "free", "personal", "en", "us", "gb", "in", "de",
            "fr", "es", "ja", "ko", "zh", "ru", "pt", "nl", "ce", "ee", "se", "for", "windows"}


def _tail_ok(tail: str) -> bool:
    return all(_VERSIONISH.match(t) or t in _EDITION for t in re.findall(r"[a-z0-9]+", (tail or "").lower()))


# a word after an app's name that makes it another product: "Windows App SDK" is not "Windows App" (the server's
# appnames.py uses the same list)
OTHER_PRODUCT = {"sdk", "kit", "runtime", "runtimes", "driver", "drivers", "tool", "tools", "plugin", "plugins", "addon",
                 "add", "extension", "extensions", "helper", "service", "services", "updater", "update", "agent",
                 "launcher", "certification", "components", "component", "native", "framework", "library", "cli",
                 "server", "connector", "bridge", "host", "api", "core", "documentation", "docs", "samples", "redist",
                 "redistributable", "debugger", "symbols", "headers", "lfs", "credential", "manager", "support"}


def core_words(name: str | None) -> list[str]:
    """The words of a name up to its version or edition: "7-Zip 24.08 (x64)" -> 7, zip."""
    t = re.findall(r"[a-z0-9]+", (name or "").lower())
    for i in range(1, len(t)):
        if _VERSIONISH.match(t[i]) and _tail_ok(" ".join(t[i:])):
            return t[:i]
    return t


def core_key(name: str | None) -> str:
    """A name up to its version or edition, letters and digits only: "7-Zip 24.08 (x64)" -> 7zip,
    "Notepad++ (64-bit x64)" -> notepad, "Windows App Certification Kit" -> windowsappcertificationkit."""
    return "".join(core_words(name))


def same_app(listed: str | None, want: str) -> bool:
    """Whether a name Windows lists is the app whose squashed name is `want`: the same name without its version,
    or that name and ONE more word that does not make it another product ("Zoom Workplace" for Zoom; never
    "Windows App Certification Kit" for Windows App, nor "Windows App SDK", "Git LFS" or "Python Launcher")."""
    w = core_words(listed)
    if not want or not w:
        return False
    if "".join(w) == want:
        return True
    return len(w) >= 2 and "".join(w[:-1]) == want and w[-1] not in OTHER_PRODUCT and not _VERSIONISH.match(w[-1])


def name_matches(entry_name: str | None, detect: str) -> bool:
    """Whether an installed-apps entry is the app Windows lists as `detect`: the same name, or the name followed by
    a version, the bitness, a language or an edition: "7-Zip 24.08 (x64)" is 7-Zip, but "GitHub Desktop" is not
    Git, and "Windows App Certification Kit" is not Windows App."""
    e, d = _words(entry_name), _words(detect)
    if len(d) < 3 or not e.startswith(d):
        return False
    if len(e) == len(d):
        return True
    if e[len(d)].isalnum() and d[-1].isalnum():
        return False
    return _tail_ok(e[len(d):])


def detect_keys(apps: dict, detect: list[str]) -> list[str]:
    return sorted(k for k, a in apps.items() if any(name_matches(a.get("name"), d) for d in detect))
