"""What winget says, in plain words. Plain text only (no Windows calls), so it is the same on the laptop and in the
self-tests.

    WINGET_CODES / WINGET_UNINSTALL_CODES   winget's exit codes: done or not, and what to tell people
    problem_of           the kind of problem behind an exit code (the server explains it to IT and to the person)
    Progress             reads winget's output while it runs: Getting ready, Downloading 45 MB of 150 MB, Installing,
                         and how long each step took
    parse_show           the package details of "winget show"
    parse_search         the rows of "winget search" (Did you mean ...)
    parse_upgrades       the rows of "winget list --upgrade-available" (the apps with a newer version)
    parse_export         the packages of "winget export" (whole IDs, when winget list shortened one)
    upgrade_answer       winget upgrade's exit code: done or not, what to tell people, the kind of problem
    version_newer        whether one version is newer than another, by their numbers ("24.09" > "24.08.00.0")
    tail                 the last lines of an output, without progress bars

Microsoft's list of the codes: winget-cli doc/windows/package-manager/winget/returnCodes.md. Keys are the hex
codes; winget's exit code is the same number as a signed 32-bit value.
"""

from __future__ import annotations

import re
import time

_WINGET_INSTALL = {
    0x0: (True, "Installed"),
    0x8A15002B: (True, "Already installed, and no newer version"),            # UPDATE_NOT_APPLICABLE
    0x8A150061: (True, "Already installed"),                                  # PACKAGE_ALREADY_INSTALLED
    0x8A15010D: (True, "Another version of this app is already installed"),   # INSTALL_ALREADY_INSTALLED
    0x8A15010E: (True, "A newer version of this app is already installed"),   # INSTALL_DOWNGRADE
    0x8A150109: (True, "Installed. Windows needs a restart to finish."),       # INSTALL_REBOOT_REQUIRED_TO_FINISH
    0x8A15010B: (True, "Installed. The laptop restarts to finish."),           # INSTALL_REBOOT_INITIATED
    0x8A150014: (False, "winget has no package with this ID. Check the ID with: winget search <name>"),
    0x8A150010: (False, "winget has no installer of this app that fits this laptop for all users. "
                        "Use an installer file instead."),                     # NO_APPLICABLE_INSTALLER
    0x8A150011: (False, "The downloaded installer did not match its fingerprint in winget, so it was not run. "
                        "Try again later."),                                   # INSTALLER_HASH_MISMATCH
    0x8A150016: (False, "The winget ID matches more than one package. Check the winget ID."),
    0x8A15000F: (False, "winget could not read its package list. Check the laptop's internet."),
    0x8A150056: (False, "This installer refuses to run with admin rights, so it cannot be installed for all "
                        "users. Use an installer file instead."),              # INSTALLER_PROHIBITS_ELEVATION
    0x8A150049: (False, "The Windows Installer (MSI) of this app failed."),
    0x8A150101: (False, "The app is open on the laptop. Close it and try again."),
    0x8A150102: (False, "Another installation is running. Try again in a few minutes."),
    0x8A150103: (False, "A file of the app is in use. Close the app and try again."),
    0x8A150104: (False, "Something this app needs is missing on the laptop."),
    0x8A150105: (False, "The laptop has no more disk space. Free some space and try again."),
    0x8A150106: (False, "The laptop does not have enough free memory. Close other apps and try again."),
    0x8A150107: (False, "The installer needs internet. Check the connection and try again."),
    0x8A150108: (False, "The installer failed (it says: contact support)."),
    0x8A15010A: (False, "Windows needs a restart first. Restart the laptop and try again."),
    0x8A15010C: (False, "The installer was cancelled."),
    0x8A15010F: (False, "A Windows or company policy blocks this install."),
    0x8A150110: (False, "Something this app needs could not be installed."),
    0x8A150111: (False, "The app is in use by another program. Close it and try again."),
}
_WINGET_UNINSTALL = {
    0x0: (True, "Uninstalled"),
    0x8A150109: (True, "Uninstalled. Windows needs a restart to finish."),
    0x8A15010B: (True, "Uninstalled. The laptop restarts to finish."),
    0x8A150014: (False, "winget did not find it installed"),                   # NO_APPLICATIONS_FOUND
    0x8A150016: (False, "More than one installed app matches the winget ID"),  # MULTIPLE_APPLICATIONS_FOUND
    0x8A15002F: (False, "winget found no uninstall command for it"),          # NO_UNINSTALL_INFO_FOUND
    0x8A150030: (False, "The app's own uninstaller failed"),                  # EXEC_UNINSTALL_COMMAND_FAILED
    0x8A150066: (False, "The app's own uninstaller failed"),                  # MULTIPLE_UNINSTALL_FAILED
    0x8A150101: (False, "The app is open on the laptop. Close it and try again."),
    0x8A150102: (False, "Another installation is running. Try again in a few minutes."),
    0x8A150103: (False, "A file of the app is in use. Close the app and try again."),
    0x8A150111: (False, "The app is in use by another program. Close it and try again."),
    0x8A15000F: (False, "winget could not read its package list. Check the laptop's internet."),
}
# for an app that installs only for the person who asks (winget --scope user, run by the IO Store app as them)
_WINGET_PERSON = {
    0x8A150010: (False, "winget has no installer of this app for one person. In the panel, set Install for: "
                        "Everyone on the laptop."),
    0x8A150056: (False, "This installer needs admin rights, so it cannot be installed for one person. In the "
                        "panel, set Install for: Everyone on the laptop."),
}
# when winget says one of these, the agent uninstalls with what Windows itself knows (the installed-apps entry)
WINGET_TRY_WINDOWS = {0x8A150014, 0x8A150016, 0x8A15002F}


def signed32(code: int) -> int:
    code = int(code) & 0xFFFFFFFF
    return code - 0x100000000 if code > 0x7FFFFFFF else code


def hex_code(code) -> str:
    return f"0x{int(code) & 0xFFFFFFFF:08X}" if isinstance(code, int) and not isinstance(code, bool) else ""


WINGET_CODES = {signed32(k): v for k, v in _WINGET_INSTALL.items()}
WINGET_UNINSTALL_CODES = {signed32(k): v for k, v in _WINGET_UNINSTALL.items()}
WINGET_PERSON_CODES = {signed32(k): v for k, v in _WINGET_PERSON.items()}
WINGET_NO_PACKAGE = signed32(0x8A150014)
WINGET_MANY_PACKAGES = signed32(0x8A150016)
WINGET_NO_INSTALLER = signed32(0x8A150010)


def install_answer(code: int, scope: str = "machine") -> tuple[bool, str]:
    """(done, message) for winget's exit code of an install."""
    if scope == "user" and code in WINGET_PERSON_CODES:
        return WINGET_PERSON_CODES[code]
    return WINGET_CODES.get(code, (False, f"winget ended with code {code} ({hex_code(code)})."))


# winget upgrade of an app that is not in the IO Store ("Other apps" on the Updates page). The same as an install,
# with the answers that only an upgrade gives.
_WINGET_UPGRADE = {
    0x8A15002B: (False, "winget found no update it can install for this app (the new version needs another kind of "
                        "installer). Update it from inside the app, or IT can add it to the IO Store."),
    0x8A15004F: (True, "It is already up to date"),                                       # UPGRADE_VERSION_NOT_NEWER
    0x8A150050: (False, "winget can't tell which version is installed, so it does not update it."),
    0x8A150068: (False, "This app is pinned in winget on this laptop, so winget does not update it."),
    0x8A150014: (True, "It is not installed any more"),                                   # NO_APPLICATIONS_FOUND
    0x8A150114: (False, "This app's installer can't update the version that is installed. Uninstall it, then "
                        "install the new version (IT can add it to the IO Store)."),     # INSTALL_UPGRADE_NOT_SUPPORTED
}
WINGET_UPGRADE_CODES = {signed32(k): v for k, v in _WINGET_UPGRADE.items()}
UPGRADE_PROBLEMS = {signed32(0x8A15002B): "not_applicable", signed32(0x8A150050): "version_unknown",
                    signed32(0x8A150068): "pinned", signed32(0x8A150114): "upgrade_not_supported"}


def upgrade_answer(code, scope: str = "machine") -> tuple[bool, str, str]:
    """(done, message, problem) for winget's exit code of "winget upgrade"."""
    if not isinstance(code, int) or isinstance(code, bool):
        return False, "winget could not be run.", "unknown"
    if code in WINGET_UPGRADE_CODES:
        ok, message = WINGET_UPGRADE_CODES[code]
        return ok, message, "" if ok else UPGRADE_PROBLEMS.get(code, "unknown")
    ok, message = install_answer(code, scope)
    if ok:
        message = {0: "Updated"}.get(code, message.replace("Installed", "Updated"))
    return ok, message, "" if ok else (problem_of(code, scope) or "unknown")


# the kind of problem behind an exit code: the server turns it into words for IT (why, what to do) and for the
# person, and knows whether trying again can help (a setup problem needs IT first)
_PROBLEMS = {
    0x8A150014: "no_package", 0x8A150016: "many_packages", 0x8A150011: "hash", 0x8A15000F: "network",
    0x8A150107: "network", 0x8A150101: "app_open", 0x8A150103: "app_open", 0x8A150111: "app_open",
    0x8A150102: "busy", 0x8A150105: "disk", 0x8A150106: "memory", 0x8A15010A: "restart_first",
    0x8A15010F: "policy", 0x8A15010C: "cancelled", 0x8A150049: "installer_failed", 0x8A150108: "installer_failed",
    0x8A150104: "needs_other", 0x8A150110: "needs_other",
}


def problem_of(code, scope: str = "machine") -> str:
    """The kind of problem behind winget's exit code of an install ('' when it worked)."""
    if not isinstance(code, int) or isinstance(code, bool):
        return "unknown"
    u = code & 0xFFFFFFFF
    if u == 0 or WINGET_CODES.get(signed32(u), (False, ""))[0]:
        return ""
    if u in (0x8A150010, 0x8A150056):
        return "no_installer_person" if scope == "user" else "no_installer_everyone"
    if code == -1:
        return "timeout"
    return _PROBLEMS.get(u, "unknown")


# ----------------------------------------------------------------------------- reading winget while it runs
_SIZE = re.compile(r"(\d+(?:\.\d+)?)\s*(KB|MB|GB)\s*/\s*(\d+(?:\.\d+)?)\s*(KB|MB|GB)", re.IGNORECASE)
_BAR = re.compile(r"^[-\\|/ \u2588\u2592\u2591.]+$")
_PERCENT = re.compile(r"(?:^|[\s\u2588\u2592\u2591])(\d{1,3})\s?%\s*$")
LABELS = {"ready": "Getting ready", "download": "Downloading", "verify": "Checking the download",
          "install": "Installing", "uninstall": "Uninstalling", "setup": "Setting it up"}


def _mb(value: str, unit: str) -> float:
    v = float(value)
    return {"KB": v / 1024, "MB": v, "GB": v * 1024}[unit.upper()]


def _size_text(mb: float) -> str:
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{mb:.0f} MB" if mb >= 1 else "less than 1 MB"


class Progress:
    """Follows winget's output while it runs (English output; other languages show the steps without words).

    feed(text) takes new output and says whether the text for people changed. text: Getting ready (winget
    reads its package list), Downloading 45 MB of 150 MB, Checking the download, Installing. steps(): how long
    each step took, for IT."""

    def __init__(self, first: str = "ready", clock=time.monotonic):
        self.clock = clock
        self.started = clock()
        self.phase = first
        self.marks = [(first, self.started)]
        self.done_mb = 0.0
        self.total_mb = 0.0
        self.found = ""
        self.percent: int | None = None        # winget's own percent while it installs (app packages, rc.40)
        self.text = LABELS[first]
        self._rest = ""

    def _go(self, phase: str) -> None:
        if phase != self.phase:
            self.phase = phase
            self.percent = None
            self.marks.append((phase, self.clock()))

    def feed(self, chunk: str) -> bool:
        before = self.text
        data = self._rest + (chunk or "")
        parts = re.split(r"[\r\n]", data)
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
            elif low.startswith("found ") and "[" in s:
                self.found = s[6:].split("[")[0].strip()[:100]
            elif low.startswith("downloading ") or low.startswith("downloading:"):
                self._go("download")
            elif "verified installer hash" in low or "installer hash verified" in low:
                self._go("verify")
            elif low.startswith("starting package install") or low.startswith("installing "):
                self._go("install")
            elif low.startswith("starting package uninstall"):
                self._go("uninstall")
        if self.phase == "download" and self.total_mb:
            self.text = f"Downloading {_size_text(self.done_mb)} of {_size_text(self.total_mb)}"
        elif self.phase in ("install", "uninstall") and self.percent is not None:
            self.text = f"{LABELS[self.phase]} {self.percent}%"       # the IO Store app's progress bar reads it
        else:
            self.text = LABELS.get(self.phase, "Working")
        return self.text != before

    def steps(self, end: float | None = None) -> list[dict]:
        end = self.clock() if end is None else end
        out = []
        for i, (phase, t) in enumerate(self.marks):
            stop = self.marks[i + 1][1] if i + 1 < len(self.marks) else end
            out.append({"step": LABELS.get(phase, phase), "seconds": max(0, int(round(stop - t)))})
        return out


def seconds_text(seconds) -> str:
    s = int(seconds or 0)
    return f"{s // 60} min {s % 60} s" if s >= 60 else f"{s} s"


def steps_text(steps: list[dict]) -> str:
    """Getting ready 5 min 10 s, Downloading 35 s, Installing 20 s"""
    return ", ".join(f"{x.get('step')} {seconds_text(x.get('seconds'))}" for x in steps if isinstance(x, dict))


# ----------------------------------------------------------------------------- winget show and winget search
# winget show prints its fields in this order (winget-cli ShowFlow). A value can go on over the next lines (a long
# description, the release notes, the tags): winget indents them, and the agent's output reader takes the indent
# away. So a line starts a new field only when its name comes later in this order; any other line belongs to the
# field above it.
_SHOW_ORDER = ("version", "publisher", "publisher url", "publisher support url", "author", "moniker", "description",
               "homepage", "license", "license url", "privacy url", "copyright", "copyright url", "release notes",
               "release notes url", "purchase url", "installation notes", "documentation", "icons", "tags",
               "agreements", "installer", "installer type", "installer locale", "installer url", "installer sha256",
               "store product id", "release date", "offline distribution supported", "dependencies")
_SHOW_RANK = {k: n for n, k in enumerate(_SHOW_ORDER)}
_FIELDS = {"version": "version", "publisher": "publisher", "publisher url": "publisher_url", "author": "author",
           "moniker": "moniker", "description": "description", "homepage": "homepage", "license": "license",
           "release notes": "release_notes", "release notes url": "release_notes_url", "tags": "tags",
           "installer type": "installer_type", "release date": "release_date", "installer url": "installer_url"}
_MULTI = {"description": 2000, "release_notes": 3000}     # fields kept with their lines (longest kept)
SHOW_TAGS_MAX = 20


def parse_show(output: str) -> dict:
    """The package details of "winget show": {"name", "id", "version", "publisher", "publisher_url", "author",
    "moniker", "description", "homepage", "license", "release_notes", "release_notes_url", "tags" (a list),
    "installer_type", "release_date", "installer_url"} (only what winget printed; the first installer's). description and
    release_notes keep their lines."""
    out: dict = {}
    cur, rank = None, -1
    lines: dict[str, list[str]] = {}
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^Found (.+?) \[([A-Za-z0-9][A-Za-z0-9._+-]{1,127})\]", line)
        if m and "id" not in out:
            out["name"], out["id"] = m.group(1).strip()[:120], m.group(2)
            cur, rank = None, -1
            continue
        key, colon, value = line.partition(":")
        k = key.strip().lower()
        if colon and k in _SHOW_RANK and _SHOW_RANK[k] > rank:
            cur, rank = _FIELDS.get(k), _SHOW_RANK[k]
            if cur and cur not in lines:
                lines[cur] = [value.strip()] if value.strip() else []
            elif cur:
                cur = None                       # the same field again (a second installer): the first is kept
            continue
        if cur in _MULTI or cur == "tags":
            lines[cur].append(line)
    for k, v in lines.items():
        if k == "tags":
            tags = []
            for t in v:
                t = t.strip()[:40]
                if t and t.lower() not in (x.lower() for x in tags):
                    tags.append(t)
            out["tags"] = tags[:SHOW_TAGS_MAX]
        elif k in _MULTI:
            text = "\n".join(x for x in v if x).strip()
            if text:
                out[k] = text[:_MULTI[k]]
        elif v and v[0]:
            out[k] = v[0][:300]
    return out


def installer_in(output: str) -> bool | None:
    """Whether "winget show --scope ..." found an installer for that scope. winget show ends with 0 also when it
    has none: it prints the Installer heading, then "No applicable installer found". True: the installer's type
    is shown; False: that warning; None: neither (another language)."""
    low = (output or "").lower()
    if "no applicable installer" in low:
        return False
    if parse_show(output).get("installer_type") or re.search(r"^\s*installer url:", low, re.MULTILINE):
        return True
    return None


def parse_search(output: str, limit: int = 8) -> list[dict]:
    """The rows of "winget search": [{"name", "id", "version"}]. The columns are found from the header line."""
    lines = [x.rstrip() for x in re.split(r"[\r\n]+", output or "")]
    for i, line in enumerate(lines):
        m = re.match(r"^\s*(Name\s+)(Id\s+)(Version)\b", line)
        if not m or i + 1 >= len(lines) or not re.match(r"^-{5,}", lines[i + 1].strip()):
            continue
        start = len(line) - len(line.lstrip())
        id_at = start + len(m.group(1))
        ver_at = id_at + len(m.group(2))
        rest = line[ver_at:]
        nxt = re.search(r"\s{2,}\S", rest)
        ver_end = ver_at + nxt.start() + 1 if nxt else None
        rows = []
        for row in lines[i + 2:]:
            if not row.strip() or len(row) < ver_at:
                continue
            name, wid = row[:id_at].strip(), row[id_at:ver_at].strip()
            version = (row[ver_at:ver_end] if ver_end else row[ver_at:]).strip().split(" ")[0]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,127}", wid or ""):
                continue
            rows.append({"name": name[:120], "id": wid, "version": version[:40]})
            if len(rows) >= limit:
                break
        return rows
    return []


# ----------------------------------------------------------------------------- winget list --upgrade-available
_ID_CELL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\u2026?")
_NONE_WORDS = ("no installed package found", "no available upgrade found", "no applicable upgrade found")


def parse_upgrades(output: str) -> dict:
    """The rows of "winget list --upgrade-available": {"rows": [{"name", "id", "version", "available", "cut"}],
    "table": a table header was found, "none": winget said there is nothing to update}. Every table in the output
    is read (winget prints a second one for packages that are pinned). winget shortens a long cell to fit and ends
    it with ... (one character): such an ID or version has "cut" set, and the caller asks winget show instead."""
    lines = [x.rstrip() for x in re.split(r"[\r\n]+", output or "")]
    low = (output or "").lower()
    rows, table = [], False
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*(Name\s+)(Id\s+)(Version\s+)(Available)(\s+Source)?\s*$", lines[i])
        if not m or i + 1 >= len(lines) or not re.match(r"^-{5,}", lines[i + 1].strip()):
            i += 1
            continue
        table = True
        line = lines[i]
        start = len(line) - len(line.lstrip())
        id_at = start + len(m.group(1))
        ver_at = id_at + len(m.group(2))
        av_at = ver_at + len(m.group(3))
        tail_words = 2 if m.group(5) else 1        # Available (and Source) at the end of each row
        i += 2
        while i < len(lines) and lines[i].strip() and not re.match(r"^\s*Name\s+Id\s+", lines[i]):
            row = lines[i]
            i += 1
            if len(row) < av_at:
                continue
            wid = row[id_at:ver_at].strip()
            # the version cells, read from the end: Source is the last word, Available the one before it, and the
            # installed version the rest ("< 23.0" has a space); so a cell wider than its column is still read right
            words = row[ver_at:].split()
            if len(words) < tail_words + 1:
                continue
            version, available = " ".join(words[:-tail_words]), words[-tail_words]
            if not _ID_CELL.fullmatch(wid or "") or not available:
                continue
            cut = any(x.endswith("\u2026") for x in (wid, version, available))
            rows.append({"name": row[:id_at].strip()[:120], "id": wid, "version": version[:60],
                         "available": available[:60], "cut": cut})
            if len(rows) >= 500:
                break
    return {"rows": rows, "table": table, "none": any(w in low for w in _NONE_WORDS)}


def parse_export(text: str) -> dict:
    """The packages of "winget export --include-versions" (JSON): {id in lower case: (id, version)}. winget export
    never shortens an ID, so it tells the whole ID of a row that winget list shortened."""
    import json
    try:
        data = json.loads(text or "")
    except ValueError:
        return {}
    out: dict = {}
    for src in (data.get("Sources") if isinstance(data, dict) and isinstance(data.get("Sources"), list) else []):
        for p in (src.get("Packages") if isinstance(src, dict) and isinstance(src.get("Packages"), list) else []):
            if not isinstance(p, dict):
                continue
            wid = str(p.get("PackageIdentifier") or "")
            if _ID_CELL.fullmatch(wid) and not wid.endswith("\u2026"):
                out[wid.lower()] = (wid, str(p.get("Version") or "")[:60])
    return out


def full_id(cut_id: str, known: dict) -> str:
    """The whole ID of an ID winget shortened ("Microsoft.VisualStudioCode.In\u2026"), from parse_export: '' when
    none or more than one fits."""
    head = cut_id.rstrip("\u2026").lower()
    hits = [v[0] for k, v in known.items() if k.startswith(head)]
    return hits[0] if len(hits) == 1 else ""


def clean_output(text: str, lines: int = 1200) -> str:
    """What a program printed, as the agent's own reader keeps it (winact._tail): the last lines, trimmed, without
    winget's spinner and progress bars, but with the dash line under a table's header. For winget's output that
    the IO Store app sends (it runs winget as the person)."""
    out = []
    for line in re.split(r"[\r\n]+", text or ""):
        line = line.strip()
        if not line or (not re.fullmatch(r"-{3,}", line) and re.fullmatch(r"[-\\|/ \u2588\u2592\u2591.]+", line)) \
                or re.search(r"\d+(\.\d+)? [KMG]B / ", line):
            continue
        out.append(line[:1000])
    return "\n".join(out[-lines:])


def _vparts(version: str) -> list[int] | None:
    nums = re.findall(r"\d+", str(version or ""))
    return [int(x) for x in nums[:6]] if nums else None


def version_newer(new: str, old: str) -> bool:
    """Whether version `new` is newer than `old` ("24.09" > "24.08.00.0"). Only numbers count; when either has
    none, it is not newer (an update nobody can read is not offered)."""
    a, b = _vparts(new), _vparts(old)
    if not a or not b:
        return False
    n = max(len(a), len(b))
    return a + [0] * (n - len(a)) > b + [0] * (n - len(b))


def same_version(a: str, b: str) -> bool:
    """Whether two versions are the same ("26.15.0" and "26.15", "14.52.37029.0" and "14.52.37029"). Only numbers
    count; a version with none is never the same as another."""
    x, y = _vparts(a), _vparts(b)
    if not x or not y:
        return False
    n = max(len(x), len(y))
    return x + [0] * (n - len(x)) == y + [0] * (n - len(y))


def tail(text: str, lines: int = 12) -> str:
    """The last lines of an output, without progress bars and spinners."""
    out = []
    for line in re.split(r"[\r\n]+", text or ""):
        line = line.strip()
        if not line or (_BAR.match(line) and not re.fullmatch(r"-{3,}", line)) or re.search(r"\d+(\.\d+)? [KMG]B / ", line):
            continue                          # (a line of dashes is a table's, not a spinner)
        out.append(line[:300])
    return "\n".join(out[-lines:])
