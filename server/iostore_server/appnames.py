"""How Windows lists an IO Store app, found by the server itself.

An IO Store app has its own name ("Chrome Setup"), but Windows lists it under another one ("Google Chrome").
Without that name the IO Store cannot tell that the app is already on a laptop (installed another way), so
it would offer Install for an app that is there. IT can type the name (How Windows lists it), and the server
also finds it by itself, from the installed apps the laptops report:

    1. names to look for, in this order:
         the app's name without installer words ("Chrome Setup" -> "Chrome", "Zoom Installer (x64)" -> "Zoom")
         the winget ID ("VideoLAN.VLC" -> "VideoLAN VLC", then "VLC")
         the installer file's own product name (from the .exe's version information)
    2. each is compared with the names Windows uses on the laptops, word by word, ignoring the version and
       the edition at the end ("7-Zip 24.08 (x64)" is "7-Zip"):
         the same name; the name followed by ONE more word that does not make it another product ("Zoom
         Workplace" for "Zoom", but not "Windows App Certification Kit" for "Windows App", nor "Git LFS Kit");
         or the name after one or two words, usually the maker ("Google Chrome" for "Chrome").
         Runtimes and SDKs that came along (Visual C++, .NET, Windows App Runtime) are never taken
    3. the first name to look for that matches decides; the name used on the most laptops wins. A name that
       matches more than 3 different apps is not used (too general).

The result is shown in the panel with "found by itself", so IT can check it, and it is learned again after
each install from the IO Store (what the install added to the laptop's list).
"""

from __future__ import annotations

import re
import struct

WORD_RE = re.compile(r"[A-Za-z0-9]+")
INSTALLER_WORDS = {"setup", "installer", "install", "installation", "bootstrapper", "web", "online", "offline",
                   "stub", "full", "latest", "standalone", "msi", "exe", "download", "downloader", "package"}
ARCH_WORDS = {"x64", "x86", "x32", "amd64", "arm64", "arm", "win64", "win32", "64", "32", "bit", "64bit", "32bit",
              "windows", "win", "machine", "user", "system", "wide", "per"}
TOO_GENERAL = {"microsoft", "windows", "app", "apps", "tool", "tools", "update", "updater", "driver", "drivers",
               "client", "runtime", "desktop", "service", "services", "helper", "plugin", "agent", "studio",
               "office", "player", "viewer", "reader", "manager", "launcher", "browser", "connect", "workspace"}
RUNTIMES_RE = re.compile(r"visual c\+\+|redistributable|\.net|runtime|webview2|directx|vcredist|update helper",
                         re.IGNORECASE)
MAX_MEANINGS = 3
# a word after the name that makes it another product: "Windows App SDK" is not "Windows App"
OTHER_PRODUCT = {"sdk", "kit", "runtime", "runtimes", "driver", "drivers", "tool", "tools", "plugin", "plugins", "addon",
                 "add", "extension", "extensions", "helper", "service", "services", "updater", "update", "agent",
                 "launcher", "certification", "components", "component", "native", "framework", "library", "cli",
                 "server", "connector", "bridge", "host", "api", "core", "documentation", "docs", "samples", "redist",
                 "redistributable", "debugger", "symbols", "headers", "lfs", "credential", "manager", "support"}


def tokens(name: str) -> list[tuple[str, int]]:
    """The words of a name, lower case, each with where it ends in the original text."""
    return [(m.group().lower(), m.end()) for m in WORD_RE.finditer(name or "")]


def _versionish(t: str) -> bool:
    return (t.isdigit() or t in ARCH_WORDS or bool(re.fullmatch(r"v?\d+[a-z]{0,2}", t))
            or bool(re.fullmatch(r"\d+(x64|x86|bit)", t)))


def core(name: str) -> list[tuple[str, int]]:
    """The words of a name up to its version or edition: "7-Zip 24.08 (x64)" -> 7 Zip,
    "MySQL Workbench 8.0 CE" -> MySQL Workbench, "Mozilla Firefox (x64 en-US)" -> Mozilla Firefox."""
    t = tokens(name)
    for i in range(1, len(t)):
        if _versionish(t[i][0]):
            return t[:i]
    return t


def clean(name: str) -> str:
    """An app name without installer words and versions: "Chrome Setup" -> "Chrome",
    "Zoom Installer (x64)" -> "Zoom". '' when nothing is left."""
    words = [w for w in WORD_RE.findall(name or "")
             if w.lower() not in INSTALLER_WORDS and not _versionish(w.lower())]
    return " ".join(words)


def _split_camel(text: str) -> str:
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)


def candidates(app_name: str, winget_id: str = "", product_name: str = "") -> list[str]:
    """Names to look for, most trusted first."""
    out: list[str] = []

    def add(x: str) -> None:
        x = " ".join((x or "").split())
        sq = "".join(w.lower() for w in WORD_RE.findall(x))
        if len(sq) >= 3 and sq not in TOO_GENERAL and x.lower() not in [o.lower() for o in out]:
            out.append(x)
    add(clean(app_name))
    if winget_id and "." in winget_id:
        parts = [p for p in winget_id.split(".") if p]
        add(" ".join(_split_camel(p) for p in parts))
        add(_split_camel(parts[-1]))
        add(parts[-1])
    if product_name:
        add(clean(product_name))
    return out


def _squash(words) -> str:
    return "".join(words)


def match(candidate: str, listed: str) -> tuple[int, str] | None:
    """Does a name Windows lists (`listed`) match a name to look for? Returns (how good: 3 = the same name,
    2 = more words after it, or a maker before it) and the name to save: the listed name up to its version
    ("Zoom Workplace" for "Zoom Workplace (64-bit)"), or None."""
    want = _squash(w.lower() for w in WORD_RE.findall(candidate))
    c = core(listed)
    if len(want) < 3 or not c:
        return None
    words = [w for w, _ in c]
    save = listed[:c[-1][1]].strip()
    if _squash(words) == want:
        return 3, save
    if len(words) >= 2 and _squash(words[:-1]) == want and words[-1] not in OTHER_PRODUCT:   # the name, then one word
        return 2, save
    if len(want) >= 4 and any(_squash(words[k:]) == want for k in range(1, min(3, len(words)))):
        return 2, save                                                          # the maker, then the name
    return None


def guess(app_name: str, winget_id: str, product_name: str, inventory: list[tuple[str, int]]) -> dict | None:
    """inventory: (name Windows lists, on how many laptops). Returns {"names": [...], "from": candidate,
    "laptops": n} or None when nothing safe was found."""
    for cand in candidates(app_name, winget_id, product_name):
        found: dict[str, list[int]] = {}           # name to save -> [best score, laptops]
        for listed, laptops in inventory:
            if RUNTIMES_RE.search(listed or "") or re.search(r"\bsdk\b", listed or "", re.IGNORECASE):
                continue
            m = match(cand, listed)
            if m is None:
                continue
            score, save = m
            key = save.lower()
            cur = found.get(key)
            if cur is None:
                found[key] = [score, laptops, save]
            else:
                cur[0] = max(cur[0], score)
                cur[1] += laptops
        if not found:
            continue
        if len(found) > MAX_MEANINGS:
            continue                                 # too general: try the next name
        best = sorted(found.values(), key=lambda v: (-v[0], -v[1], len(v[2])))
        top = best[0]
        names = [top[2]] + [v[2] for v in best[1:] if v[0] == top[0] and v[1] >= top[1]][:1]
        return {"names": names, "from": cand, "laptops": top[1]}
    return None


def learned(names: list[str]) -> list[str]:
    """Names an install from the IO Store added to the laptop's list, up to their version (runtimes that
    came along, such as Visual C++, are left out)."""
    out: list[str] = []
    for n in names:
        if not isinstance(n, str) or not n.strip() or RUNTIMES_RE.search(n):
            continue
        c = core(n)
        if not c:
            continue
        save = n[:c[-1][1]].strip()
        if 3 <= len(save) <= 120 and save.lower() not in [o.lower() for o in out]:
            out.append(save)
    return out[:3]


# --------------------------------------------------------------------------- the product name in an .exe
def _read(f, offset: int, size: int) -> bytes:
    f.seek(offset)
    return f.read(size)


def pe_product_name(path) -> str:
    """ProductName (else FileDescription) from a Windows .exe's version information; '' when there is none.
    Reads only the headers and the resource section, also for large installers."""
    try:
        with open(path, "rb") as f:
            if _read(f, 0, 2) != b"MZ":
                return ""
            pe = struct.unpack("<I", _read(f, 0x3C, 4))[0]
            if _read(f, pe, 4) != b"PE\0\0":
                return ""
            nsec, = struct.unpack("<H", _read(f, pe + 6, 2))
            opt_size, = struct.unpack("<H", _read(f, pe + 20, 2))
            opt = pe + 24
            magic, = struct.unpack("<H", _read(f, opt, 2))
            dd = opt + (112 if magic == 0x20B else 96)
            res_rva, res_size = struct.unpack("<II", _read(f, dd + 2 * 8, 8))
            if not res_rva:
                return ""
            sections = []
            for i in range(min(nsec, 96)):
                s = _read(f, opt + opt_size + i * 40, 40)
                if len(s) < 40:
                    break
                vsize, va, rsize, rptr = struct.unpack("<IIII", s[8:24])
                sections.append((va, max(vsize, rsize), rptr))

            def off(rva: int) -> int | None:
                for va, size, rptr in sections:
                    if va <= rva < va + size:
                        return rptr + (rva - va)
                return None
            base = off(res_rva)
            if base is None:
                return ""

            def entries(dir_off: int):
                hdr = _read(f, dir_off, 16)
                if len(hdr) < 16:
                    return []
                n_named, n_id = struct.unpack("<HH", hdr[12:16])
                out = []
                for i in range(min(n_named + n_id, 256)):
                    e = _read(f, dir_off + 16 + i * 8, 8)
                    if len(e) < 8:
                        break
                    name, data = struct.unpack("<II", e)
                    out.append((name, data))
                return out
            ver = next((d for n, d in entries(base) if n == 16 and d & 0x80000000), None)   # RT_VERSION
            if ver is None:
                return ""
            lvl2 = entries(base + (ver & 0x7FFFFFFF))           # its names (usually one: 1)
            if not lvl2:
                return ""
            d = lvl2[0][1]
            if d & 0x80000000:
                lvl3 = entries(base + (d & 0x7FFFFFFF))         # its languages
                if not lvl3 or lvl3[0][1] & 0x80000000:
                    return ""
                d = lvl3[0][1]
            leaf = base + d
            data_rva, data_size = struct.unpack("<II", _read(f, leaf, 8))
            data_off = off(data_rva)
            if data_off is None or not 0 < data_size < 65536:
                return ""
            blob = _read(f, data_off, data_size)
    except (OSError, struct.error, ValueError):
        return ""
    return _version_string(blob, "ProductName") or _version_string(blob, "FileDescription")


def _version_string(blob: bytes, key: str) -> str:
    k = (key + "\0").encode("utf-16-le")
    i = blob.find(k)
    if i < 0:
        return ""
    j = i + len(k)
    j += (-(j - 0)) % 4                               # values start on a 4-byte boundary
    end = j
    while end + 1 < len(blob) and blob[end:end + 2] != b"\0\0":
        end += 2
    try:
        text = blob[j:end].decode("utf-16-le", "replace")
    except ValueError:
        return ""
    text = " ".join(text.split())
    return text if 2 <= len(text) <= 120 and all(ch.isprintable() for ch in text) else ""


def still_fits(app_name: str, winget_id: str, product_name: str, listed: str) -> bool:
    """Whether a name found by itself earlier still fits under today's rules (one of the app's names matches it)."""
    if RUNTIMES_RE.search(listed or "") or re.search(r"\bsdk\b", listed or "", re.IGNORECASE):
        return False
    return any(match(c, listed) is not None for c in candidates(app_name, winget_id, product_name))
