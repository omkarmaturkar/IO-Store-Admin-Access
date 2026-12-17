"""Real app icons: the same icon Windows shows for the app, for every list of apps in the IO Store app and the panel.

The IO Store app runs as the person, so it reads the icon itself (no admin rights are needed). The agent uses the
same code as SYSTEM, to send the icons to the server (iconbank.py), reading a person's entries from HKEY_USERS.

Where an icon can come from, best first. Each place is tried until one gives a picture (a file Windows names can have
no picture in it):

    1. an app package (Microsoft Store-type app, apppackages.py): its own logo picture, the size Windows uses in the
       Start menu, drawn for a light background when the app has one, on its tile colour when it needs one
    2. a program from Windows' list of installed apps (key m64:<subkey>, m32:<subkey>, or u:<sid>:<subkey> for an
       app in the person's own profile): the icon its entry names (DisplayIcon "...\\chrome.exe,0"); for an MSI
       app the icon Windows Installer keeps for it (ProductIcon, and the icons of its shortcuts in
       C:\\Windows\\Installer\\{product code}); the app's Start menu shortcut with the same name;
       the program in its install folder named like the app; its uninstaller (not msiexec or rundll32, whose
       icons are not the app's)

The picture is made 64 x 64 pixels and saved as a PNG in %LOCALAPPDATA%\\IOStore\\icons-local (read from there the
next time). An app without an icon anywhere keeps its letter tile.

Only files on this laptop's own drives are read (never a network path), and a file is only read, never run.
"""

from __future__ import annotations

import base64
import hashlib
import ntpath
import os
import re
import struct
import threading
import time
import types
import zlib
from pathlib import Path

SIZE = 64
KEEP = 400
KEY_RE = re.compile(r"^(m64|m32):([^\\/]{1,190})$")
USER_KEY_RE = re.compile(r"^u:(s-1-[0-9-]{3,120}):([^\\/]{1,190})$", re.IGNORECASE)
PACKAGE_KEY_RE = re.compile(r"^(?:u:s-1-[0-9-]{3,120}:pkg|pkg|store):[a-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)
GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
FILE_RE = re.compile(r"^(.*?\.(?:exe|dll|ico|icl|cpl|ocx|scr|mun))(.*)$", re.IGNORECASE)
LOCAL_RE = re.compile(r"^[A-Za-z]:\\")
NOT_APP_ICON = re.compile(r"\\(msiexec|rundll32|cmd|powershell|wscript|cscript)\.exe$", re.IGNORECASE)
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
PROFILES = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
START_MENU = r"Microsoft\Windows\Start Menu\Programs"
SHORTCUTS_MAX = 3000
SHORTCUT_BYTES_MAX = 64 * 1024
SHORTCUTS_SECONDS = 600
FOLDER_EXES_MAX = 80
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_SIDE_MAX = 1024
PLATE = (51, 65, 85)                      # the tile colour behind a white logo that has none of its own
_memory: dict[str, str | None] = {}
_shortcuts: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()


# --------------------------------------------------------------------------- where the icon is (plain text)
def parse_icon_ref(text: str) -> tuple[str, int] | None:
    """'"C:\\x\\app.exe",0' or 'C:\\x\\app.exe,-101' or '%ProgramFiles%\\x\\app.ico' -> (path, index)."""
    t = os.path.expandvars((text or "").strip())
    if not t:
        return None
    if t.startswith('"'):
        end = t.find('"', 1)
        if end < 0:
            return None
        path, rest = t[1:end], t[end + 1:]
    else:
        m = FILE_RE.match(t)
        path, rest = (m.group(1), m.group(2)) if m else (t, "")
    idx = 0
    m = re.match(r"^\s*,\s*(-?\d{1,6})", rest)
    if m:
        idx = int(m.group(1))
    path = path.strip()
    return (path, idx) if path else None


def packed_guid(guid: str) -> str:
    """How Windows Installer writes a product code in the registry ({12345678-ABCD-...} -> 87654321DCBA...)."""
    g = guid.strip("{}").replace("-", "").upper()
    if len(g) != 32:
        return ""
    return (g[0:8][::-1] + g[8:12][::-1] + g[12:16][::-1]
            + "".join(g[i + 1] + g[i] for i in range(16, 32, 2)))


def is_local_file(path: str) -> bool:
    return bool(LOCAL_RE.match(path or "")) and not path.startswith("\\\\") and os.path.isfile(path)


def plain(name: str) -> str:
    """An app name to compare with a shortcut or program name: no version, bitness, language or brackets, letters and
    digits only ('Docker Desktop' and 'Docker Desktop.lnk', 'Node.js' and 'node.js')."""
    t = (name or "").lower()
    t = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", t)
    t = re.sub(r"\bv?\d+(?:\.\d+)+\b|\b(?:x64|x86|amd64|arm64|64-bit|32-bit|64 bit|32 bit)\b", " ", t)
    return re.sub(r"[^a-z0-9]", "", t)


def candidates(values: dict, msi_icon, shortcut=None, folder_exe=None, installer_files=None) -> list[tuple[str, int]]:
    """Every place the icon of an installed-apps entry can be read from, best first: [(path, index)].
    msi_icon(product_code) -> path or ''; installer_files(product_code) -> [path] (the icons Windows Installer keeps
    for the app's shortcuts); shortcut(name) -> [(path, index)]; folder_exe(folder, name) -> [path]."""
    out: list[tuple[str, int]] = []

    def add(path: str, idx: int) -> None:
        if path and is_local_file(path) and not NOT_APP_ICON.search(path) and \
                (path.lower(), idx) not in {(p.lower(), i) for p, i in out}:
            out.append((path, idx))
    ref = parse_icon_ref(str(values.get("DisplayIcon") or ""))
    if ref:
        add(*ref)
    code = str(values.get("_subkey") or "")
    if GUID_RE.match(code):
        p = msi_icon(code)
        ref = parse_icon_ref(p) if p else None
        if ref:
            add(*ref)
        for path in (installer_files(code) if installer_files else []) or []:
            add(path, 0)
    name = str(values.get("DisplayName") or "")
    if shortcut and name:
        for path, idx in shortcut(name) or []:
            add(path, idx)
    folder = os.path.expandvars(str(values.get("InstallLocation") or "").strip().strip('"'))
    if folder_exe and name and LOCAL_RE.match(folder):
        for path in folder_exe(folder, name) or []:
            add(path, 0)
    ref = parse_icon_ref(str(values.get("UninstallString") or ""))
    if ref:
        add(ref[0], 0)
    return out


def choose(values: dict, msi_icon) -> tuple[str, int] | None:
    """The first place candidates() finds (without shortcuts or the install folder)."""
    found = candidates(values, msi_icon)
    return found[0] if found else None


# --------------------------------------------------------------------------- Start menu shortcuts (plain bytes)
def parse_lnk(data: bytes) -> dict | None:
    """A Windows shortcut (.lnk): {"icon": the icon file it names, "index", "target": the program it starts}."""
    try:
        if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
            return None
        flags = struct.unpack_from("<I", data, 0x14)[0]
        index = struct.unpack_from("<i", data, 0x38)[0]
        pos = 0x4C
        if flags & 0x1:                                     # the target's ID list
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        target = ""
        if flags & 0x2:                                     # where the target is
            size = struct.unpack_from("<I", data, pos)[0]
            info = data[pos:pos + size]
            head, lflags = struct.unpack_from("<II", info, 4)
            if lflags & 0x1:
                base_off = struct.unpack_from("<I", info, 0x10)[0]
                suffix_off = struct.unpack_from("<I", info, 0x18)[0]
                if head >= 0x24:
                    ubase = struct.unpack_from("<I", info, 0x1C)[0]
                    end = ubase
                    while end + 1 < len(info) and info[end:end + 2] != b"\x00\x00":
                        end += 2
                    target = info[ubase:end].decode("utf-16-le", "replace")
                else:
                    target = info[base_off:info.index(b"\x00", base_off)].decode("mbcs" if os.name == "nt" else "latin-1",
                                                                                   "replace")
                suffix = info[suffix_off:info.index(b"\x00", suffix_off)].decode("latin-1", "replace")
                target += suffix
            pos += size
        unicode = bool(flags & 0x80)
        strings = {}
        for bit, name in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"), (0x20, "args"), (0x40, "icon")):
            if flags & bit:
                count = struct.unpack_from("<H", data, pos)[0]
                size = count * 2 if unicode else count
                raw = data[pos + 2:pos + 2 + size]
                strings[name] = raw.decode("utf-16-le" if unicode else "latin-1", "replace")
                pos += 2 + size
        icon = strings.get("icon", "")
        while pos + 8 <= len(data):                         # extra blocks: paths written with %ProgramFiles%
            size, sig = struct.unpack_from("<II", data, pos)
            if size < 8:
                break
            if sig in (0xA0000007, 0xA0000001) and size >= 0x314:
                raw = data[pos + 8 + 260:pos + 8 + 260 + 520]
                text = raw.decode("utf-16-le", "replace").split("\x00", 1)[0]
                if sig == 0xA0000007 and text:
                    icon = text
                elif sig == 0xA0000001 and text and not target:
                    target = text
            pos += size
        return {"icon": os.path.expandvars(icon.strip()), "index": index, "target": os.path.expandvars(target.strip())}
    except (struct.error, ValueError, IndexError):
        return None


def _profile_folder(sid: str) -> str:
    import winreg
    v = _values(winreg.HKEY_LOCAL_MACHINE, PROFILES + "\\" + sid.upper(), 0)
    return os.path.expandvars(str(v.get("ProfileImagePath") or ""))


def start_menus(sid: str | None, own: bool) -> list[str]:
    """The Start menu folders to look in: everyone's, and the person's own (theirs, or from their profile folder)."""
    out = [ntpath.join(os.environ.get("ProgramData", r"C:\ProgramData"), START_MENU)]
    if own and os.environ.get("APPDATA"):
        out.append(ntpath.join(os.environ["APPDATA"], START_MENU))
    elif sid:
        prof = _profile_folder(sid)
        if prof and LOCAL_RE.match(prof):
            out.append(ntpath.join(prof, "AppData", "Roaming", START_MENU))
    return out


def _shortcut_names(folder: str) -> dict:
    """{plain name: [shortcut paths]} of a Start menu folder (and its folders, three deep), read every 10 minutes."""
    now = time.monotonic()
    with _lock:
        got = _shortcuts.get(folder.lower())
        if got and now - got[0] < SHORTCUTS_SECONDS:
            return got[1]
    names: dict = {}
    seen = 0
    for top, dirs, files in os.walk(folder):
        if top[len(folder):].count(os.sep) >= 3:
            dirs[:] = []
        for f in files:
            if f.lower().endswith(".lnk"):
                seen += 1
                names.setdefault(plain(f[:-4]), []).append(os.path.join(top, f))
        if seen > SHORTCUTS_MAX:
            break
    with _lock:
        _shortcuts[folder.lower()] = (now, names)
    return names


def shortcut_icons(name: str, folders: list[str]) -> list[tuple[str, int]]:
    """The icons of the Start menu shortcuts named like the app ('Docker Desktop' -> Docker Desktop.lnk)."""
    want = plain(name)
    if len(want) < 2:
        return []
    out = []
    for folder in folders:
        if not os.path.isdir(folder):
            continue
        for path in _shortcut_names(folder).get(want, [])[:3]:
            try:
                if os.path.getsize(path) > SHORTCUT_BYTES_MAX:
                    continue
                with open(path, "rb") as f:
                    lnk = parse_lnk(f.read(SHORTCUT_BYTES_MAX))
            except OSError:
                continue
            if not lnk:
                continue
            ref = parse_icon_ref(lnk["icon"]) if lnk["icon"] else None
            if ref:
                out.append((ref[0], lnk["index"] if ref[1] == 0 else ref[1]))
            if lnk["target"].lower().endswith(".exe"):
                out.append((lnk["target"], 0))
    return out


def folder_exes(folder: str, name: str, listdir=None) -> list[str]:
    """The program in an app's install folder (or its bin folder) named like the app: Docker Desktop.exe for Docker
    Desktop, firefox.exe for Mozilla Firefox. Never a guess: a program with another name is not used."""
    listdir = listdir or os.listdir
    want = plain(name)
    if len(want) < 3:
        return []
    out = []
    for place in (folder, ntpath.join(folder, "bin")):
        try:
            files = listdir(place)[:FOLDER_EXES_MAX * 4]
        except OSError:
            continue
        for f in files:
            if not f.lower().endswith(".exe"):
                continue
            stem = plain(f[:-4])
            if stem and (stem == want or (len(stem) >= 4 and (want.endswith(stem) or want.startswith(stem))) or
                         (len(want) >= 4 and stem.startswith(want))):
                if not re.search(r"unins|uninst|setup|update|helper|crash", f, re.IGNORECASE):
                    out.append(ntpath.join(place, f))
    return out[:3]


# --------------------------------------------------------------------------- PNG pictures (plain bytes)
def png_bytes(width: int, height: int, rgba: bytes) -> bytes:
    raw = b"".join(b"\x00" + rgba[y * width * 4:(y + 1) * width * 4] for y in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (PNG_SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def decode_png(data: bytes) -> tuple[int, int, bytes] | None:
    """A PNG picture (8 bits, not interlaced: what app packages use) as RGBA pixels. None for anything else."""
    if not data.startswith(PNG_SIG):
        return None
    pos, head, plte, trns, idat = 8, None, b"", b"", []
    try:
        while pos + 8 <= len(data):
            n = struct.unpack_from(">I", data, pos)[0]
            kind, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + n]
            pos += 12 + n
            if kind == b"IHDR":
                head = struct.unpack(">IIBBBBB", body[:13])
            elif kind == b"PLTE":
                plte = body
            elif kind == b"tRNS":
                trns = body
            elif kind == b"IDAT":
                idat.append(body)
            elif kind == b"IEND":
                break
    except struct.error:
        return None
    if not head:
        return None
    w, h, depth, ctype, _comp, _filt, inter = head
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype)
    if depth != 8 or inter != 0 or not bpp or not (0 < w <= PNG_SIDE_MAX and 0 < h <= PNG_SIDE_MAX):
        return None
    stride = w * bpp
    want = h * (stride + 1)
    try:
        d = zlib.decompressobj()
        raw = d.decompress(b"".join(idat), want + 1)
    except zlib.error:
        return None
    if len(raw) < want:
        return None
    rows, prev = [], bytearray(stride)
    for y in range(h):
        f = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        if f == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif f == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif f == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif f == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        elif f != 0:
            return None
        rows.append(line)
        prev = line
    out = bytearray(w * h * 4)
    o = 0
    for line in rows:
        for x in range(w):
            if ctype == 6:
                out[o:o + 4] = line[x * 4:x * 4 + 4]
            elif ctype == 2:
                out[o:o + 4] = bytes((line[x * 3], line[x * 3 + 1], line[x * 3 + 2], 255))
            elif ctype == 0:
                g = line[x]
                out[o:o + 4] = bytes((g, g, g, 255))
            elif ctype == 4:
                g = line[x * 2]
                out[o:o + 4] = bytes((g, g, g, line[x * 2 + 1]))
            else:
                i = line[x]
                if i * 3 + 2 >= len(plte):
                    return None
                out[o:o + 4] = bytes((plte[i * 3], plte[i * 3 + 1], plte[i * 3 + 2], trns[i] if i < len(trns) else 255))
            o += 4
    return w, h, bytes(out)


def scale_rgba(w: int, h: int, rgba: bytes, size: int = SIZE) -> bytes:
    """The picture fitted into size x size (kept in proportion, centred), each new pixel the average of the old pixels
    it covers (colours weighted by how visible they are)."""
    s = size / max(w, h)
    tw, th = max(1, round(w * s)), max(1, round(h * s))
    ox, oy = (size - tw) // 2, (size - th) // 2
    out = bytearray(size * size * 4)
    fx, fy = w / tw, h / th
    for ty in range(th):
        y0, y1 = ty * fy, (ty + 1) * fy
        for tx in range(tw):
            x0, x1 = tx * fx, (tx + 1) * fx
            r = g = b = a = cover = 0.0
            for sy in range(int(y0), min(h, int(y1 + 0.999999))):
                wy = min(y1, sy + 1) - max(y0, sy)
                if wy <= 0:
                    continue
                for sx in range(int(x0), min(w, int(x1 + 0.999999))):
                    wx = min(x1, sx + 1) - max(x0, sx)
                    if wx <= 0:
                        continue
                    k = wx * wy
                    i = (sy * w + sx) * 4
                    al = rgba[i + 3] * k
                    r += rgba[i] * al
                    g += rgba[i + 1] * al
                    b += rgba[i + 2] * al
                    a += al
                    cover += k
            o = ((oy + ty) * size + ox + tx) * 4
            if a > 0 and cover > 0:
                out[o:o + 4] = bytes((min(255, round(r / a)), min(255, round(g / a)), min(255, round(b / a)),
                                      min(255, round(a / cover))))
    return bytes(out)


def too_light(rgba: bytes) -> bool:
    """A logo that is all white or nearly (drawn for a dark tile): it would not show on the IO Store's light tile."""
    seen = light = 0
    for i in range(0, len(rgba), 4):
        if rgba[i + 3] >= 128:
            seen += 1
            if 0.299 * rgba[i] + 0.587 * rgba[i + 1] + 0.114 * rgba[i + 2] >= 215:
                light += 1
    return seen > 0 and light / seen >= 0.9


def on_plate(rgba: bytes, color) -> bytes:
    """The picture on a square of one colour (as Windows shows a plated logo on its tile colour)."""
    out = bytearray(len(rgba))
    cr, cg, cb = color
    for i in range(0, len(rgba), 4):
        a = rgba[i + 3] / 255.0
        out[i] = round(rgba[i] * a + cr * (1 - a))
        out[i + 1] = round(rgba[i + 1] * a + cg * (1 - a))
        out[i + 2] = round(rgba[i + 2] * a + cb * (1 - a))
        out[i + 3] = 255
    return bytes(out)


def logo_png(data: bytes, bg=None, plate: bool = True, size: int = SIZE) -> bytes | None:
    """An app package's logo picture as the 64 x 64 PNG the pages show: on its tile colour when the app paints one
    behind it, on a dark tile when it is white on nothing. A PNG this code can't read is kept as it is if small."""
    got = decode_png(data)
    if not got:                         # a PNG kind this code does not read (16 bits, interlaced): kept if small
        whole = data.startswith(PNG_SIG) and data[12:16] == b"IHDR" and b"IEND" in data[-12:]
        return data if whole and len(data) <= 90 * 1024 else None
    w, h, rgba = got
    pic = scale_rgba(w, h, rgba, size)
    if bg and plate:
        pic = on_plate(pic, bg)
    elif too_light(pic):
        pic = on_plate(pic, bg or PLATE)
    return png_bytes(size, size, pic)


# --------------------------------------------------------------------------- the registry (Windows)
def _values(hive, path: str, view: int) -> dict:
    import winreg
    out = {}
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view) as k:
            i = 0
            while True:
                try:
                    name, value, _t = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[name] = value
                i += 1
    except OSError:
        return {}
    return out


def _msi_icon(code: str) -> str:
    import winreg
    packed = packed_guid(code)
    if not packed:
        return ""
    v = _values(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Installer\Products" + "\\" + packed,
                winreg.KEY_WOW64_64KEY)
    return str(v.get("ProductIcon") or "")


def installer_icons(code: str, listdir=None) -> list[str]:
    """The icons Windows Installer keeps for an MSI app (C:\\Windows\\Installer\\{product code}): the pictures of its
    shortcuts and its entry. .ico files first."""
    if not GUID_RE.match(code or ""):
        return []
    folder = ntpath.join(os.environ.get("SystemRoot", r"C:\Windows"), "Installer", code.upper())
    try:
        files = (listdir or os.listdir)(folder)[:50]
    except OSError:
        return []
    pics = [f for f in files if f.lower().endswith((".ico", ".exe"))]
    pics.sort(key=lambda f: (not f.lower().endswith(".ico"), f.lower()))
    return [ntpath.join(folder, f) for f in pics[:5]]


def _entry(key: str, my_sid: str | None) -> tuple[dict, str | None]:
    """The installed-apps entry of a key, and whose it is (a person's SID, or None for everyone). my_sid: the IO Store
    app (as that person: only their own entries); None: the agent (SYSTEM: any person's, from HKEY_USERS)."""
    import winreg
    key = (key or "").strip()
    m = KEY_RE.match(key.lower())
    if m:
        view = winreg.KEY_WOW64_64KEY if m.group(1) == "m64" else winreg.KEY_WOW64_32KEY
        sub = key.split(":", 1)[1]
        v = _values(winreg.HKEY_LOCAL_MACHINE, UNINSTALL + "\\" + sub, view)
        if v:
            v["_subkey"] = sub
        return v, None
    m = USER_KEY_RE.match(key)
    if not m:
        return {}, None
    sid, sub = m.group(1).lower(), key.split(":", 2)[2]
    if my_sid is not None:
        if sid != (my_sid or "").lower():
            return {}, None                      # only this person's own apps
        v = _values(winreg.HKEY_CURRENT_USER, UNINSTALL + "\\" + sub, 0)
    else:
        v = _values(winreg.HKEY_USERS, sid.upper() + "\\" + UNINSTALL + "\\" + sub, 0)
    if v:
        v["_subkey"] = sub
    return v, sid


def sources(key: str, my_sid: str | None) -> list[tuple[str, str, int, dict | None]]:
    """Where the icon of the app with this key can be read, best first: [(kind, path, index, logo)]: kind "logo" for
    an app package's picture (logo: what apppackages.logo_of says about it), "icon" for a file with icons."""
    key = (key or "").strip()
    if PACKAGE_KEY_RE.match(key):
        from . import apppackages
        root = apppackages.root_for(key, my_sid)
        logo = apppackages.logo_of(root) if root else None
        return [("logo", logo["path"], 0, logo)] if logo and is_local_file(logo["path"]) else []
    values, sid = _entry(key, my_sid)
    if not values:
        return []
    menus = start_menus(sid, my_sid is not None and sid is not None) if sid else start_menus(None, my_sid is not None)
    found = candidates(values, _msi_icon, shortcut=lambda name: shortcut_icons(name, menus), folder_exe=folder_exes,
                       installer_files=installer_icons)
    return [("icon", p, i, None) for p, i in found]


def source_for(key: str, my_sid: str) -> tuple[str, int] | None:
    """The first file with the icon of an installed-apps entry, for the IO Store app (as the person)."""
    for kind, path, idx, _logo in sources(key, my_sid or ""):
        if kind == "icon":
            return path, idx
    return None


def source_any(key: str) -> tuple[str, int] | None:
    """As source_for, for the IO Store agent (SYSTEM): an app in a person's own profile (u:<sid>:<subkey>) is read
    from HKEY_USERS\\<sid>, whose settings Windows keeps loaded while the person is signed in."""
    for kind, path, idx, _logo in sources(key, None):
        if kind == "icon":
            return path, idx
    return None


# --------------------------------------------------------------------------- the picture (Windows)
def bgra_to_rgba(bgra: bytes, mask: bytes | None) -> bytes | None:
    """32-bit Windows pixels (blue, green, red, alpha) to PNG pixels. Old icons have no alpha: then the mask
    says which pixels are transparent (white in the mask). None when nothing would be visible."""
    n = len(bgra) // 4
    has_alpha = any(bgra[i * 4 + 3] for i in range(n))
    out = bytearray(len(bgra))
    for i in range(n):
        b, g, r, a = bgra[i * 4:i * 4 + 4]
        if not has_alpha:
            a = 0 if (mask is not None and mask[i * 4]) else 255
        out[i * 4:i * 4 + 4] = bytes((r, g, b, a))
    if not any(out[i * 4 + 3] for i in range(n)):
        return None
    return bytes(out)


_api = None
_api_lock = threading.Lock()
_extract_lock = threading.Lock()


def _win():
    """Windows' icon and drawing functions, set up once for this process. The IO Store app reads several icons at
    the same time (one thread each): their function types and structures must never be set again while another
    read is using them (before Step 6x, a read that overlapped another could fail and leave the app's letter)."""
    global _api
    with _api_lock:
        if _api is not None:
            return _api
        import ctypes
        from ctypes import wintypes

        class ICONINFO(ctypes.Structure):
            _fields_ = [("fIcon", wintypes.BOOL), ("xHotspot", wintypes.DWORD), ("yHotspot", wintypes.DWORD),
                        ("hbmMask", wintypes.HBITMAP), ("hbmColor", wintypes.HBITMAP)]

        class BITMAP(ctypes.Structure):
            _fields_ = [("bmType", wintypes.LONG), ("bmWidth", wintypes.LONG), ("bmHeight", wintypes.LONG),
                        ("bmWidthBytes", wintypes.LONG), ("bmPlanes", wintypes.WORD), ("bmBitsPixel", wintypes.WORD),
                        ("bmBits", ctypes.c_void_p)]

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                        ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                        ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                        ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                        ("biClrImportant", wintypes.DWORD)]

        class BITMAPINFO(ctypes.Structure):
            _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 4)]

        # own copies of the DLLs: the types set here never change those other code sets on ctypes.windll
        user32, gdi32, shell32 = ctypes.WinDLL("user32"), ctypes.WinDLL("gdi32"), ctypes.WinDLL("shell32")
        user32.GetIconInfo.argtypes = [wintypes.HICON, ctypes.POINTER(ICONINFO)]
        user32.GetIconInfo.restype = wintypes.BOOL
        user32.GetDC.argtypes = [wintypes.HWND]
        user32.GetDC.restype = wintypes.HDC
        user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        user32.DestroyIcon.argtypes = [wintypes.HICON]
        user32.PrivateExtractIconsW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                                ctypes.POINTER(wintypes.HICON), ctypes.POINTER(wintypes.UINT),
                                                wintypes.UINT, wintypes.UINT]
        user32.PrivateExtractIconsW.restype = wintypes.UINT
        shell32.ExtractIconExW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(wintypes.HICON),
                                           ctypes.POINTER(wintypes.HICON), wintypes.UINT]
        shell32.ExtractIconExW.restype = wintypes.UINT
        gdi32.GetObjectW.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p]
        gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT, ctypes.c_void_p,
                                    ctypes.POINTER(BITMAPINFO), wintypes.UINT]
        gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        _api = types.SimpleNamespace(ctypes=ctypes, wintypes=wintypes, user32=user32, gdi32=gdi32, shell32=shell32,
                                     ICONINFO=ICONINFO, BITMAP=BITMAP, BITMAPINFOHEADER=BITMAPINFOHEADER,
                                     BITMAPINFO=BITMAPINFO)
        return _api


def _hicon_png(hicon) -> bytes | None:
    w32 = _win()
    ctypes = w32.ctypes
    ii = w32.ICONINFO()
    if not w32.user32.GetIconInfo(hicon, ctypes.byref(ii)):
        return None
    hdc = None
    try:
        if not ii.hbmColor:
            return None                              # a black-and-white icon: the letter tile looks better
        bm = w32.BITMAP()
        if not w32.gdi32.GetObjectW(ii.hbmColor, ctypes.sizeof(w32.BITMAP), ctypes.byref(bm)):
            return None
        w, h = int(bm.bmWidth), int(bm.bmHeight)
        if not (0 < w <= 256 and 0 < h <= 256):
            return None
        bmi = w32.BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(w32.BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth, bmi.bmiHeader.biHeight = w, -h          # rows from the top
        bmi.bmiHeader.biPlanes, bmi.bmiHeader.biBitCount, bmi.bmiHeader.biCompression = 1, 32, 0
        hdc = w32.user32.GetDC(None)
        color = (ctypes.c_ubyte * (w * h * 4))()
        if w32.gdi32.GetDIBits(hdc, ii.hbmColor, 0, h, color, ctypes.byref(bmi), 0) != h:
            return None
        mask = None
        if ii.hbmMask:
            mb = (ctypes.c_ubyte * (w * h * 4))()
            if w32.gdi32.GetDIBits(hdc, ii.hbmMask, 0, h, mb, ctypes.byref(bmi), 0) == h:
                mask = bytes(mb)
        rgba = bgra_to_rgba(bytes(color), mask)
        return png_bytes(w, h, rgba) if rgba else None
    finally:
        if hdc:
            w32.user32.ReleaseDC(None, hdc)
        for bmp in (ii.hbmColor, ii.hbmMask):
            if bmp:
                w32.gdi32.DeleteObject(bmp)


def extract_png(path: str, index: int, size: int = SIZE) -> bytes | None:
    """The icon of a file (an .exe, .dll or .ico) as a PNG of size x size. One read at a time in this process."""
    w32 = _win()
    ctypes, wintypes = w32.ctypes, w32.wintypes
    with _extract_lock:
        hicon = wintypes.HICON()
        icon_id = wintypes.UINT()
        got = w32.user32.PrivateExtractIconsW(path, index, size, size, ctypes.byref(hicon), ctypes.byref(icon_id), 1, 0)
        if got in (0, 0xFFFFFFFF) or not hicon:
            hicon = wintypes.HICON()
            if w32.shell32.ExtractIconExW(path, index, ctypes.byref(hicon), None, 1) == 0 or not hicon:
                return None
        try:
            return _hicon_png(hicon)
        finally:
            w32.user32.DestroyIcon(hicon)


def render(src: tuple, size: int = SIZE) -> bytes | None:
    """The picture of one place sources() found, as a PNG of size x size (an icon file: up to 256 x 256)."""
    kind, path, idx, logo = src
    if kind == "logo":
        try:
            if os.path.getsize(path) > 2 * 1024 * 1024:
                return None
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return None
        return logo_png(data, (logo or {}).get("bg"), (logo or {}).get("plate", True), size)
    return extract_png(path, idx, size)


def png_for(key: str, my_sid: str | None, size: int = SIZE) -> tuple[bytes | None, str]:
    """The app's icon as a PNG, and where it came from (for the self-test): each place is tried in turn."""
    tried = []
    try:
        found = sources(key, my_sid)
    except Exception as exc:  # noqa: BLE001 - not on Windows, or the registry can't be read
        return None, f"could not look ({type(exc).__name__})"
    for src in found:
        try:
            png = render(src, size)
        except Exception:  # noqa: BLE001 - the next place is tried
            png = None
        if png:
            return png, f"{src[0]} {src[1]}"
        tried.append(src[1])
    return None, ("nothing in " + ", ".join(tried)) if tried else "no place with an icon"


# --------------------------------------------------------------------------- for the page
def _folder() -> Path:
    from .winbits import app_dir
    d = app_dir() / "icons-local"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prune(folder: Path) -> None:
    try:
        files = sorted(folder.glob("*.png"), key=lambda p: p.stat().st_mtime)
        for p in files[:-KEEP]:
            p.unlink()
    except OSError:
        pass


def _read_kept(path: Path) -> bytes | None:
    """An icon kept before, or None (not there, or being written by another read at this moment)."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return data if data.startswith(PNG_SIG) else None


def _keep(path: Path, png: bytes) -> None:
    """Keep the icon for next time. Two apps can share one icon file (Office's apps, Windows' compatibility
    fixes): when another read writes the same file at this moment, Windows refuses one of them; the picture is
    still shown, only this copy is not kept."""
    tmp = path.with_name(f"{path.stem}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_bytes(png)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return
    _prune(path.parent)


def icon_for(key: str, my_sid: str, log=None) -> str | None:
    """The app's icon as a data: address for the page, or None (the page keeps the letter tile). Each place is tried
    on its own: one that fails does not stop the next. "No icon" is kept for this session only when every place was
    looked at without an error."""
    with _lock:
        if key in _memory:
            return _memory[key]
    data, trouble = None, False
    try:
        found = sources(key, my_sid or "")
    except Exception:  # noqa: BLE001 - an icon is never worth an error on the page
        if log:
            log.debug("No icon places for %s", key, exc_info=True)
        found, trouble = [], True
    folder = None
    for src in found:
        kind, path, idx, _logo = src
        png = None
        try:
            st = os.stat(path)
            name = hashlib.sha1(f"{kind}|{path.lower()}|{idx}|{int(st.st_mtime)}|{st.st_size}|{SIZE}|2"
                                .encode()).hexdigest()[:24]
            folder = folder or _folder()
            cached = folder / f"{name}.png"
            png = _read_kept(cached)
            if png is None:
                png = render(src)
                if png:
                    _keep(cached, png)
        except Exception:  # noqa: BLE001 - the next place is tried
            if log:
                log.debug("Icon of %s not read from %s", key, path, exc_info=True)
            png, trouble = None, True
        if png:
            data = "data:image/png;base64," + base64.b64encode(png).decode("ascii")
            break
    if data or not trouble:
        with _lock:
            _memory[key] = data
    return data
