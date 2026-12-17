"""Windows app packages: the kind of app the Microsoft Store installs (MSIX, for example Windows App, Claude, Windows
Subsystem for Linux). Windows' list of installed programs (the Uninstall entries) does not have them, so they are
read here: which ones a person has, the name Windows shows for each, its version and its logo.

Read from the registry and from each package's own manifest (AppxManifest.xml), with no PowerShell and no admin
rights:

    - a person's packages: their own part of the registry ...\\AppModel\\Repository\\Packages, read as them by the
      IO Store app (HKEY_CURRENT_USER), or by the agent as SYSTEM in HKEY_USERS\\<sid>_Classes while they are signed in
    - packages installed for everyone (provisioned: Windows adds them for each person when they sign in):
      HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications

A name written as "ms-resource:AppName" is read from the package's own texts (SHLoadIndirectString: by the package's
full name, else by its resources.pri file, which also works for a package of another person). Frameworks, resource
packages, Windows' own system parts and packages with no app in the Start menu are left out.

The agent imports this module too (as SYSTEM), like appicons.py. Only files on this laptop's own drives are read,
a file is never run, and a manifest bigger than MANIFEST_MAX is not read.
"""

from __future__ import annotations

import ntpath
import os
import re
import threading
import time
import xml.etree.ElementTree as ET

REPO = r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
PROVISIONED = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications"
ALL_USER_STORE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore"
MACHINE_REPO = (r"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel"
                r"\PackageRepository\Packages")
FULL_RE = re.compile(r"^([A-Za-z0-9.\-]{2,50})_([0-9]{1,5}(?:\.[0-9]{1,5}){3})_([A-Za-z0-9]{0,10})_"
                     r"([A-Za-z0-9.\-~]{0,40})_([a-z0-9]{13})$", re.IGNORECASE)
FAMILY_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)
SID_RE = re.compile(r"^s-1-[0-9-]{3,120}$", re.IGNORECASE)
LOCAL_RE = re.compile(r"^[A-Za-z]:\\")
# Microsoft's own publisher IDs (Windows' built-in apps and Microsoft's Store apps)
MICROSOFT = ("8wekyb3d8bbwe", "cw5n1h2txyewy")
MANIFEST_MAX = 4 * 1024 * 1024
LOGO_MIN_PX = 48
LOGO_WANT_PX = 64
NAME_MAX = 200
RETRY_SECONDS = 30 * 60
_manifests: dict = {}
_texts: dict = {}
_lock = threading.Lock()


# --------------------------------------------------------------------------- names (plain text)
def parse_full(full: str) -> dict | None:
    """'Microsoft.WindowsCalculator_11.2502.2.0_x64__8wekyb3d8bbwe' -> its parts and its family name."""
    m = FULL_RE.match((full or "").strip())
    if not m:
        return None
    name, version, arch, resource, pub = m.groups()
    return {"name": name, "version": version, "arch": arch.lower(), "resource": resource, "publisher_id": pub.lower(),
            "family": f"{name}_{pub}".lower(), "family_name": f"{name}_{pub.lower()}"}


def _version_key(version: str) -> tuple:
    try:
        return tuple(int(x) for x in str(version or "").split("."))
    except ValueError:
        return (0,)


def pretty(identity: str) -> str:
    """A name from a package's identity when it has no readable one: 'MicrosoftCorporationII.WindowsSubsystemForLinux'
    -> 'Windows Subsystem For Linux'."""
    last = (identity or "").split(".")[-1] or identity or ""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", last)
    return " ".join(words.split())[:NAME_MAX]


def resource_uris(value: str, identity: str) -> list[str]:
    """The resource names to try for a manifest text 'ms-resource:...' (as Windows reads it: a bare key is in the
    package's Resources)."""
    rest = (value or "").strip()[len("ms-resource:"):]
    if not rest:
        return []
    if rest.startswith("//"):
        return ["ms-resource:" + rest]
    if rest.startswith("/"):
        return [f"ms-resource://{identity}{rest}"]
    if "/" in rest:
        return [f"ms-resource://{identity}/{rest}", f"ms-resource://{identity}/Resources/{rest}"]
    return [f"ms-resource://{identity}/Resources/{rest}", f"ms-resource://{identity}/{rest}"]


def load_indirect(source: str) -> str:
    """Windows' own reader of '@{...}' texts (SHLoadIndirectString). '' when it can't read it."""
    import ctypes
    from ctypes import wintypes
    fn = ctypes.windll.shlwapi.SHLoadIndirectString
    fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.UINT, ctypes.c_void_p]
    fn.restype = ctypes.c_long
    buf = ctypes.create_unicode_buffer(1024)
    try:
        if fn(source, buf, len(buf), None) != 0:
            return ""
    except OSError:
        return ""
    return buf.value


def resolve(value: str, full: str, root: str, identity: str, load=None) -> str:
    """A manifest text as Windows shows it: plain text as it is; 'ms-resource:...' read from the package (by its
    full name, then by its resources.pri file). '' when it can't be read."""
    t = (value or "").strip()
    if not t:
        return ""
    if not t.lower().startswith("ms-resource:"):
        return t[:NAME_MAX]
    key = (full.lower(), t)
    now = time.monotonic()
    with _lock:
        got = _texts.get(key)
        if got is not None and (got[0] or now - got[1] < RETRY_SECONDS):
            return got[0]
    load = load or load_indirect
    pri = ntpath.join(root, "resources.pri") if root else ""
    found = ""
    for uri in resource_uris(t, identity):
        for src in ("@{" + full + "?" + uri + "}", ("@{" + pri + "?" + uri + "}") if pri else ""):
            if not src:
                continue
            got = (load(src) or "").strip()
            if got and not got.lower().startswith(("ms-resource:", "@{")):
                found = got[:NAME_MAX]
                break
        if found:
            break
    with _lock:
        if len(_texts) > 5000:
            _texts.clear()
        _texts[key] = (found, now)                  # a text that could not be read is tried again later
    return found


def _indirect(source: str, load) -> str:
    """An '@{...}' text Windows keeps in the registry, read once (again later when it could not be read)."""
    key = ("@", source)
    now = time.monotonic()
    with _lock:
        got = _texts.get(key)
        if got is not None and (got[0] or now - got[1] < RETRY_SECONDS):
            return got[0]
    text = (load(source) or "").strip()
    if text.lower().startswith(("ms-resource:", "@{")):
        text = ""
    with _lock:
        _texts[key] = (text[:NAME_MAX], now)
    return text[:NAME_MAX]


# --------------------------------------------------------------------------- the manifest (plain text)
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_manifest(text) -> dict | None:
    """What the IO Store needs from AppxManifest.xml. None when it is not a package manifest."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    if _local(root.tag) != "Package":
        return None
    out = {"identity": "", "version": "", "publisher": "", "display": "", "publisher_display": "", "logo": "",
           "framework": False, "resource": False, "apps": []}
    for child in root:
        tag = _local(child.tag)
        if tag == "Identity":
            out["identity"] = child.get("Name") or ""
            out["version"] = child.get("Version") or ""
            out["publisher"] = child.get("Publisher") or ""
        elif tag == "Properties":
            for p in child:
                pt, val = _local(p.tag), (p.text or "").strip()
                if pt == "DisplayName":
                    out["display"] = val
                elif pt == "PublisherDisplayName":
                    out["publisher_display"] = val
                elif pt == "Logo":
                    out["logo"] = val
                elif pt == "Framework":
                    out["framework"] = val.lower() == "true"
                elif pt == "ResourcePackage":
                    out["resource"] = val.lower() == "true"
        elif tag == "Applications":
            for app in child:
                if _local(app.tag) != "Application":
                    continue
                ve = next((v for v in app if _local(v.tag) == "VisualElements"), None)
                if ve is None:
                    continue
                attrs = {_local(k): v for k, v in ve.attrib.items()}
                out["apps"].append({
                    "id": app.get("Id") or "",
                    "display": attrs.get("DisplayName") or "",
                    "small": attrs.get("Square44x44Logo") or attrs.get("Square30x30Logo") or attrs.get("SmallLogo") or "",
                    "large": attrs.get("Square150x150Logo") or attrs.get("Logo") or "",
                    "bg": attrs.get("BackgroundColor") or "",
                    "listed": (attrs.get("AppListEntry") or "").lower() != "none"})
    return out if out["identity"] else None


def read_manifest(root: str) -> dict | None:
    """The package's manifest, read once per change of the file."""
    path = ntpath.join(root or "", "AppxManifest.xml")
    if not is_local(path):
        return None
    try:
        st = os.stat(path)
        if st.st_size > MANIFEST_MAX:
            return None
        key = (path.lower(), int(st.st_mtime), st.st_size)
        with _lock:
            if key in _manifests:
                return _manifests[key]
        with open(path, "rb") as f:
            data = f.read(MANIFEST_MAX + 1)
    except OSError:
        return None
    m = parse_manifest(data)
    with _lock:
        if len(_manifests) > 2000:
            _manifests.clear()
        _manifests[key] = m
    return m


def is_local(path: str) -> bool:
    return bool(LOCAL_RE.match(path or "")) and not (path or "").startswith("\\\\")


def windows_part(root: str) -> bool:
    """A package of Windows itself (in the Windows folder: SystemApps, ImmersiveControlPanel...)."""
    win = ntpath.normcase(os.environ.get("SystemRoot", r"C:\Windows")).rstrip("\\")
    return ntpath.normcase(root or "").startswith(win + "\\")


def describe(full: str, root: str, registry_name: str = "", read=None, load=None) -> dict | None:
    """An app package as an installed app: {"name", "version", "publisher", "family", "full", "root", "microsoft",
    "listed"}. None for what is not an app of its own (a framework, a resource package, a part of Windows).
    listed False: no app of it in the Start menu (Windows Subsystem for Linux has only its command): it is still
    the app winget and the Updates page mean, and has its logo, but it is not listed on the Installed page."""
    parts = parse_full(full)
    if not parts or not root or windows_part(root):
        return None
    m = (read or read_manifest)(root)
    if not m or m["framework"] or m["resource"]:
        return None
    apps = [a for a in m["apps"] if a["listed"]] or m["apps"] or [{"display": ""}]
    load = load or load_indirect
    name = ""
    if registry_name.startswith("@"):
        name = _indirect(registry_name, load)
    elif registry_name and not registry_name.lower().startswith("ms-resource:"):
        name = registry_name.strip()
    for text in (m["display"], apps[0]["display"]):
        if not name:
            name = resolve(text, full, root, m["identity"] or parts["name"], load)
    name = " ".join((name or pretty(m["identity"] or parts["name"])).split())[:NAME_MAX]
    pub = resolve(m["publisher_display"], full, root, m["identity"] or parts["name"], load)
    if not pub:
        cn = re.search(r"CN=([^,]+)", m["publisher"] or "")
        pub = cn.group(1).strip().strip('"') if cn else ""
    return {"name": name, "version": m["version"] or parts["version"], "publisher": pub[:NAME_MAX],
            "family": parts["family"], "family_name": parts["family_name"], "full": full, "root": root,
            "microsoft": parts["publisher_id"] in MICROSOFT, "listed": any(a["listed"] for a in m["apps"])}


# --------------------------------------------------------------------------- the registry (Windows)
def _subkeys(hive, path: str) -> list[str]:
    import winreg
    out = []
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as k:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        return []
    return out


def _values(hive, path: str) -> dict:
    import winreg
    out = {}
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as k:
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


def machine_root(full: str) -> str:
    """Where a package is installed, from the machine's package list (else the usual folder)."""
    import winreg
    path = str(_values(winreg.HKEY_LOCAL_MACHINE, MACHINE_REPO + "\\" + full).get("Path") or "").strip()
    if not path:
        path = ntpath.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WindowsApps", full)
    path = os.path.expandvars(path)
    return path if is_local(path) else ""


def _person_hive(sid: str, own: bool):
    """(hive, path) of a person's package list: theirs (HKEY_CURRENT_USER, as them) or HKEY_USERS\\<sid>_Classes."""
    import winreg
    if own:
        return winreg.HKEY_CURRENT_USER, "Software\\Classes\\" + REPO
    return winreg.HKEY_USERS, sid.upper() + "_Classes\\" + REPO


def _person_fulls(sid: str, own: bool) -> list[tuple[str, dict]]:
    """[(full name, its values in the person's list)]: from the person's own registry, else from the machine's list
    of each person's packages (AppxAllUserStore\\<sid>, readable as SYSTEM)."""
    import winreg
    hive, path = _person_hive(sid, own)
    fulls = _subkeys(hive, path)
    if fulls:
        return [(f, _values(hive, path + "\\" + f)) for f in fulls]
    return [(f, {}) for f in _subkeys(winreg.HKEY_LOCAL_MACHINE, ALL_USER_STORE + "\\" + sid.upper())]


def _best(entries: list[dict]) -> list[dict]:
    """One entry per family: the newest version."""
    out: dict[str, dict] = {}
    for e in entries:
        old = out.get(e["family"])
        if old is None or _version_key(e["version"]) > _version_key(old["version"]):
            out[e["family"]] = e
    return [out[k] for k in sorted(out)]


def person_packages(sid: str, own: bool = False) -> list[dict]:
    """The app packages of one person (signed in), as installed apps: key u:<sid>:pkg:<family>, scope user."""
    sid = (sid or "").lower()
    if not SID_RE.match(sid):
        return []
    found = []
    for full, v in _person_fulls(sid, own):
        parts = parse_full(full)
        if not parts or parts["resource"] not in ("", "~"):
            continue
        root = os.path.expandvars(str(v.get("PackageRootFolder") or "").strip()) or machine_root(full)
        if not is_local(root):
            continue
        d = describe(full, root, str(v.get("DisplayName") or ""))
        if d:
            found.append(d)
    return [dict(e, key=f"u:{sid}:pkg:{e['family']}"[:200], scope="user", kind="package", install_date="")
            for e in _best(found)]


def provisioned_packages() -> list[dict]:
    """App packages installed for everyone on this laptop (Windows adds them for each person when they sign in):
    key pkg:<family>, scope machine. Read as SYSTEM (an account without admin rights may get none)."""
    import winreg
    found = []
    for full in _subkeys(winreg.HKEY_LOCAL_MACHINE, PROVISIONED):
        parts = parse_full(full)
        if not parts or parts["resource"] not in ("", "~"):
            continue
        root = machine_root(full)
        d = describe(full, root) if root else None
        if d:
            found.append(d)
    return [dict(e, key=f"pkg:{e['family']}"[:200], scope="machine", kind="package", install_date="")
            for e in _best(found)]


def root_for(key: str, my_sid: str | None) -> str:
    """The folder of the newest package of an app key: u:<sid>:pkg:<family> (my_sid: the IO Store app, as that
    person, only their own; None: the agent, any signed-in person), pkg:<family> or store:<family> (for everyone)."""
    import winreg
    key = (key or "").strip().lower()
    m = re.match(r"^u:(s-1-[0-9-]{3,120}):pkg:([a-z0-9.\-]{2,50}_[a-z0-9]{13})$", key)
    if m:
        sid, family = m.group(1), m.group(2)
        if my_sid is not None and sid != (my_sid or "").lower():
            return ""
        best, root = None, ""
        for full, v in _person_fulls(sid, my_sid is not None):
            parts = parse_full(full)
            if parts and parts["family"] == family and parts["resource"] in ("", "~"):
                if best is None or _version_key(parts["version"]) > _version_key(best):
                    r = os.path.expandvars(str(v.get("PackageRootFolder") or ""))
                    best, root = parts["version"], r or machine_root(full)
        return root if is_local(root) else ""
    m = re.match(r"^(?:pkg|store):([a-z0-9.\-]{2,50}_[a-z0-9]{13})$", key)
    if not m:
        return ""
    family, best, root = m.group(1), None, ""
    for where in (PROVISIONED, MACHINE_REPO):
        for full in _subkeys(winreg.HKEY_LOCAL_MACHINE, where):
            parts = parse_full(full)
            if parts and parts["family"] == family and parts["resource"] in ("", "~"):
                if best is None or _version_key(parts["version"]) > _version_key(best):
                    best, root = parts["version"], machine_root(full)
        if root:
            break
    return root if is_local(root) else ""


# --------------------------------------------------------------------------- the logo
QUAL_RE = re.compile(r"^(scale|targetsize|altform|contrast|theme|lang|language|dxfeaturelevel|layoutdir|homeregion|"
                     r"configuration|devicefamily)-", re.IGNORECASE)
BASE_PX = {"square44x44logo": 44, "square30x30logo": 30, "smalllogo": 30, "square150x150logo": 150, "logo": 150,
           "storelogo": 50}


def _qualifiers(text: str) -> dict:
    out = {}
    for part in re.split(r"[_.\\/]", text or ""):
        if "-" in part and QUAL_RE.match(part):
            k, v = part.split("-", 1)
            out[k.lower()] = v.lower()
    return out


def logo_files(root: str, ref: str, listdir=None, isdir=None) -> list[dict]:
    """Every picture Windows can show for a logo the manifest names ('Assets\\Square44x44Logo.png'): the files with
    scale-, targetsize- and altform- qualifiers in their name or folder. [{"path", "px", "plate", "light"}]:
    plate False for a picture drawn without a coloured tile behind it (altform-unplated)."""
    listdir = listdir or os.listdir
    isdir = isdir or os.path.isdir
    ref = (ref or "").replace("/", "\\").strip("\\")
    if not ref or ".." in ref.split("\\"):
        return []
    folder, name = ntpath.split(ref)
    stem, ext = ntpath.splitext(name)
    if not stem or ext.lower() not in (".png", ".jpg", ".jpeg"):
        return []
    base = BASE_PX.get(stem.lower(), 44 if "44" in stem else 150 if "150" in stem else 50)
    top = ntpath.join(root, folder) if folder else root
    places = [(top, "")]
    try:
        names = listdir(top)
    except OSError:
        return []
    for n in names:
        if QUAL_RE.match(n) and isdir(ntpath.join(top, n)):
            places.append((ntpath.join(top, n), n))
    out = []
    for place, sub in places:
        try:
            files = names if place == top else listdir(place)
        except OSError:
            continue
        for f in files:
            fl = f.lower()
            if fl == name.lower():
                q = _qualifiers(sub)
            elif fl.startswith(stem.lower() + ".") and fl.endswith(ext.lower()):
                q = _qualifiers(sub + "_" + f[len(stem) + 1:-len(ext)])
            else:
                continue
            if "contrast" in q and q["contrast"] != "standard":
                continue                                   # the high-contrast pictures
            if q.get("theme") == "dark":
                continue
            px = base
            if "targetsize" in q and q["targetsize"].isdigit():
                px = int(q["targetsize"])
            elif "scale" in q and q["scale"].isdigit():
                px = base * int(q["scale"]) // 100
            alt = q.get("altform", "")
            out.append({"path": ntpath.join(place, f), "px": px, "plate": "unplated" not in alt,
                        "light": alt == "lightunplated"})
    return out


def bg_color(text: str) -> tuple[int, int, int] | None:
    """A manifest BackgroundColor ('#0078D4', or a few named colours) as RGB; None for transparent or unknown."""
    t = (text or "").strip().lower()
    named = {"black": "#000000", "white": "#ffffff", "blue": "#0000ff", "red": "#ff0000", "green": "#008000",
             "navy": "#000080", "gray": "#808080", "grey": "#808080", "darkblue": "#00008b", "purple": "#800080",
             "teal": "#008080", "orange": "#ffa500", "darkgreen": "#006400", "maroon": "#800000"}
    t = named.get(t, t)
    m = re.fullmatch(r"#?([0-9a-f]{6})", t)
    if not m:
        return None
    h = m.group(1)
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def choose_logo(files: list[dict], bg) -> dict | None:
    """The best picture for a 64 x 64 icon on a light tile: big enough (48 px or more, nearest to 64), drawn for a
    light background when the app has one, without a coloured tile when the app paints one behind it."""
    if not files:
        return None

    def rank(f):                       # a bigger picture made smaller looks better than a smaller one made bigger
        return (f["px"] < LOGO_MIN_PX, not f["light"], bool(bg) and f["plate"], f["px"] < LOGO_WANT_PX,
                abs(f["px"] - LOGO_WANT_PX) if f["px"] >= LOGO_MIN_PX else -f["px"])
    return sorted(files, key=rank)[0]


def logo_of(root: str, manifest: dict | None = None, listdir=None, isdir=None) -> dict | None:
    """The package's logo picture: {"path", "px", "plate", "light", "bg"} (bg: the tile colour Windows paints behind
    a plated logo, or None)."""
    m = manifest or read_manifest(root)
    if not m:
        return None
    apps = [a for a in m["apps"] if a["listed"]] or m["apps"]
    first = apps[0] if apps else {"small": "", "large": "", "bg": ""}
    bg = bg_color(first.get("bg", ""))
    small = None
    for ref in (first.get("small"), first.get("large"), m.get("logo")):
        pick = choose_logo(logo_files(root, ref or "", listdir, isdir), bg)
        if pick and ref == m.get("logo"):
            pick = dict(pick, plate=False)     # the Store's picture is drawn whole, with no tile behind it
        if pick and pick["px"] >= LOGO_MIN_PX:
            return dict(pick, bg=bg)
        if pick and (small is None or pick["px"] > small["px"]):
            small = pick
    return dict(small, bg=bg) if small else None
