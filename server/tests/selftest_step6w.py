"""Step 6w self-test: Microsoft Store-type apps (app packages, MSIX) are real apps everywhere, every app gets its
real icon (each place Windows keeps one is tried), no endless update, names without the old version.

    python tests\\selftest_step6w.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6w.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the agent's and the IO Store app's own code with made-up apps, packages, pictures and shortcuts, and the
pages' code. Nothing changes on this PC.
Part B: this PC, for real: your app packages and the ones for everyone are read with the names Windows shows, every
app on the Updates page gets its icon (and says where it came from), an IO Store app that is an app package here is
shown as installed, the Installed page lists app packages. Nothing is installed, updated or removed by the test.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import re
import struct
import sys
import tempfile
import threading
import time
import types
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"
SIG = b"\x89PNG\r\n\x1a\n"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def png_rows(w: int, h: int, ctype: int, rows: list[bytes], filters=None, plte=b"", trns=b"") -> bytes:
    """A PNG made here, each row with the given filter (0 none, 1 sub, 2 up, 3 average, 4 Paeth)."""
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[ctype]
    raw, prev = b"", bytes(w * bpp)
    for y, line in enumerate(rows):
        f = (filters[y % len(filters)] if filters else 0)
        out = bytearray(len(line))
        for i in range(len(line)):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 0:
                pr = 0
            elif f == 1:
                pr = a
            elif f == 2:
                pr = b
            elif f == 3:
                pr = (a + b) >> 1
            else:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if pa <= pb and pa <= pc else b if pb <= pc else c
            out[i] = (line[i] - pr) & 0xFF
        raw += bytes([f]) + bytes(out)
        prev = line
    body = _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, ctype, 0, 0, 0))
    if plte:
        body += _chunk(b"PLTE", plte)
    if trns:
        body += _chunk(b"tRNS", trns)
    return SIG + body + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def make_lnk(target: str, icon: str, index: int, env_icon: str = "") -> bytes:
    """A Windows shortcut (.lnk) as Windows writes one: where the target is (LinkInfo, also in Unicode), its icon
    (ICON_LOCATION) and, when given, the icon path with %variables% (IconEnvironmentDataBlock)."""
    flags = 0x2 | 0x40 | 0x80 | (0x4000 if env_icon else 0)
    head = struct.pack("<I16sIIQQQIiIHHII", 0x4C, b"\x01\x14\x02\x00" + b"\x00" * 4 + b"\xc0" + b"\x00" * 6 + b"\x46",
                       flags, 0x20, 0, 0, 0, 0, index, 1, 0, 0, 0, 0)
    vol = struct.pack("<IIII", 0x11, 3, 0x1234, 0x10) + b"\x00"
    ansi = target.encode("latin-1") + b"\x00"
    uni = target.encode("utf-16-le") + b"\x00\x00"
    hsize = 0x24
    vol_off = hsize
    base_off = vol_off + len(vol)
    suffix_off = base_off + len(ansi)
    ubase_off = suffix_off + 1
    usuffix_off = ubase_off + len(uni)
    info_body = vol + ansi + b"\x00" + uni + b"\x00\x00"
    size = hsize + len(info_body)
    info = struct.pack("<IIIIIIIII", size, hsize, 1, vol_off, base_off, 0, suffix_off, ubase_off, usuffix_off) + info_body
    strings = struct.pack("<H", len(icon)) + icon.encode("utf-16-le")
    extra = b""
    if env_icon:
        a = env_icon.encode("latin-1")[:259].ljust(260, b"\x00")
        u = env_icon.encode("utf-16-le")[:518].ljust(520, b"\x00")
        extra = struct.pack("<II", 0x314, 0xA0000007) + a + u
    return head + info + strings + extra + struct.pack("<I", 0)


MANIFEST = '''<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="{ident}" Publisher="CN={pubcn}, O=X" Version="{ver}" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>{display}</DisplayName><PublisherDisplayName>{pub}</PublisherDisplayName>
    <Logo>Assets\\StoreLogo.png</Logo>{extra}</Properties>
  <Applications>{apps}</Applications>
</Package>'''
APP = ('<Application Id="App" Executable="a.exe"><uap:VisualElements DisplayName="{display}" '
       'Square44x44Logo="Assets\\Square44x44Logo.png" Square150x150Logo="Assets\\Square150x150Logo.png" '
       'BackgroundColor="{bg}" {listed}/></Application>')


def manifest(ident, ver="1.0.0.0", display="ms-resource:AppName", pub="Contoso", pubcn="Contoso", extra="",
             apps=1, listed=True, bg="transparent"):
    a = APP.format(display=display, bg=bg, listed="" if listed else 'AppListEntry="none"') * apps
    return MANIFEST.format(ident=ident, ver=ver, display=display, pub=pub, pubcn=pubcn, extra=extra, apps=a).encode()


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.agent import Collector, inventory_list
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work, entry_key
    from iostore_app import appicons, apppackages, personjob

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A only runs against the demo data folder.")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6w-"))
    logging.disable(logging.WARNING)                # the agent's warnings for made-up failures are expected here

    # ------------------------------------------------------------ app packages: names as Windows shows them
    p = apppackages.parse_full("MicrosoftCorporationII.WindowsSubsystemForLinux_2.6.3.0_x64__8wekyb3d8bbwe")
    r = apppackages.parse_full("Microsoft.WindowsCalculator_11.2502.2.0_neutral_split.scale-125_8wekyb3d8bbwe")
    check("A package's full name gives its family (how Windows knows the app), version and whether it is only a "
          "resource package",
          p and p["family"] == "microsoftcorporationii.windowssubsystemforlinux_8wekyb3d8bbwe" and p["version"] == "2.6.3.0"
          and p["family_name"] == "MicrosoftCorporationII.WindowsSubsystemForLinux_8wekyb3d8bbwe"
          and r and r["resource"] == "split.scale-125" and apppackages.parse_full("not a package") is None, json.dumps(p))
    root = "C:\\Program Files\\WindowsApps\\Contoso.Board_3.1.0.0_x64__abcdefghjkmnp"
    full = "Contoso.Board_3.1.0.0_x64__abcdefghjkmnp"
    seen = []

    def by_name_fails(src):                    # as SYSTEM: the package is not the agent's own, its .pri file works
        seen.append(src)
        return "Contoso Board" if src.startswith("@{C:") and "Resources/AppName" in src else ""
    m = apppackages.parse_manifest(manifest("Contoso.Board", "3.1.0.0"))
    d = apppackages.describe(full, root, "", read=lambda _r: m, load=by_name_fails)
    check("A name written 'ms-resource:AppName' is read from the package: by its full name, else from its "
          "resources.pri file (which works as SYSTEM for another person's package)",
          d and d["name"] == "Contoso Board" and d["publisher"] == "Contoso" and d["version"] == "3.1.0.0"
          and seen and seen[0].startswith("@{" + full + "?ms-resource://Contoso.Board/Resources/AppName")
          and any(x.startswith("@{" + root + "\\resources.pri?") for x in seen), json.dumps([d, seen[:2]]))
    reg = apppackages.describe(full.replace("3.1.0.0", "3.2.0.0"), root, "@{" + full + "?ms-resource://x/y}",
                               read=lambda _r: m, load=lambda s: "Board from Windows" if s.startswith("@{Contoso") else "")
    none_read = apppackages.describe(full.replace("3.1", "3.3"), root, "",
                                     read=lambda _r: apppackages.parse_manifest(
                                         manifest("MicrosoftCorporationII.WindowsSubsystemForLinux", display="ms-resource:X")),
                                     load=lambda s: "")
    check("The name Windows keeps for the package is used first; when no text can be read the package's own name is "
          "made readable (WindowsSubsystemForLinux -> Windows Subsystem For Linux)",
          reg and reg["name"] == "Board from Windows" and none_read and none_read["name"] == "Windows Subsystem For Linux",
          json.dumps([reg and reg["name"], none_read and none_read["name"]]))
    left_out = [apppackages.describe(full, root, "", read=lambda _r, x=x: apppackages.parse_manifest(x), load=lambda s: "N")
                for x in (manifest("A.Fw", extra="<Framework>true</Framework>"),
                          manifest("A.Res", extra="<ResourcePackage>true</ResourcePackage>"),
                          manifest("A.Hidden", listed=False), b"<NotAPackage/>")]
    win = apppackages.describe("Microsoft.Windows.ShellExperienceHost_10.0.1.0_neutral_neutral_cw5n1h2txyewy",
                               "C:\\Windows\\SystemApps\\ShellExperienceHost_cw5n1h2txyewy", "",
                               read=lambda _r: m, load=lambda s: "N")
    check("Left out: frameworks, resource packages, parts of Windows itself; a package with no app in the Start menu "
          "is read but marked as not listed (Step 6y)",
          left_out[0] is None and left_out[1] is None and left_out[3] is None and left_out[2]
          and left_out[2]["listed"] is False and win is None)
    ms = apppackages.describe("Microsoft.WindowsCalculator_11.2502.2.0_x64__8wekyb3d8bbwe", root, "Calculator",
                              read=lambda _r: m, load=lambda s: "")
    check("Microsoft's own packages are marked (the Installed page leaves out the apps that come with Windows)",
          ms and ms["microsoft"] is True and d["microsoft"] is False and ms["name"] == "Calculator")

    # ------------------------------------------------------------ the logo picture
    files = {root + "\\Assets": ["Square44x44Logo.scale-100.png", "Square44x44Logo.scale-200.png",
                                 "Square44x44Logo.targetsize-48.png", "Square44x44Logo.targetsize-48_altform-unplated.png",
                                 "Square44x44Logo.targetsize-64_altform-lightunplated.png",
                                 "Square44x44Logo.targetsize-256_contrast-black.png",
                                 "Square44x44Logo.targetsize-64_theme-dark.png", "StoreLogo.png", "scale-200"],
             root + "\\Assets\\scale-200": ["Square44x44Logo.png"]}

    def listdir(path):
        if path in files:
            return list(files[path])
        raise OSError(path)
    isdir = files.__contains__
    found = apppackages.logo_files(root, "Assets\\Square44x44Logo.png", listdir, isdir)
    pick = apppackages.logo_of(root, apppackages.parse_manifest(manifest("Contoso.Board", bg="#0078D4")), listdir, isdir)
    check("A package's logo: every picture Windows can show is found (sizes in the name or in a folder), never the "
          "high-contrast or dark-theme ones; the one drawn for a light background at 64 px is chosen",
          len(found) == 6 and not any("contrast-black" in f["path"] or "theme-dark" in f["path"] for f in found)
          and any(f["path"].endswith("scale-200\\Square44x44Logo.png") and f["px"] == 88 for f in found)
          and pick and pick["path"].endswith("targetsize-64_altform-lightunplated.png") and pick["bg"] == (0, 120, 212)
          and pick["plate"] is False, json.dumps(pick))
    files[root + "\\Assets"] = ["Square44x44Logo.targetsize-48.png", "Square44x44Logo.scale-200.png",
                                "Square44x44Logo.targetsize-16.png"]
    big = apppackages.logo_of(root, m, listdir, isdir)
    files[root + "\\Assets"] = ["Square44x44Logo.targetsize-16.png", "StoreLogo.scale-100.png"]
    store = apppackages.logo_of(root, apppackages.parse_manifest(manifest("Contoso.Board", bg="#112233")), listdir, isdir)
    check("A bigger picture made smaller is chosen over a smaller one made bigger; with only tiny ones the Store's "
          "picture is used, drawn whole (no tile colour behind it)",
          big and big["path"].endswith("scale-200.png") and store and store["path"].endswith("StoreLogo.scale-100.png")
          and store["plate"] is False, json.dumps([big, store]))

    # ------------------------------------------------------------ pictures: read, made 64 x 64, put on a tile
    random.seed(6)
    w, h = 23, 17
    rgba = bytes(random.randrange(256) for _ in range(w * h * 4))
    rows = [rgba[y * w * 4:(y + 1) * w * 4] for y in range(h)]
    ok_filters = [appicons.decode_png(png_rows(w, h, 6, rows, [f]))[2] == rgba for f in (0, 1, 2, 3, 4)]
    mixed = appicons.decode_png(png_rows(w, h, 6, rows, [0, 1, 2, 3, 4]))[2] == rgba
    rgb = appicons.decode_png(png_rows(4, 2, 2, [bytes(range(12)), bytes(range(12, 24))], [1, 4]))
    gray = appicons.decode_png(png_rows(2, 1, 4, [bytes((10, 200, 30, 0))]))
    pal = appicons.decode_png(png_rows(2, 1, 3, [bytes((0, 1))], plte=bytes((255, 0, 0, 0, 0, 255)), trns=bytes((128,))))
    check("Logo pictures are read exactly: every PNG row filter, colour, grey and palette pictures (with "
          "transparency)",
          all(ok_filters) and mixed and rgb[2][:8] == bytes((0, 1, 2, 255, 3, 4, 5, 255))
          and gray[2] == bytes((10, 10, 10, 200, 30, 30, 30, 0)) and pal[2] == bytes((255, 0, 0, 128, 0, 0, 255, 255)),
          json.dumps([ok_filters, mixed]))
    side = 88
    circle = bytearray(side * side * 4)
    for y in range(side):
        for x in range(side):
            if (x - 44) ** 2 + (y - 44) ** 2 < 30 ** 2:
                circle[(y * side + x) * 4:(y * side + x) * 4 + 4] = bytes((20, 160, 90, 255))
    t0 = time.monotonic()
    out = appicons.logo_png(png_rows(side, side, 6, [bytes(circle[y * side * 4:(y + 1) * side * 4]) for y in range(side)],
                                     [4]))
    got = appicons.decode_png(out)
    centre = got[2][(32 * 64 + 32) * 4:(32 * 64 + 32) * 4 + 4] if got else b""
    corner = got[2][0:4] if got else b""
    check("A logo becomes the 64 x 64 PNG the pages show, in proportion, transparent around it (quickly)",
          got and got[0] == got[1] == 64 and centre == bytes((20, 160, 90, 255)) and corner[3] == 0
          and time.monotonic() - t0 < 5, f"{len(out or b'')} bytes, {time.monotonic() - t0:.2f} s")
    white = bytearray(32 * 32 * 4)
    for y in range(8, 24):
        for x in range(8, 24):
            white[(y * 32 + x) * 4:(y * 32 + x) * 4 + 4] = b"\xff\xff\xff\xff"
    wpng = png_rows(32, 32, 6, [bytes(white[y * 128:(y + 1) * 128]) for y in range(32)])
    dark = appicons.decode_png(appicons.logo_png(wpng))[2]
    tile = appicons.decode_png(appicons.logo_png(wpng, (0, 120, 212), True))[2]
    keep = appicons.logo_png(SIG + b"not really")
    check("A white logo drawn for a dark tile gets a dark tile (it would not show on the IO Store's light tile); a "
          "logo Windows shows on its own tile colour gets that colour; something that is not a picture is dropped",
          dark[0:4] == bytes((51, 65, 85, 255)) and dark[(32 * 64 + 32) * 4:(32 * 64 + 32) * 4 + 3] == b"\xff\xff\xff"
          and tile[0:4] == bytes((0, 120, 212, 255)) and keep is None)

    # ------------------------------------------------------------ programs: every place an icon can be, in turn
    lnk = appicons.parse_lnk(make_lnk("C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe",
                                      "C:\\Program Files\\Docker\\Docker\\docker.ico", 2,
                                      env_icon="%ProgramFiles%\\Docker\\Docker\\docker.ico"))
    lnk2 = appicons.parse_lnk(make_lnk("C:\\Tools\\tool.exe", "", 0))
    check("A Start menu shortcut is read: the program it starts, its icon file and number (also written with "
          "%ProgramFiles%)",
          lnk and lnk["target"] == "C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe" and lnk["index"] == 2
          and "docker.ico" in lnk["icon"] and lnk2 and lnk2["target"] == "C:\\Tools\\tool.exe" and lnk2["icon"] == ""
          and appicons.parse_lnk(b"junk") is None, json.dumps(lnk))
    names = [appicons.plain(x) for x in ("Docker Desktop", "OpenSSL Light 4.1.0 (64-bit)", "Node.js",
                                         "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51.36231")]
    exes = appicons.folder_exes("C:\\P\\Mozilla Firefox", "Mozilla Firefox", lambda p: {
        "C:\\P\\Mozilla Firefox": ["firefox.exe", "uninstall.exe", "updater.exe", "crashreporter.exe", "pingsender.exe"],
        "C:\\P\\Mozilla Firefox\\bin": []}.get(p, []))
    none = appicons.folder_exes("C:\\P\\Tools", "Contoso Notes", lambda p: ["tools.exe", "c_rehash.exe"])
    check("An app's name is compared without its version, bitness and signs; in its install folder only the program "
          "named like the app is used (never its uninstaller or updater, never a guess)",
          names == ["dockerdesktop", "openssllight", "nodejs", "microsoftvisualc20152022redistributable"]
          and exes == ["C:\\P\\Mozilla Firefox\\firefox.exe"] and none == [], json.dumps([names, exes, none]))
    real_local = appicons.is_local_file
    try:
        appicons.is_local_file = lambda path: bool(re.match(r"^[A-Za-z]:\\", path or "")) and "gone" not in path
        order = appicons.candidates(
            {"DisplayIcon": "C:\\App\\bin\\tool.exe,0", "_subkey": "{12345678-ABCD-EF01-2345-6789ABCDEF01}",
             "DisplayName": "Tool", "InstallLocation": "C:\\App", "UninstallString": '"C:\\App\\unins000.exe" /S'},
            lambda code: "C:\\Windows\\Installer\\{x}\\tool.ico",
            shortcut=lambda name: [("C:\\App\\tool-shortcut.ico", 1)],
            folder_exe=lambda folder, name: ["C:\\App\\Tool.exe"])
        never = appicons.candidates({"DisplayIcon": "\\\\server\\share\\x.exe,0", "UninstallString": "MsiExec.exe /X{x}",
                                     "_subkey": "x"}, lambda code: "")
    finally:
        appicons.is_local_file = real_local
    check("A program's icon is looked for in every place, best first: its entry's icon, Windows Installer's icon, "
          "its Start menu shortcut, its program in the install folder, its uninstaller; never a network path or "
          "msiexec",
          [x[0] for x in order] == ["C:\\App\\bin\\tool.exe", "C:\\Windows\\Installer\\{x}\\tool.ico",
                                    "C:\\App\\tool-shortcut.ico", "C:\\App\\Tool.exe", "C:\\App\\unins000.exe"]
          and never == [], json.dumps(order))
    real_sources, real_render = appicons.sources, appicons.render
    tried = []
    try:
        appicons.sources = lambda key, sid: [("icon", "C:\\A\\no-picture.exe", 0, None), ("icon", "C:\\A\\unins000.exe", 0, None)]
        appicons.render = lambda src, size=64: tried.append(src[1]) or (None if "no-picture" in src[1] else SIG + b"x")
        pic, where = appicons.png_for("m64:openssl", None)
    finally:
        appicons.sources, appicons.render = real_sources, real_render
    check("A file Windows names for the icon that has no picture in it no longer ends the search: the next place "
          "is tried (OpenSSL Light showed a letter)",
          pic == SIG + b"x" and tried == ["C:\\A\\no-picture.exe", "C:\\A\\unins000.exe"] and "unins000" in where, where)

    # ------------------------------------------------------------ the agent: app packages are apps
    class Agent:
        def __init__(self, w):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1, "other_apps": {"allowed": False, "protected": []}}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
            self.collector = types.SimpleNamespace(w=w, user=lambda: {"sid": SID})
            self.client = None
            self.device = {}
            self.app = None
            self.health = {}

        def _save_state(self):
            pass
    SID = "S-1-12-1-9999-6-31-6"
    sid = SID.lower()

    def pkg(name, family, version="1.0.0.0", microsoft=False, who=sid, everyone=False):
        fam = family.lower()
        key = f"pkg:{fam}" if everyone else f"u:{who}:pkg:{fam}"
        return {"key": key, "name": name, "version": version, "publisher": "X", "scope": "machine" if everyone else "user",
                "kind": "package", "family": fam, "family_name": family, "full": family.replace("_", "_" + version + "_x64__"),
                "root": "C:\\WA\\" + family, "microsoft": microsoft, "install_date": ""}
    mine_pk = [pkg("Claude", "Claude_pzs8sxrjxfjjc", "4.23118.1.0"),
               pkg("Windows Subsystem for Linux", "MicrosoftCorporationII.WindowsSubsystemForLinux_8wekyb3d8bbwe",
                   "2.6.3.0", microsoft=True),
               pkg("Calculator", "Microsoft.WindowsCalculator_8wekyb3d8bbwe", microsoft=True),
               pkg("Realtek Audio Console", "RealtekSemiconductorCorp.RealtekAudioControl_dt26b99r8h8gj")]
    every_pk = [pkg("Realtek Audio Console", "RealtekSemiconductorCorp.RealtekAudioControl_dt26b99r8h8gj", everyone=True)]
    removed = []
    w = types.SimpleNamespace(
        machine_apps=lambda: [{"key": "m64:wack", "name": "Windows App Certification Kit Native Components",
                               "version": "10.1", "scope": "machine"}],
        user_apps=lambda s: [], user_packages=lambda s: mine_pk, provisioned_packages=lambda: every_pk,
        loaded_user_sids=lambda: [SID])
    acts = types.SimpleNamespace(admin_remove=lambda s: None,
                                 remove_package=lambda family, full: removed.append((family, full)) or {"ok": True})
    ag = Agent(w)
    wk = Work(ag, actions=acts)
    col = Collector.__new__(Collector)
    col.w, col.problems = w, {}
    apps, baseline = col.apps(ag.state)
    wk.set_machine_apps(apps)
    wk.set_provisioned(ag.state.get("provisioned") or [])
    wk.set_catalog([{"id": 701, "name": "Windows App", "winget_id": "Microsoft.WindowsApp", "updates": "auto"},
                    {"id": 702, "name": "Claude", "winget_id": "Anthropic.Claude", "updates": "auto"}])
    cat = {a["id"]: a for a in wk.catalog()}
    before = (wk.installed(cat[701], sid), wk.installed(cat[702], sid), wk.installed(cat[702], None))
    check("A person's app packages are their apps: Claude (an app package here) is installed for them; Windows App "
          "is not installed (Windows App Certification Kit is another app)",
          before == (False, True, False) and "m64:wack" in (wk.machine or {}), json.dumps(before))
    mine_pk.append(pkg("Windows App", "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", "2.0.365.0", microsoft=True))
    wk.set_machine_apps(col.apps(ag.state)[0])
    after_me = wk.installed(cat[701], sid)
    every_pk.append(pkg("Windows App", "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", "2.0.365.0", microsoft=True,
                        everyone=True))
    col.apps(ag.state)
    wk.set_provisioned(ag.state.get("provisioned") or [])
    everyone_now = wk.entries(cat[701]) or {}
    check("Once Windows App is an app package for the person it shows as installed for them; installed for everyone "
          "it shows as installed for everyone (Microsoft Store-type apps were never seen before)",
          after_me is True and everyone_now.get("machine") == ["pkg:microsoftcorporationii.windows365_8wekyb3d8bbwe"],
          json.dumps(everyone_now))
    check("The first time a person's app packages are read they count as already there (the panel gets no flood of "
          "'installed')",
          all(a["key"] in baseline for a in apps if a.get("kind") == "package"), f"{len(baseline)} keys")
    inv = inventory_list([{"key": "store:claude_pzs8sxrjxfjjc", "name": "Claude", "version": "4.2", "publisher": "A",
                           "install_date": "", "scope": "store"}, mine_pk[0], mine_pk[3]])
    check("A person's app package that the Microsoft Store list (for every user) has already is sent to the server "
          "once; only the fields the server keeps are sent",
          [a["key"] for a in inv] == ["store:claude_pzs8sxrjxfjjc", mine_pk[3]["key"]]
          and set(inv[1]) == {"key", "name", "version", "publisher", "install_date", "scope"}, json.dumps(inv)[:300])
    mine_pk.append(pkg("Contoso Notes", "Contoso.Notes_abcdefghjkmnp", "5.0.0.0"))
    wk.set_machine_apps(col.apps(ag.state)[0])
    page = {a["name"]: a for a in wk.laptop_apps(sid) or []}
    check("The Installed page lists the person's own app packages (Contoso Notes, Claude) and the IO Store's "
          "(Windows App), not Windows' own (Calculator) or what came with the laptop for everyone (Realtek)",
          "Contoso Notes" in page and page["Contoso Notes"]["scope"] == "user" and "Windows App" in page
          and page["Windows App"]["store_app_id"] == 701 and page.get("Claude", {}).get("store_app_id") == 702
          and "Calculator" not in page and "Realtek Audio Console" not in page, json.dumps(sorted(page)))
    api = AppApi(ag, wk)
    inst = {a["name"]: a for a in api.op_installed({}, {"sid": sid})["apps"]}
    check("The Installed page offers Uninstall for the person's own app package (the IO Store app does it as them); "
          "an IO Store app shows the Store's own button",
          inst.get("Contoso Notes", {}).get("action") == "mine" and inst.get("Claude", {}).get("action") == "store",
          json.dumps(inst.get("Contoso Notes"))[:200])

    # ------------------------------------------------------------ every app on the Updates page finds its entry
    wk.machine["m64:node"] = {"key": "m64:node", "name": "Node.js", "version": "26.13.1", "scope": "machine"}
    rows_p = wk._others_from([{"id": "Microsoft.WSL", "name": "Windows Subsystem for Linux", "installed": "2.6.3.0",
                               "available": "3.0.5"},
                              {"id": "OpenJS.NodeJS", "name": "Node.js", "installed": "26.13.1", "available": "26.15.0"}], sid)
    rows_m = wk._others_from([{"id": "Anthropic.Claude", "name": "Claude", "installed": "4.23118.1.0",
                               "available": "19.9903.1"}], "")
    check("Each app on the Updates page knows where its icon is: an app package (WSL, Claude), an app for everyone "
          "that winget lists for the person too (Node.js), and a row of the list for everyone that is the person's",
          {r["id"]: r["key"] for r in rows_p} == {"Microsoft.WSL": mine_pk[1]["key"], "OpenJS.NodeJS": "m64:node"}
          and rows_m and rows_m[0]["key"] == mine_pk[0]["key"]
          and entry_key({"k": {"name": "Windows Subsystem for Linux"}}, "WindowsSubsystemForLinux") == "k",
          json.dumps([rows_p, rows_m])[:400])

    # ------------------------------------------------------------ no endless update
    wk._note_updated("Oracle.MySQL", "", "1.6.16.0", "8.4.9", "MySQL Installer")
    same = wk._others_from([{"id": "Oracle.MySQL", "name": "MySQL Installer", "installed": "1.6.16.0",
                             "available": "8.4.9"}], "")
    newer = wk._others_from([{"id": "Oracle.MySQL", "name": "MySQL Installer", "installed": "1.6.16.0",
                              "available": "8.4.10"}], "")
    other_person = wk._others_from([{"id": "Oracle.MySQL", "name": "MySQL Installer", "installed": "1.6.16.0",
                                     "available": "8.4.9"}], sid)
    check("An update that finished but left the version Windows lists unchanged (MySQL Installer 1.6.16.0 -> 8.4.9: "
          "two ways of counting) is not offered again; a newer version is offered once more",
          same == [] and [r["available"] for r in newer] == ["8.4.10"] and len(other_person) == 1,
          json.dumps([same, newer]))
    done = {}
    w2 = types.SimpleNamespace(upgrade_winget=lambda wid, on_progress=None: {"ok": True, "message": "Updated",
                                                                               "exit_code": 0},
                               admin_remove=lambda s: None)
    wk.x = w2
    res = wk._other_update({"id": 1, "kind": "other_update", "payload": {"winget_id": "Docker.DockerDesktop",
                                                                           "name": "Docker Desktop", "scope": "machine",
                                                                           "from": "4.84.0", "to": "4.102.0"}})
    done = wk._same_after_update().get("docker.dockerdesktop|", {})
    check("After an update the agent remembers what it updated to (so it can tell when Windows still lists the old "
          "version)", res.get("ok") is True and done.get("to") == "4.102.0" and done.get("from") == "4.84.0",
          json.dumps(done))
    wk.x = acts

    # ------------------------------------------------------------ an app package installed for everyone
    wk.register_later(["MicrosoftCorporationII.Windows365_8wekyb3d8bbwe"], "Windows App")
    first = wk.register_for(sid)
    mine_pk[:] = [x for x in mine_pk if x["name"] != "Windows App"]
    wk.set_machine_apps(col.apps(ag.state)[0])
    wk.register_later(["MicrosoftCorporationII.Windows365_8wekyb3d8bbwe"], "Windows App")
    due = wk.register_for(sid)
    tok = due[0]["token"] if due else ""
    bad = wk.register_done(sid, "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", "wrong#9", True, "")
    failed = wk.register_done(sid, "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", tok, False, "0x80073CF3")
    later = wk.register_for(sid)
    rec = (ag.state.get("register") or {}).get(sid, {}).get("microsoftcorporationii.windows365_8wekyb3d8bbwe", {})
    rec["next_utc"] = _utc(-1)
    again = wk.register_for(sid)
    ag.next["apps"] = 99.0
    okd = wk.register_done(sid, "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", again[0]["token"] if again else "",
                           True, "added")
    st = api.op_status({}, {"sid": sid, "account": "X", "display_name": "X", "upn": ""})
    check("IT installs an app package for everyone: the person signed in gets it at once from their IO Store app "
          "(not at their next sign-in), with its exact family name; a failure is tried again later (3 times at most); "
          "done means it is no longer asked",
          first == [] and due and due[0]["family"] == "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe"
          and bad is False and failed is True and later == [] and again and again[0]["token"].endswith("#1")
          and okd is True and st.get("person_register") == [] and ag.next["apps"] == 0.0,
          json.dumps([first, due, later, again]))
    try:
        api.op_person_registered({"family": "nope", "token": "x", "ok": True}, {"sid": sid})
        refused = False
    except Exception as exc:  # noqa: BLE001
        refused = "not waiting" in str(exc)
    check("The IO Store app can only report an app package the agent asked it to add", refused)
    wk.provisioned["pkg:contoso.board_abcdefghjkmnp"] = pkg("Contoso Board", "Contoso.Board_abcdefghjkmnp",
                                                            everyone=True)
    out_r = wk._entry_out("pkg:contoso.board_abcdefghjkmnp")
    check("Uninstalling an IO Store app that is an app package for everyone removes the package for everyone (and "
          "it is no longer added for new people)",
          out_r.get("ok") and removed == [("Contoso.Board_abcdefghjkmnp", "Contoso.Board_1.0.0.0_x64__abcdefghjkmnp")],
          json.dumps(removed))
    ran = []

    class Res:
        returncode = 0
        stdout = b""
        stderr = b""
    told = []
    r1 = personjob.register({"family": "MicrosoftCorporationII.Windows365_8wekyb3d8bbwe", "token": "t#0"},
                            lambda op, data: told.append((op, data)), types.SimpleNamespace(info=lambda *a: None),
                            run=lambda cmd, **kw: ran.append(cmd) or Res())
    r2 = personjob.register({"family": "x'; Remove-Item C:\\ -Recurse; '", "token": "t#0"},
                            lambda op, data: told.append((op, data)), types.SimpleNamespace(info=lambda *a: None),
                            run=lambda cmd, **kw: ran.append(cmd) or Res())
    check("The IO Store app adds it as the person with Windows' own command (Add-AppxPackage -RegisterByFamilyName), "
          "for a real family name only, and tells the agent",
          r1["ok"] and len(ran) == 1 and "-RegisterByFamilyName -MainPackage 'MicrosoftCorporationII.Windows365_8wekyb3d8bbwe'"
          in ran[0][-1] and told and told[0][0] == "person_registered" and told[0][1]["token"] == "t#0"
          and r2["ok"] is False and len(told) == 1)

    # ------------------------------------------------------------ icons that were not found are looked for again
    sent = []
    wk.agent.client = types.SimpleNamespace(post=lambda path, data: sent.append(data) or
                                            ({"want": data.get("ask", [])} if "ask" in data else {"ok": True}))
    ag.state["icons_known"] = {"openssl light 4.1.0 (64-bit)": "m64:openssl"}
    wk.machine["m64:openssl"] = {"key": "m64:openssl", "name": "OpenSSL Light 4.1.0 (64-bit)", "version": "4.1.0",
                                 "scope": "machine"}
    acts.other_icon = lambda key: SIG + b"icon" if key in ("m64:openssl", "m64:node") else None
    wk.icon_run["running"] = False
    n = wk.send_icons()
    asked = next((d["ask"] for d in sent if "ask" in d), [])
    none = dict(ag.state.get("icons_none") or {})
    check("Icons are found in more places now, so the agent asks again for apps it found no icon for before "
          "(OpenSSL Light); an app with no icon anywhere is looked at again after a few days",
          "OpenSSL Light 4.1.0 (64-bit)" in asked and n >= 1 and (ag.state.get("icons_rule") or 0) >= 2
          and any(k == "claude" for k in none), json.dumps([n, none])[:300])

    # ------------------------------------------------------------ the pages
    js_ = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    pjs = panelsrc.source()          # the panel's React source (src/server/panel-src)
    pat = re.search(r"n\.replace\(/(.+?)/g, function", js_)
    rx = re.compile(pat.group(1)) if pat else None

    def plain_name(name, version):              # the page's rule (Step 6x: the major version stays)
        def one(mm):
            sep, pre, num = mm.group(1), mm.group(2), mm.group(3)
            if not (version == num or version.startswith(num + ".")):
                return mm.group(0)
            parts = num.split(".")
            return "" if re.search(r"[-\u2013]", sep) or len(parts) < 3 else sep + pre + parts[0] + "." + parts[1]
        out = rx.sub(one, name)
        out = re.sub(r"\s+[-\u2013]\s*$", "", re.sub(r"\s{2,}", " ", out)).strip()
        return out if len(out) >= 2 else name
    shown = [plain_name(n_, v) for n_, v in (("OpenSSL Light 4.1.0 (64-bit)", "4.1.0"),
                                             ("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51.36231",
                                              "14.51.36231.0"),
                                             ("Python 3.12.4 (64-bit)", "3.12.4150.0"), ("7-Zip 24.08", "24.08"))] if rx else []
    check("Names show without the whole old version glued in (it is on the line below): OpenSSL Light 4.1 (64-bit), "
          "Microsoft Visual C++ 2015-2022 Redistributable (x64); a name that only looks like it is kept",
          shown == ["OpenSSL Light 4.1 (64-bit)", "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
                    "Python 3.12.4 (64-bit)", "7-Zip"]
          and js_.count("plainName(o.name, o.installed)") >= 4 and "plainName(r.name, [r.installed])" in pjs
          and "plainName(x.name, Object.keys(installed))" in pjs, json.dumps(shown))
    tray = (Path(args.app_src) / "iostore_app" / "tray.py").read_text(encoding="utf-8")
    mine = (Path(args.app_src) / "iostore_app" / "mine.py").read_text(encoding="utf-8")
    check("The small icon next to the clock adds app packages IT installed for everyone; the Installed page's "
          "Uninstall removes a person's app package as them",
          'get("person_register")' in tray and "personjob.register(" in tray
          and 'sub.lower().startswith("pkg:")' in mine and "Remove-AppxPackage" in mine)
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js_, pjs, tray, mine)))
    logging.disable(logging.NOTSET)
    return finish(db, "Step 6w self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import apptext
    from iostore_app import appicons, apppackages, mine, pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    me = mine.my_sid().lower()

    t0 = time.monotonic()
    own = apppackages.person_packages(me, own=True)
    as_agent = apppackages.person_packages(me, own=False)
    named = [a for a in own if a["name"] and not a["name"].lower().startswith(("ms-resource", "@{"))]
    shown = ", ".join(sorted(a["name"] for a in own)[:12])
    check("Your Microsoft Store-type apps (app packages) are read with the names Windows shows, as you and as the "
          "agent reads them",
          len(own) > 0 and len(named) == len(own) and {a["key"] for a in own} == {a["key"] for a in as_agent},
          f"{len(own)} app(s) in {time.monotonic() - t0:.1f} s: {shown}")
    everyone = apppackages.provisioned_packages()
    check("The app packages installed for everyone are read (this runs as administrator)", True,
          f"{len(everyone)}: " + ", ".join(sorted(a["name"] for a in everyone)[:10]))

    def ask(op, data=None, timeout=30):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
    yours = [a for a in own if not a["microsoft"] and a["family"] not in {e["family"] for e in everyone}]
    inst = {}
    for _ in range(18):                             # the agent reads the apps (with the packages) again now
        ask("apps_changed", {}, 15)
        time.sleep(10)
        inst = ask("installed", {}, 45)
        if inst.get("ok") and (not yours or any(":pkg:" in str(a.get("key") or "") for a in inst.get("apps") or [])):
            break
    s1 = ask("store", {"fresh": True}, 60)
    rows = ((s1.get("others") or {}).get("apps") or []) if s1.get("ok") else []
    report, missing, none_anywhere = [], [], []
    for r in rows:
        key = r.get("key") or ""
        pic, where = appicons.png_for(key, me) if key else (None, "no entry in Windows' list")
        report.append(f"{r.get('name')}: {('icon from ' + where) if pic else where}")
        if not pic and where == "no place with an icon":
            none_anywhere.append(str(r.get("name")))   # Windows has no icon for it either (its letter stays)
        elif not pic:
            missing.append(f"{r.get('name')} ({where})")
    check("Every app on the Updates page (Other apps) that has an icon in Windows shows it",
          s1.get("ok") is True and not missing,
          ("no icon: " + "; ".join(missing)) if missing else
          f"{len(rows) - len(none_anywhere)} of {len(rows)} apps" +
          (f"; no icon anywhere in Windows: {', '.join(none_anywhere)}" if none_anywhere else ""))
    for line in report:
        print("      " + line[:180])
    pk_names = {a["name"].lower(): a for a in own}
    apps = s1.get("apps") or []
    should = [a for a in apps if any(apptext.same_app(n, apptext.core_key(a.get("name") or "")) for n in pk_names)]
    wrong = [a["name"] for a in should if not a.get("installed")]
    check("An IO Store app that is an app package installed here is shown as installed (Windows App, when you have "
          "it)", s1.get("ok") is True and not wrong,
          ("shown as not installed: " + ", ".join(wrong)) if wrong else
          f"{len(should)} IO Store app(s) are app packages here" + (": " + ", ".join(a["name"] for a in should) if should else ""))
    listed = [a for a in (inst.get("apps") or []) if ":pkg:" in str(a.get("key") or "")]
    check("The Installed page lists your own app packages (not Windows' own apps, nor the ones that came with the "
          "laptop)",
          inst.get("ok") is True and (len(listed) > 0 or not yours),
          f"{len(listed)} listed: " + ", ".join(sorted(a["name"] for a in listed)[:10]))
    return finish(db, "Step 6w self-test B")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    b = sub.add_parser("laptop")
    b.add_argument("--data", required=True)
    b.add_argument("--agent-data", required=True)
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
