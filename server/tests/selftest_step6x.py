"""Step 6x self-test: the IO Store app reads several icons at the same time and none of them fails because of
another; each update row finds its app in Windows' list again every time; MSI apps' icons from Windows Installer's
own copies; names keep their major version.

    python tests\\selftest_step6x.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6x.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the agent's and the IO Store app's own code with made-up apps. Nothing changes on this PC.
Part B: this PC, for real: the icon of every app on the Updates page and on the Installed page, read the way the
IO Store app reads them (several at the same time, into a test folder); every app that has an icon in Windows must
show it. Nothing is installed, updated or removed.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import tempfile
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"
SIG = b"\x89PNG\r\n\x1a\n"


def page_rule(js: str, fn: str):
    """The page's own plainName rule (its regular expression), run here."""
    # app.js: function plainName(name, version) { ... n.replace(/.../g, function
    # the panel (TypeScript): function plainName(name: ..., versions?: ...): string { ... n.replace(/.../g, (
    m = re.search(r"function plainName\(name[,:][^{]*?\b" + fn + r"\b[^{]*\{.*?n\.replace\(/(.+?)/g, (?:function|\()",
                  js, re.S)
    if not m:
        return None
    rx = re.compile(m.group(1))

    def plain(name, version):
        def one(mm):
            sep, pre, num = mm.group(1), mm.group(2), mm.group(3)
            if not (version == num or version.startswith(num + ".")):
                return mm.group(0)
            parts = num.split(".")
            return "" if re.search(r"[-\u2013]", sep) or len(parts) < 3 else sep + pre + parts[0] + "." + parts[1]
        out = re.sub(r"\s+[-\u2013]\s*$", "", re.sub(r"\s{2,}", " ", rx.sub(one, name))).strip()
        return out if len(out) >= 2 else name
    return plain


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.work import Work
    from iostore_app import appicons

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A only runs against the demo data folder.")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6x-"))
    logging.disable(logging.WARNING)

    # ------------------------------------------------------------ reading icons at the same time
    src = (Path(args.app_src) / "iostore_app" / "appicons.py").read_text(encoding="utf-8")
    win_part = src[src.index("def _win():"):src.index("def _hicon_png(")]
    rest = src.replace(win_part, "")
    check("Windows' icon functions are set up once for the process, on the app's own copy of the DLLs: a read never "
          "changes them while another read uses them (that made some icons fail and leave the letter)",
          "class ICONINFO" in win_part and "class BITMAPINFO" in win_part and 'ctypes.WinDLL("user32")' in win_part
          and ".argtypes" not in rest and "class ICONINFO" not in rest and "ctypes.windll" not in rest)
    check("One icon is read at a time in a process (the IO Store app asks for three at once)",
          "with _extract_lock:" in src[src.index("def extract_png("):src.index("def render(")])

    appicons._folder = lambda: tmp
    calls = []
    lock = threading.Lock()

    def sources(key, sid):
        return [("icon", str(tmp / "first.exe"), 0, None), ("icon", str(tmp / "second.exe"), 0, None)]
    (tmp / "first.exe").write_bytes(b"x")
    (tmp / "second.exe").write_bytes(b"y")
    state = {"fail": True}

    def render(s, size=64):
        with lock:
            calls.append(s[1])
        time.sleep(0.01)
        if s[1].endswith("first.exe") and state["fail"]:
            raise TypeError("expected LP_ICONINFO instance instead of pointer to ICONINFO")
        return None if s[1].endswith("first.exe") else SIG + s[1][-10:].encode()
    real = appicons.sources, appicons.render
    appicons.sources, appicons.render = sources, render
    try:
        appicons._memory.clear()
        with ThreadPoolExecutor(max_workers=6) as pool:
            got = list(pool.map(lambda k: appicons.icon_for(k, "s-1-5-21-1"), [f"m64:app{i}" for i in range(12)]))
        all_ok = all(g and g.startswith("data:image/png;base64,") for g in got)
        # every place fails with an error: nothing is remembered, the next ask tries again
        appicons.sources = lambda key, sid: [("icon", str(tmp / "first.exe"), 0, None)]
        appicons._memory.clear()
        first = appicons.icon_for("m64:broken", "")
        remembered = "m64:broken" in appicons._memory
        state["fail"] = False
        appicons._memory.clear()
        none = appicons.icon_for("m64:none", "")
        remembered_none = "m64:none" in appicons._memory
    finally:
        appicons.sources, appicons.render = real
    check("Twelve icons asked at the same time: a place that fails does not stop the next one; every app gets its "
          "icon", all_ok and len(got) == 12, f"{sum(1 for g in got if g)} of {len(got)}")
    check("A read that failed with an error is not remembered (the next look tries again); a real 'no icon' is",
          first is None and not remembered and none is None and remembered_none)

    # ------------------------------------------------------------ MSI apps: Windows Installer's own copies
    code = "{B057EF09-D45D-4289-B216-A9BCC582927B}"
    listing = {"C:\\Windows\\Installer\\" + code: ["InstallerIcon.exe", "readme.txt", "ARPPRODUCTICON.ico"]}
    real_root = appicons.os.environ.get("SystemRoot")
    appicons.os.environ["SystemRoot"] = "C:\\Windows"
    try:
        pics = appicons.installer_icons(code, lambda p: listing[p] if p in listing else (_ for _ in ()).throw(OSError(p)))
        nothing = appicons.installer_icons("not-a-code", lambda p: ["x.ico"])
    finally:
        if real_root is None:
            appicons.os.environ.pop("SystemRoot", None)
        else:
            appicons.os.environ["SystemRoot"] = real_root
    real_local = appicons.is_local_file
    try:
        appicons.is_local_file = lambda path: bool(re.match(r"^[A-Za-z]:\\", path or ""))
        order = appicons.candidates({"_subkey": code, "DisplayName": "Teams VDI plugin",
                                     "UninstallString": "MsiExec.exe /X" + code},
                                    lambda c: "", shortcut=lambda n: [("C:\\S\\plugin.ico", 0)],
                                    installer_files=lambda c: pics)
    finally:
        appicons.is_local_file = real_local
    check("An MSI app without an icon of its own in its entry uses the icons Windows Installer keeps for it "
          "(C:\\Windows\\Installer\\{product code}), .ico first, before its shortcut",
          pics == ["C:\\Windows\\Installer\\" + code + "\\ARPPRODUCTICON.ico",
                   "C:\\Windows\\Installer\\" + code + "\\InstallerIcon.exe"] and nothing == []
          and [p for p, _i in order] == pics + ["C:\\S\\plugin.ico"], json.dumps(order))
    exes = appicons.folder_exes("C:\\Program Files\\OpenSSL-Win64", "OpenSSL Light 4.1.0 (64-bit)", lambda p: {
        "C:\\Program Files\\OpenSSL-Win64": ["unins000.exe"],
        "C:\\Program Files\\OpenSSL-Win64\\bin": ["openssl.exe", "c_rehash.exe"]}.get(p, []))
    check("In the install folder, the program named like the start of the app's name is used too (openssl.exe for "
          "OpenSSL Light), never its uninstaller", exes == ["C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"],
          json.dumps(exes))

    # ------------------------------------------------------------ each update row finds its app again
    class Agent:
        def __init__(self):
            self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
            self.state = {"policy": {"version": 1}}
            self.state_lock = threading.Lock()
            self.next = {"apps": 99.0, "heartbeat": 99.0}
            self.collector = types.SimpleNamespace(w=types.SimpleNamespace(), user=lambda: {"sid": SID})
            self.client = None
            self.app = None

        def _save_state(self):
            pass
    SID = "s-1-12-1-9999-6-32-7"
    ag = Agent()
    wk = Work(ag, actions=types.SimpleNamespace(admin_remove=lambda s: None))
    claude = f"u:{SID}:pkg:claude_pzs8sxrjxfjjc"
    wsl = f"u:{SID}:pkg:microsoftcorporationii.windowssubsystemforlinux_8wekyb3d8bbwe"
    wk.set_machine_apps([
        {"key": "m64:openssl", "name": "OpenSSL Light 4.1.0 (64-bit)", "version": "4.1.0", "scope": "machine"},
        {"key": claude, "name": "Claude", "version": "4.23118.1.0", "scope": "user", "kind": "package",
         "family": "claude_pzs8sxrjxfjjc"},
        {"key": wsl, "name": "Windows Subsystem for Linux", "version": "2.6.3.0", "scope": "user", "kind": "package",
         "family": "microsoftcorporationii.windowssubsystemforlinux_8wekyb3d8bbwe"}])
    ag.state["others_found"] = {"utc": "2026-12-15T05:00:00Z", "rows": [
        {"id": "ShiningLight.OpenSSL.Light", "name": "OpenSSL Light 4.1.0 (64-bit)", "installed": "4.1.0",
         "available": "4.1.1", "key": ""}]}
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ag.state["person_others"] = {SID: {"utc": now, "rows": [
        {"id": "Anthropic.Claude", "name": "Claude", "installed": "4.23118.1.0", "available": "19.9903.1", "key": ""},
        {"id": "Microsoft.WSL", "name": "Windows Subsystem for Linux", "installed": "2.6.3.0", "available": "3.0.5",
         "key": ""}]}}
    rows = {r["id"]: r.get("key") for r in wk.other_rows()}
    check("Each app on the Updates page finds its entry in Windows' list every time the list is shown, also a row "
          "kept from a check made before (Claude and Windows Subsystem for Linux kept no entry from Step 6v)",
          rows == {"ShiningLight.OpenSSL.Light": "m64:openssl", "Anthropic.Claude": claude, "Microsoft.WSL": wsl},
          json.dumps(rows))

    # ------------------------------------------------------------ names
    js_ = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    pjs = panelsrc.source()          # the panel's React source (src/server/panel-src)
    app_rule, panel_rule = page_rule(js_, "version"), page_rule(pjs, "versions")
    want = [("Python 3.14.10 (64-bit)", "3.14.10", "Python 3.14 (64-bit)"),
            ("Python 3.15.2 (64-bit)", "3.15.2", "Python 3.15 (64-bit)"),
            ("OpenSSL Light 4.1.0 (64-bit)", "4.1.0", "OpenSSL Light 4.1 (64-bit)"),
            ("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51.36231", "14.51.36231.0",
             "Microsoft Visual C++ 2015-2022 Redistributable (x64)"),
            ("MySQL Installer", "1.6.16.0", "MySQL Installer")]
    got_names = [(app_rule(n, v) if app_rule else None, panel_rule(n, v) if panel_rule else None) for n, v, _w in want]
    check("Names keep their major version (Python 3.14 and Python 3.15 are two apps), not the whole old one; the "
          "panel uses the same rule",
          [a for a, _p in got_names] == [w for _n, _v, w in want] and [p for _a, p in got_names] == [w for *_x, w in want],
          json.dumps(got_names))
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js_, pjs, src)))
    logging.disable(logging.NOTSET)
    return finish(db, "Step 6x self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_app import appicons, mine, pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    me = mine.my_sid().lower()

    def ask(op, data=None, timeout=30):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
    inst = {}
    for _ in range(18):                             # the agent has read the apps (with the app packages)
        ask("apps_changed", {}, 15)
        time.sleep(10)
        inst = ask("installed", {}, 45)
        if inst.get("ok") and any(":pkg:" in str(a.get("key") or "") for a in inst.get("apps") or []):
            break
    s1 = ask("store", {"fresh": True}, 60)
    rows = ((s1.get("others") or {}).get("apps") or []) if s1.get("ok") else []
    no_key = [str(r.get("name")) for r in rows if not r.get("key")]
    check("Every app on the Updates page knows its entry in Windows' list (Claude and Windows Subsystem for Linux had "
          "none)", s1.get("ok") is True and not no_key,
          ("no entry: " + ", ".join(no_key)) if no_key else f"{len(rows)} of {len(rows)} apps")

    apps = {}
    for r in rows:
        if r.get("key"):
            apps[r["key"]] = ("Updates", str(r.get("name")))
    for a in inst.get("apps") or []:
        if a.get("key") and not a.get("store_app_id"):
            apps.setdefault(a["key"], ("Installed", str(a.get("name"))))
    folder = Path(tempfile.mkdtemp(prefix="iostore-st6x-icons-"))
    appicons._folder = lambda: folder                # read for real, not from the icons kept before
    appicons._memory.clear()
    keys = sorted(apps)
    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=4) as pool:  # several at the same time, as the IO Store app asks
        got = dict(zip(keys, pool.map(lambda k: appicons.icon_for(k, me), keys)))
    seconds = time.monotonic() - t0
    shown, lost, none_anywhere = [], [], []
    for k in keys:
        page, name = apps[k]
        if got[k]:
            shown.append(name)
            continue
        pic, where = appicons.png_for(k, me)     # read on its own, each place in turn: does Windows have one?
        if pic:
            lost.append(f"{name} ({page}; Windows has it: {where})")
        else:
            none_anywhere.append(f"{name} ({page})")
    check("Every app on the Updates and Installed pages that has an icon in Windows shows it, read the way the IO Store "
          "app reads them (several at the same time)",
          not lost and len(keys) > 0,
          ("not shown: " + "; ".join(lost)) if lost else f"{len(shown)} of {len(keys)} apps in {seconds:.1f} s")
    if none_anywhere:
        print("      No icon in Windows (the website's picture is used, Step 6y): "
              + ", ".join(none_anywhere)[:900])
    again = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        appicons._memory.clear()
        again = dict(zip(keys, pool.map(lambda k: appicons.icon_for(k, me), keys)))
    differ = [apps[k][1] for k in keys if bool(again[k]) != bool(got[k])]
    check("Asked again (now from the icons kept), every one is the same",
          not differ, ("different: " + ", ".join(differ)) if differ else f"{sum(1 for k in keys if again[k])} icons")
    return finish(db, "Step 6x self-test B")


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
