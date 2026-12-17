"""Step 6y self-test: every app shows a picture of its own. Icons are shown also when two apps share one icon file
read at the same moment; an app package with no app in the Start menu (Windows Subsystem for Linux) is found;
an app with no icon in Windows gets the picture its website gives.

    python tests\\selftest_step6y.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6y.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the agent's and the IO Store app's own code with made-up apps and websites. Nothing changes on this PC.
Part B: this PC, for real: every app on the Updates and Installed pages, as the IO Store app shows it: its icon in
Windows, else the picture its website gives (the agent asks the websites now). Nothing is installed or removed.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import sys
import tempfile
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402
from selftest_step6w import png_rows  # noqa: E402

SIG = b"\x89PNG\r\n\x1a\n"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.agent import inventory_list
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work
    from iostore_app import appicons, apppackages

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A only runs against the demo data folder.")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6y-"))
    logging.disable(logging.WARNING)

    # ------------------------------------------------------------ two apps, one icon file, at the same moment
    appicons._folder = lambda: tmp
    (tmp / "shared.exe").write_bytes(b"x")
    real = appicons.sources, appicons.render, appicons.os.replace
    try:
        appicons.sources = lambda key, sid: [("icon", str(tmp / "shared.exe"), 0, None)]
        appicons.render = lambda src, size=64: SIG + b"office"

        def refused(a, b):                       # Windows: another read writes the same file at this moment
            raise PermissionError(5, "Access is denied")
        appicons.os.replace = refused
        appicons._memory.clear()
        with ThreadPoolExecutor(max_workers=6) as pool:
            got = list(pool.map(lambda k: appicons.icon_for(k, ""), [f"m64:office{i}" for i in range(8)]))
        left = [p.name for p in tmp.iterdir() if p.suffix == ".tmp"]
    finally:
        appicons.sources, appicons.render, appicons.os.replace = real
    check("Two apps that share one icon file (Office's apps, Windows' compatibility fixes) both show it, also when "
          "keeping its copy is refused at that moment; no half-written file is left",
          all(g == "data:image/png;base64," + base64.b64encode(SIG + b"office").decode() for g in got) and not left,
          f"{sum(1 for g in got if g)} of {len(got)}")

    # ------------------------------------------------------------ a package with no app in the Start menu
    man = ('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" '
           'xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">'
           '<Identity Name="MicrosoftCorporationII.WindowsSubsystemForLinux" Publisher="CN=Microsoft" Version="2.6.3.0"/>'
           '<Properties><DisplayName>Windows Subsystem for Linux</DisplayName><PublisherDisplayName>Microsoft'
           '</PublisherDisplayName><Logo>Assets\\StoreLogo.png</Logo></Properties><Applications>'
           '<Application Id="wsl"><uap:VisualElements DisplayName="WSL" Square44x44Logo="Assets\\Square44x44Logo.png"'
           ' Square150x150Logo="Assets\\Square150x150Logo.png" BackgroundColor="transparent" AppListEntry="none"/>'
           '</Application></Applications></Package>')
    full = "MicrosoftCorporationII.WindowsSubsystemForLinux_2.6.3.0_x64__8wekyb3d8bbwe"
    d = apppackages.describe(full, "C:\\Program Files\\WindowsApps\\" + full, "",
                             read=lambda r: apppackages.parse_manifest(man), load=lambda s: "")
    check("An app package with no app in the Start menu (Windows Subsystem for Linux has only its command) is still "
          "read, with its name, marked as not listed",
          d and d["name"] == "Windows Subsystem for Linux" and d["listed"] is False, json.dumps(d))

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
    SID = "s-1-12-1-9999-6-33-8"
    ag = Agent()
    sent, fetched = [], []
    acts = types.SimpleNamespace(admin_remove=lambda s: None)
    wk = Work(ag, actions=acts)
    wsl = dict(d, key=f"u:{SID}:pkg:{d['family']}", scope="user", kind="package", install_date="")
    wk.set_machine_apps([
        {"key": "m64:openssl", "name": "OpenSSL Light 4.1.0 (64-bit)", "version": "4.1.0", "scope": "machine"},
        {"key": "m64:node", "name": "Node.js", "version": "26.13.1", "scope": "machine"},
        {"key": "m64:compat", "name": "Compat Fix Database", "version": "1", "scope": "machine"},
        {"key": "m64:svg", "name": "Svg Tool", "version": "1", "scope": "machine"},
        wsl])
    ag.state["person_others"] = {SID: {"utc": _now(), "rows": [
        {"id": "Microsoft.WSL", "name": "Windows Subsystem for Linux", "installed": "2.6.3.0", "available": "3.0.5"}]}}
    rows = {r["id"]: r.get("key") for r in wk.other_rows()}
    page = [a["name"] for a in wk.laptop_apps(SID) or []]
    inv = [a["key"] for a in inventory_list(list(wk.apps_of(SID).values()))]
    cands = wk.icon_candidates()
    check("The Updates page finds it (its icon is the package's logo); the Installed page and the server's list "
          "leave it out (no app in the Start menu); its icon is still sent to the panel, as an app with an update",
          rows.get("Microsoft.WSL") == wsl["key"] and "Windows Subsystem for Linux" not in page and inv == []
          and cands.get("windows subsystem for linux") == ("Windows Subsystem for Linux", wsl["key"]),
          json.dumps([rows, page, inv]))

    # ------------------------------------------------------------ the picture from the app's website
    side = 96
    pic = png_rows(side, side, 6, [bytes((200, 30, 40, 255)) * side for _ in range(side)])
    sites = {"m64:openssl": ["https://slproweb.example.invalid/"], "m64:compat": [],
             "m64:svg": ["https://svg.example.invalid/"], "m64:node": ["https://nodejs.example.invalid/"]}
    answers = {"https://slproweb.example.invalid/": {"mime": "image/png", "data": pic, "from": "apple-touch-icon"},
               "https://svg.example.invalid/": {"mime": "image/svg+xml",
                                                "data": b"<svg><script>alert(1)</script></svg>", "from": "x"}}
    acts.app_urls = lambda key: sites.get(key, [])
    acts.website_logo = lambda urls: fetched.append(urls[0]) or answers.get(urls[0])
    acts.other_icon = lambda key: SIG + b"node" if key in ("m64:node", wsl["key"]) else None
    ag.client = types.SimpleNamespace(post=lambda path, data: sent.append(data) or
                                      ({"want": data.get("ask", [])} if "ask" in data else {"ok": True}))
    n = wk.send_icons()
    recs = ag.state.get("web_logos") or {}
    where = ag.state.get("icon_where") or {}
    names_sent = sorted(i["name"] for d_ in sent if "icons" in d_ for i in d_["icons"])
    kept = wk._web_png("m64:openssl")
    gotpic = appicons.decode_png(kept) if kept else None
    check("An app with no icon in Windows gets the picture its website gives (the website its entry in Windows "
          "names), made 64 x 64, kept on the laptop and sent to the panel; apps with an icon in Windows don't ask "
          "their website",
          where.get("m64:openssl") is False and where.get("m64:node") is True and gotpic and gotpic[0] == 64
          and "https://nodejs.example.invalid/" not in fetched and "OpenSSL Light 4.1.0 (64-bit)" in names_sent
          and "Node.js" in names_sent, json.dumps([n, names_sent, fetched]))
    check("A website picture with a script in it is refused; an app whose entry names no website is noted, and both "
          "are asked again after some days (not every round)",
          "gives no picture" in str(recs.get("m64:svg", {}).get("none"))
          and str(recs.get("m64:compat", {}).get("none")).startswith("no website in its entry in Windows"),
          json.dumps({k: v for k, v in recs.items() if k != "m64:openssl"}))
    fetched.clear()
    wk.icon_run["running"] = False
    wk.send_icons()
    check("The next round asks no website again (each has its answer for now)", fetched == [], json.dumps(fetched))

    api = AppApi(ag, wk)
    mine = api.op_web_logo({"key": "m64:openssl"}, {"sid": SID})
    other = None
    try:
        api.op_web_logo({"key": "u:s-1-12-1-1111-2-3-4:zoom"}, {"sid": SID})
    except Exception as exc:  # noqa: BLE001
        other = str(exc)
    started = []
    wk._icons_later = lambda rows=None: started.append(1)
    pending = api.op_web_logo({"key": "m64:brandnew"}, {"sid": SID})
    windows = api.op_web_logo({"key": "m64:node"}, {"sid": SID})
    check("The IO Store app gets the website's picture of an app here (never of another person's own app); for an "
          "app not looked at yet the agent asks now and the app looks again a little later; an app with an icon in "
          "Windows gets none from here",
          mine.get("mime") == "image/png" and base64.b64decode(mine.get("b64", "")).startswith(SIG)
          and other and "not an app of yours" in other and pending == {"pending": True} and started == [1]
          and windows == {}, json.dumps([pending, windows]))
    # the same app listed twice (for everyone and in the person's profile): the rounds look at one entry per name,
    # so the other entry is answered from it (Python Launcher stayed "waiting" for a new agent in Step 7b);
    # an app the rounds leave out (not listed in the Start menu) gets "none", never "waiting" for ever
    twice_key = f"u:{SID}:openssl-mine"
    hidden_key = f"u:{SID}:helper"
    wk.set_machine_apps(list(wk.machine.values()) + [wsl] + [
        {"key": twice_key, "name": "OpenSSL Light 4.1.0 (64-bit)", "version": "4.1.0", "scope": "user"},
        {"key": hidden_key, "name": "Contoso Helper", "version": "1", "scope": "user", "listed": False}])
    started.clear()
    twice = api.op_web_logo({"key": twice_key}, {"sid": SID})
    left_out = api.op_web_logo({"key": hidden_key}, {"sid": SID})
    still_new = api.op_web_logo({"key": "m64:brandnew"}, {"sid": SID})
    check("The same app listed twice gets its picture from the entry the agent looked at; an app the agent leaves "
          "out gets none (not 'waiting' for ever); an app not read yet still waits",
          twice.get("mime") == "image/png" and twice.get("b64") == mine.get("b64") and left_out == {}
          and still_new == {"pending": True}, json.dumps([sorted(twice), left_out, still_new]))
    win_py = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
    js_ = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    check("The IO Store app shows the website's picture where Windows has no icon, and looks once more when the agent "
          "is still asking",
          'safe_ask("web_logo"' in win_py and "r.pending && !S.localRetry[key]" in js_ and "localRetry: {}" in js_)
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (win_py, js_)))
    logging.disable(logging.NOTSET)
    return finish(db, "Step 6y self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_app import appicons, apppackages, mine, pipeclient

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
    check("Every app on the Updates page knows its app in Windows (Windows Subsystem for Linux too)",
          s1.get("ok") is True and not no_key,
          ("no entry: " + ", ".join(no_key)) if no_key else f"{len(rows)} of {len(rows)} apps")
    if no_key:                                      # what Windows has under similar names, for the next step
        pk = apppackages.person_packages(me, own=True)
        for n in no_key:
            first = n.split()[0].lower() if n.split() else n.lower()
            print(f"      {n}: app packages named like it: " + ", ".join(
                f"{a['name']} (listed {a['listed']})" for a in pk if first in a["name"].lower())[:400])

    apps = {}
    for r in rows:
        if r.get("key"):
            apps[r["key"]] = ("Updates", str(r.get("name")))
    for a in inst.get("apps") or []:
        if a.get("key") and not a.get("store_app_id"):
            apps.setdefault(a["key"], ("Installed", str(a.get("name"))))
    folder = Path(tempfile.mkdtemp(prefix="iostore-st6y-icons-"))
    appicons._folder = lambda: folder
    appicons._memory.clear()
    keys = sorted(apps)
    with ThreadPoolExecutor(max_workers=4) as pool:
        got = dict(zip(keys, pool.map(lambda k: appicons.icon_for(k, me), keys)))
    lost = [f"{apps[k][1]} ({appicons.png_for(k, me)[1]})" for k in keys if not got[k] and appicons.png_for(k, me)[0]]
    check("Every app that has an icon in Windows shows it (several read at the same time, as the IO Store app does)",
          not lost and len(keys) > 0, ("not shown: " + "; ".join(lost)) if lost else
          f"{sum(1 for k in keys if got[k])} of {len(keys)} apps have an icon in Windows")
    without = [k for k in keys if not got[k]]
    answers: dict = {}
    end = time.monotonic() + 300
    while without and time.monotonic() < end:       # the agent asks these apps' websites now
        for k in without:
            if k not in answers or answers[k].get("pending"):
                answers[k] = ask("web_logo", {"key": k}, 20)
        if not any(a.get("pending") for a in answers.values()):
            break
        time.sleep(15)
    web = [apps[k][1] for k in without if answers.get(k, {}).get("b64")]
    nothing = [apps[k][1] for k in without if not answers.get(k, {}).get("b64") and not answers.get(k, {}).get("pending")]
    waiting = [apps[k][1] for k in without if answers.get(k, {}).get("pending")]
    bad = [apps[k][1] for k in without if answers.get(k) and answers[k].get("ok") is False]
    check("Every app with no icon in Windows was looked up on its website by the agent (none left waiting)",
          not waiting and not bad, (f"still waiting: {', '.join(waiting)}" if waiting else
                                    f"refused: {', '.join(bad)}" if bad else
                                    f"{len(web)} of {len(without)} got their website's picture: {', '.join(web)}"))
    if nothing:
        print("      No icon in Windows and no picture on a website named for it (the letter stays): "
              + ", ".join(nothing)[:600])
    return finish(db, "Step 6y self-test B")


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
