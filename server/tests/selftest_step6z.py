"""Step 6z self-test: an update that is done leaves the Updates page at once (for every app: IO Store apps and every
other app, for everyone and in a person's own profile), and is never offered again as "26.15.0 -> 26.15.0". IT can
set the picture of an app that shows a letter, in the panel; the laptops show it too. An app with no website in its
entry in Windows gets the picture of the website winget names for it. The reason an app has no picture is written
down.

    python tests\\selftest_step6z.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6z.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the server's, the agent's and the panel's own code with made-up apps, jobs and pictures. Nothing changes on
this PC (the demo data gets one made-up app picture).
Part B: this PC, for real: no app on the Updates page is offered with the version it already has; every app with
no icon in Windows shows the server's or its website's picture, or the reason it has none. Nothing is installed or
removed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import secrets
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import iconbank, store  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402
from selftest_step6w import png_rows  # noqa: E402

SIG = b"\x89PNG\r\n\x1a\n"


def _now(days: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pic(side: int, rgb: tuple) -> bytes:
    return png_rows(side, side, 6, [bytes(rgb + (255,)) * side for _ in range(side)])


class Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.appapi import AppApi
    from iostore_agent.work import Work
    from iostore_agent.wingettext import same_version

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A only runs against the demo data folder.")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6z-"))
    tag = "".join(secrets.choice("ABCDEFGHJK") for _ in range(6))
    lines = Lines()
    wlog = logging.getLogger("iostore.work")
    wlog.addHandler(lines)
    wlog.setLevel(logging.INFO)
    wlog.propagate = False

    check("Versions are the same when only trailing zeros differ, never when a number differs or is missing",
          same_version("26.15.0", "26.15") and same_version("14.52.37029.0", "14.52.37029")
          and not same_version("26.15.0", "26.15.1") and not same_version("", "") and not same_version("abc", "abc"))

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
    SID = "s-1-12-1-7777-6-33-8"
    ag = Agent()
    acts = types.SimpleNamespace(admin_remove=lambda s: None)
    wk = Work(ag, actions=acts)
    wk.set_catalog([
        {"id": 41, "name": "Node.js", "winget_id": "OpenJS.NodeJS", "updates": "person"},
        {"id": 42, "name": "Pythonish 3.14", "winget_id": "Python.Pythonish.3.14", "updates": "person"},
        {"id": 43, "name": "Mine App", "winget_id": "ST.Mine", "for_person": True, "updates": "person"},
        {"id": 44, "name": "Leaflet Tool", "winget_id": "ST.Leaflet", "updates": "person"}])

    def apps(node="26.13.1", py="3.14.10150.0", mine="4.0", leaf="2.0"):
        wk.set_machine_apps([
            {"key": "m64:node", "name": "Node.js", "version": node, "scope": "machine"},
            {"key": "m64:py", "name": "Pythonish 3.14", "version": py, "scope": "machine"},
            {"key": "m64:leaf", "name": "Leaflet Tool", "version": leaf, "scope": "machine"},
            {"key": "m64:gitish", "name": "Gitish", "version": "2.47.1", "scope": "machine"},
            {"key": f"u:{SID}:mine", "name": "Mine App", "version": mine, "scope": "user"}])
    apps()
    api = AppApi(ag, wk)

    def page(sid=SID):
        return {a["id"]: a for a in api._for_app(wk.catalog(), sid)}

    # ------------------------------------------------------------ the update check finds updates
    targets, _l, _s = wk.update_targets()
    rows = wk.update_rows(targets, {"found": {"openjs.nodejs": {"installed": "26.13.1", "available": "26.15.0"},
                                              "python.pythonish.3.14": {"installed": "3.14.10", "available": "3.14.2"},
                                              "st.leaflet": {"installed": "2.0", "available": "2.1"}},
                                    "newest": {"st.mine": "5.0"}})
    seen = {(r["app_id"], r["sid"]): r.get("seen") for r in rows}
    check("What the update check finds keeps the version Windows lists at that moment (to tell later whether the app "
          "changed since), for everyone and in a person's own profile",
          seen == {(41, ""): "26.13.1", (42, ""): "3.14.10150.0", (43, SID): "4.0", (44, ""): "2.0"}, json.dumps(rows))
    wk._set("updates_found", {"utc": _now(), "ok": True, "message": "", "rows": rows})
    p0 = page()
    check("The Updates page offers them: Node.js 26.13.1 to 26.15.0 and Mine App 4.0 to 5.0",
          p0[41]["update"] and p0[41]["available_version"] == "26.15.0" and p0[43]["update"]
          and p0[43]["available_version"] == "5.0", json.dumps({k: v["available_version"] for k, v in p0.items()}))

    # ------------------------------------------------------------ the person clicks Update: the job ends well
    told = []
    wk._install = lambda job: {"ok": True, "message": "Node.js was updated", **(
        {"sid": SID} if (job.get("payload") or {}).get("scope") == "user" else {})}
    wk._tell_app = lambda *a, **k: told.append(1)
    ag.next["heartbeat"] = 99.0
    wk.run_job({"id": 9001, "kind": "install", "payload": {"app_id": 41, "name": "Node.js", "source": "winget",
                                                            "scope": "machine", "winget_id": "OpenJS.NodeJS"}})
    left = [(r["app_id"], r["sid"]) for r in wk.updates_found().get("rows") or []]
    rep = wk.update_report() or {}
    check("An update that ended well leaves the Updates page at once, also before Windows' list is read again; the "
          "panel hears it with the next heartbeat (now); the other updates stay",
          (41, "") not in left and (44, "") in left and (43, SID) in left and not page()[41]["update"]
          and ag.next["heartbeat"] == 0.0 and all(r.get("app_id") != 41 for r in rep.get("rows") or []),
          json.dumps(left))
    done = (ag.state.get("others_done") or {}).get("app:41|")
    check("The update is remembered with the version Windows listed before it (a check that offers it again while "
          "Windows lists a new version is not shown)",
          isinstance(done, dict) and done.get("from") == "26.13.1" and done.get("to") == "26.15.0", json.dumps(done))

    # the person's own copy: its row goes, the one for everyone of another app stays
    wk.run_job({"id": 9002, "kind": "install", "payload": {"app_id": 43, "name": "Mine App", "source": "winget",
                                                            "scope": "user", "winget_id": "ST.Mine"}})
    left = [(r["app_id"], r["sid"]) for r in wk.updates_found().get("rows") or []]
    check("An update in a person's own profile leaves that person's Updates page (the person the job ran for)",
          (43, SID) not in left and (44, "") in left, json.dumps(left))
    failed_row = [r for r in wk.updates_found().get("rows") or [] if r["app_id"] == 44]
    wk._install = lambda job: {"ok": False, "message": "winget ended with an error"}
    wk.run_job({"id": 9003, "kind": "install", "payload": {"app_id": 44, "name": "Leaflet Tool", "source": "winget",
                                                            "scope": "machine"}})
    check("An update that did not work stays on the page (to try again)",
          [r for r in wk.updates_found().get("rows") or [] if r["app_id"] == 44] == failed_row and page()[44]["update"])

    # ------------------------------------------------------------ what the person saw: 26.15.0 -> 26.15.0
    apps(node="26.15.0")
    wk._set("updates_found", {"utc": _now(), "ok": True, "message": "", "rows": [
        {"app_id": 41, "sid": "", "installed": "26.13.1", "available": "26.15.0"}]})      # a row from Step 6y
    p1 = page()
    check("An update found before, of a version Windows now lists (updated another way, or the row is from an older "
          "agent), is never offered: no more \"Version 26.15.0 -> 26.15.0\" with an Update button",
          not p1[41]["update"] and p1[41]["available_version"] == "" and p1[41]["installed_version"] == "26.15.0",
          json.dumps({k: p1[41][k] for k in ("installed_version", "available_version", "update")}))
    wk._set("updates_found", {"utc": _now(), "ok": True, "message": "", "rows": [
        {"app_id": 41, "sid": "", "installed": "26.13.1", "available": "26.16.0", "seen": "26.13.1"}]})
    apps(node="26.14.0")
    check("When Windows lists another version than the check saw, the app was updated since: nothing is offered "
          "until the next check says what is new",
          not page()[41]["update"] and all(r.get("app_id") != 41 for r in wk.update_rows_now()))
    apps(node="26.13.1", py="3.14.10150.0")
    wk._set("updates_found", {"utc": _now(), "ok": True, "message": "", "rows": [
        {"app_id": 42, "sid": "", "installed": "3.14.10", "available": "3.14.2", "seen": "3.14.10150.0"}]})
    check("An app whose versions Windows and winget count differently (Python: 3.14.10150.0 in Windows, 3.14.10 in "
          "winget) still gets its update",
          page()[42]["update"] and page()[42]["available_version"] == "3.14.2")

    # the next check after an update of such an app
    wk._note_updated("app:42", "", "3.14.10150.0", "3.14.2", "42")
    again = wk._not_again([{"app_id": 42, "sid": "", "installed": "3.14.10", "available": "3.14.2",
                            "seen": "3.14.2150.0"}])
    took_not = wk._not_again([{"app_id": 42, "sid": "", "installed": "3.14.10", "available": "3.14.2",
                               "seen": "3.14.10150.0"}])
    check("After an update, a check that offers the same version again while Windows lists a new version is left out "
          "(it would never end); when Windows still lists the old version, the update did not take and is offered",
          again == [] and len(took_not) == 1, json.dumps([again, took_not]))

    # ------------------------------------------------------------ other apps (not in the IO Store)
    ag.state["others_found"] = {"utc": _now(), "rows": [
        {"id": "Git.Gitish", "name": "Gitish", "installed": "2.47.1", "available": "2.56.1", "sid": "", "seen": "2.47.1"},
        {"id": "ST.Same", "name": "Leaflet Tool", "installed": "2.0", "available": "2.0.0", "sid": ""}]}
    ids = [r["id"] for r in wk.other_rows()]
    apps(leaf="2.0")
    wk.machine["m64:gitish"]["version"] = "2.56.1"
    ids2 = [r["id"] for r in wk.other_rows()]
    check("Other apps: a row whose newer version is the one Windows lists is never shown; a row leaves the page as "
          "soon as Windows lists another version (updated here or another way)",
          ids == ["Git.Gitish"] and ids2 == [], json.dumps([ids, ids2]))

    # ------------------------------------------------------------ IT sets a picture (server)
    with db.conn() as c:
        dev = c.execute("SELECT id, name FROM devices ORDER BY id LIMIT 1").fetchone()
    device = {"id": dev["id"], "name": dev["name"]}
    name = f"Contoso Letter App {tag}"
    pic1, pic2 = _pic(64, (20, 120, 220)), _pic(64, (220, 120, 20))
    sha1 = store.save_icon(db, pic1, "self-test")["sha256"]
    sha2 = store.save_icon(db, pic2, "self-test")["sha256"]
    before = iconbank.from_agent(db, device, {"have": [name, f"Unknown {tag}"]})
    got = iconbank.set_by_it(db, name, sha1, "self-test")
    with db.conn() as c:
        row = c.execute("SELECT sha256, device_id FROM app_icons WHERE nkey=?", (iconbank.name_key(name),)).fetchone()
        ev = c.execute("SELECT summary, actor FROM events WHERE type='IT_APP_PICTURE_SET' ORDER BY seq DESC LIMIT 1").fetchone()
    check("IT sets the picture of an app with a letter: kept for that name as IT's (no laptop), in the activity log",
          before.get("have") == {} and got.get("sha256") == sha1 and row and row["sha256"] == sha1
          and row["device_id"] is None and ev and name in ev["summary"] and ev["actor"] == "self-test",
          json.dumps([before, dict(row) if row else None, dict(ev) if ev else None]))
    sent = iconbank.from_agent(db, device, {"icons": [{"name": name, "png": base64.b64encode(pic2).decode()}]})
    have = iconbank.from_agent(db, device, {"have": [name.upper(), f"Unknown {tag}"]})
    check("A laptop never replaces IT's picture; a laptop asks which pictures the server has for its apps with no "
          "icon in Windows (any case of the name)",
          have.get("have") == {name.upper(): sha1} and sent.get("ok"), json.dumps([sent, have]))
    iconbank.set_by_it(db, name, sha2, "self-test")
    with db.conn() as c:
        row2 = c.execute("SELECT sha256 FROM app_icons WHERE nkey=?", (iconbank.name_key(name),)).fetchone()
    for_agent = store.get_icon(db, sha2, for_agent=True)
    bad = []
    for n, s_ in ((name, "f" * 64), ("", sha1), (name, "not-a-sha")):
        try:
            iconbank.set_by_it(db, n, s_, "self-test")
            bad.append("taken")
        except store.StoreError as exc:
            bad.append(exc.status)
    check("IT can change it; a laptop may fetch it (not only IO Store icons); a picture that was not uploaded, or no "
          "app name, is refused",
          row2["sha256"] == sha2 and for_agent and for_agent[1] == pic2 and bad == [404, 400, 400], json.dumps(bad))
    try:
        req = urllib.request.Request(args.base + "/api/admin/app-pictures", method="POST",
                                     data=json.dumps({"name": name, "sha256": sha1}).encode(),
                                     headers={"Content-Type": "application/json"})
        code = urllib.request.urlopen(req, timeout=15).status
    except urllib.error.HTTPError as exc:
        code = exc.code
    except OSError as exc:
        code = str(exc)
    check("Setting a picture needs an IT owner signed in to the panel", code in (401, 403), str(code))

    # ------------------------------------------------------------ the laptop gets IT's picture (agent)
    bank = {sha1: pic1, sha2: pic2}
    posted, downloads = [], []

    def post(path, data):
        posted.append(data)
        if "have" in data:
            return {"ok": True, "have": iconbank.from_agent(db, device, {"have": data["have"]})["have"]}
        return {"want": []} if "ask" in data else {"ok": True}

    def download(path, data, dest, sha, max_bytes, timeout=600):
        raw = bank[data["sha256"]]
        assert hashlib.sha256(raw).hexdigest() == sha
        Path(dest).write_bytes(raw)
        downloads.append(sha)
        return len(raw)
    ag.client = types.SimpleNamespace(post=post, download=download)
    sites = {"m64:letter": ["https://contoso.example.invalid/"]}
    site_pic = _pic(96, (10, 200, 60))
    acts.app_urls = lambda key: sites.get(key, [])
    acts.website_logo = lambda urls: {"mime": "image/png", "data": site_pic, "from": "apple-touch-icon"} \
        if urls and ("contoso" in urls[0] or "openssl" in urls[0]) else None
    acts.other_icon = lambda key: None
    asked_winget = []
    acts.winget_sites = lambda wid: asked_winget.append(wid) or (["https://openssl.example.invalid/"]
                                                                if wid == "ShiningLight.OpenSSL.Light" else [])
    wk.set_machine_apps([
        {"key": "m64:letter", "name": name, "version": "1.0", "scope": "machine"},
        {"key": "m64:openssl", "name": "OpenSSL Light 4.1.0 (64-bit)", "version": "4.1.0", "scope": "machine"},
        {"key": "m64:compat", "name": "Compat Fix Database", "version": "1", "scope": "machine"}])
    ag.state["others_found"] = {"utc": _now(), "rows": [
        {"id": "ShiningLight.OpenSSL.Light", "name": "OpenSSL Light 4.1.0 (64-bit)", "installed": "4.1.0",
         "available": "4.1.1", "sid": ""}]}
    ag.state["person_others"] = {}
    ag.state["icons_rule"] = 3                          # an agent of Step 6y: its websites that gave none
    ag.state["web_logos"] = {"m64:openssl": {"utc": _now(), "none": "no website in its entry in Windows"}}
    wk.icon_run["running"] = False
    wk.send_icons()
    first = wk.web_logo("m64:letter")
    check("The laptop fetches the server's picture of an app with no icon in Windows (IT's), and the IO Store app "
          "shows it before the website's picture",
          first.get("from") == "the IO Store server" and base64.b64decode(first.get("b64", "")).startswith(SIG)
          and downloads == [sha2], json.dumps([downloads, {k: v for k, v in first.items() if k != "b64"}]))
    ossl = wk.web_logo("m64:openssl")
    check("An app on the Updates page whose entry in Windows names no website gets the picture of the website winget "
          "names for it (asked again after the agent update, though the old agent found none)",
          "ShiningLight.OpenSSL.Light" in asked_winget and ossl.get("b64")
          and (ag.state.get("web_logos") or {}).get("m64:openssl", {}).get("via") == "winget (ShiningLight.OpenSSL.Light)",
          json.dumps([asked_winget, (ag.state.get("web_logos") or {}).get("m64:openssl")]))
    compat = wk.web_logo("m64:compat")
    said = [x for x in lines.lines if x.startswith("No picture for Compat Fix Database:")]
    check("An app with no picture anywhere keeps its letter, and the reason is written down (in the agent's log, and "
          "for the IO Store app)",
          "no website in its entry in Windows" in str(compat.get("none")) and said, json.dumps([compat, said]))
    posted.clear()
    downloads.clear()
    wk.icon_run["running"] = False
    wk.send_icons()
    check("The next round does not ask the server again (after some hours it does: IT may set a new picture)",
          not any("have" in p_ for p_ in posted) and downloads == [], json.dumps(posted)[:300])
    old_file = (ag.state.get("bank_logos") or {}).get("m64:letter", {}).get("file")
    with ag.state_lock:
        for r in (ag.state.get("bank_logos") or {}).values():
            r["utc"] = _now(-1)
    iconbank.set_by_it(db, name, sha1, "self-test")
    wk.icon_run["running"] = False
    wk.send_icons()
    new = wk.web_logo("m64:letter")
    check("When IT changes the picture, the laptop takes the new one at its next ask (the old file is removed)",
          downloads == [sha1] and base64.b64decode(new.get("b64", "")) and old_file
          and not (tmp / "web-logos" / old_file).exists(), json.dumps(downloads))

    # ------------------------------------------------------------ the panel, the files
    pjs = panelsrc.source()          # the panel's React source (src/server/panel-src)
    css = (Path(__file__).resolve().parent.parent / "iostore_server" / "web" / "assets" / "app.css").read_text(encoding="utf-8")
    check("In the panel the letter of an app is a button for IT owners: choose a picture, and it is set for that app "
          "(a laptop's installed apps, its updates of other apps, the IO Store page's other apps)",
          pjs.count("<AppIconOrSet ") == 3 and "export function AppIconOrSet(" in pjs and '"/api/admin/app-pictures"' in pjs and 'me.role !== "owner"' in pjs
          and ".tileset:focus-visible" in css)
    srcs = [Path(args.agent_src) / "iostore_agent" / f for f in ("work.py", "appapi.py", "winact.py", "wingettext.py")]
    srcs += [Path(__file__).resolve().parent.parent / "iostore_server" / f for f in ("iconbank.py", "store.py")]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in p_.read_text(encoding="utf-8"))
                                                    for p_ in srcs) and all(ord(ch) < 128 for ch in pjs + css))
    wlog.removeHandler(lines)
    wlog.propagate = True
    return finish(db, "Step 6z self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.wingettext import same_version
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
    for _ in range(18):                             # the agent has read the apps
        ask("apps_changed", {}, 15)
        time.sleep(10)
        inst = ask("installed", {}, 45)
        if inst.get("ok") and inst.get("apps"):
            break
    s1 = ask("store", {"fresh": True}, 60)
    store_apps = s1.get("apps") or [] if s1.get("ok") else []
    others = ((s1.get("others") or {}).get("apps") or []) if s1.get("ok") else []
    offered = [a for a in store_apps if a.get("update") or a.get("update_auto")]
    same = [f"{a.get('name')} {a.get('installed_version')}" for a in offered
            if same_version(str(a.get("available_version") or ""), str(a.get("installed_version") or ""))]
    same += [f"{o.get('name')} {o.get('installed')}" for o in others
             if same_version(str(o.get("available") or ""), str(o.get("installed") or ""))]
    check("No app on the Updates page is offered with the version it already has (IO Store apps and every other app)",
          s1.get("ok") is True and not same, ("offered again: " + ", ".join(same)) if same else
          f"{len(offered)} IO Store app(s) and {len(others)} other app(s) with a newer version")
    for a in offered:
        print(f"      IO Store app: {a.get('name')} {a.get('installed_version') or '?'} -> {a.get('available_version')}")

    apps = {}
    for r in others:
        if r.get("key"):
            apps[r["key"]] = str(r.get("name"))
    for a in inst.get("apps") or []:
        if a.get("key") and not a.get("store_app_id"):
            apps.setdefault(a["key"], str(a.get("name")))
    folder = Path(tempfile.mkdtemp(prefix="iostore-st6z-icons-"))
    appicons._folder = lambda: folder
    appicons._memory.clear()
    without = [k for k in sorted(apps) if not appicons.png_for(k, me)[0]]
    answers: dict = {}
    end = time.monotonic() + 360
    while without and time.monotonic() < end:       # the agent asks the server, winget and the websites now
        for k in without:
            if k not in answers or answers[k].get("pending"):
                answers[k] = ask("web_logo", {"key": k}, 30)
        if not any(a.get("pending") for a in answers.values()):
            break
        time.sleep(15)
    waiting = [apps[k] for k in without if answers.get(k, {}).get("pending")]
    bad = [apps[k] for k in without if answers.get(k) and answers[k].get("ok") is False]
    shown = [k for k in without if answers.get(k, {}).get("b64")]
    check("Every app with no icon in Windows was looked up (the server's picture, else its website's, also the one "
          "winget names); none left waiting",
          not waiting and not bad, (f"still waiting: {', '.join(waiting)}" if waiting else
                                    f"refused: {', '.join(bad)}" if bad else
                                    f"{len(shown)} of {len(without)} have a picture"))
    for k in without:
        a = answers.get(k) or {}
        print(f"      {apps[k]}: " + (f"picture from {a.get('from') or 'its website'}" if a.get("b64") else
                                       f"no picture: {a.get('none') or 'no reason given'}"))
    if any(not (answers.get(k) or {}).get("b64") for k in without):
        print("      An app with a letter: an IT owner can set its picture in the panel (click the letter on the "
              "laptop page or the IO Store page). The IO Store app shows it within a few hours.")
    return finish(db, "Step 6z self-test B")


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
