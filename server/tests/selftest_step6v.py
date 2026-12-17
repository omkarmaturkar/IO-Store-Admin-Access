"""Step 6v self-test: real app icons in every list of apps, no app shown as installed when it is not (Windows App),
and no update lost or shown twice.

    python tests\\selftest_step6v.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6v.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the demo server with made-up laptops, and the agent's and the IO Store app's own code with made-up apps.
Nothing changes on this PC. Test apps, laptops and accounts are taken out at the end.
Part B: this PC, for real: icons are read from Windows (also for an app in your own profile), the agent sends the
server the icons it has none of, and an IO Store app that is not installed here is not shown as installed.
Nothing is installed or updated by the test.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import shutil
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

from iostore_server import agentapi, appnames, audit, enroll, iconbank, otherupdates, security, store  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def q(db, sql, *a):
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def png(w: int, h: int, color=b"\x10\x80\xf0\xff") -> bytes:
    raw = b"".join(b"\x00" + color * w for _ in range(h))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import apptext
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client
    from iostore_agent.local import AgentFiles
    from iostore_agent.work import Work, entry_key, match_keys

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = "".join(secrets.choice("ABCDEF") for _ in range(6))   # letters only: never read as a version
    made_users, made_apps, devs = [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6v-"))
    keep_rules = otherupdates.get(db)
    try:
        tables = db.tables()
        check("Database 17: the icons of the apps on the laptops, by the name Windows lists them",
              max(MIGRATIONS) >= 17 and db.schema_version() == max(MIGRATIONS) and "app_icons" in tables)

        # ------------------------------------------------------------ Windows App is not Windows App Certification Kit
        pairs = [("Windows App Certification Kit Native Components", "Windows App"), ("7-Zip 24.08 (x64)", "7-Zip"),
                 ("Mozilla Firefox (x64 en-US)", "Mozilla Firefox"), ("MySQL Workbench 8.0 CE", "MySQL Workbench"),
                 ("Git version 2.47.1", "Git"), ("GitHub Desktop", "Git"), ("Python Launcher", "Python"),
                 ("Microsoft Visual Studio Code (User)", "Microsoft Visual Studio Code")]
        got = [apptext.name_matches(e, d) for e, d in pairs]
        check("How Windows lists it: a name followed by a version, bitness, language or edition is the app; followed "
              "by other words it is another app (Windows App Certification Kit is not Windows App)",
              got == [False, True, True, True, True, False, False, True], str(got))
        apps = {"a": {"name": "Windows App Certification Kit Native Components"}, "b": {"name": "7-Zip 24.08 (x64)"},
                "c": {"name": "Git"}, "d": {"name": "Notepad++ (64-bit x64)"}, "e": {"name": "Python Launcher"},
                "f": {"name": "Zoom Workplace (64-bit)"}, "g": {"name": "Windows App SDK"}, "h": {"name": "Git LFS"}}
        mk = {n: match_keys(apps, n, w) for n, w in (("Windows App", "Microsoft.WindowsApp"), ("7-Zip", "7zip.7zip"),
                                                      ("Git", "Git.Git"), ("Notepad++", "Notepad++.Notepad++"),
                                                      ("Python", "Python.Python"), ("Zoom", "Zoom.Zoom"))}
        check("An IO Store app with no name from IT is found by its own name without the version (7-Zip, Git, "
              "Notepad++), or with one more word that is not another product (Zoom Workplace); never by another product "
              "that starts like it (Windows App Certification Kit, Windows App SDK, Git LFS, Python Launcher)",
              mk == {"Windows App": [], "7-Zip": ["b"], "Git": ["c"], "Notepad++": ["d"], "Python": [], "Zoom": ["f"]},
              json.dumps(mk))
        inv = [("Windows App Certification Kit Native Components", 1), ("Windows App Certification Kit x64", 1),
               ("Windows App Runtime 1.5", 2), ("Git", 1), ("Git LFS", 1), ("Zoom Workplace (64-bit)", 3),
               ("Google Chrome", 5), ("7-Zip 24.08 (x64)", 4)]
        guesses = {n: (appnames.guess(n, w, "", inv) or {}).get("names") for n, w in
                   (("Windows App", "Microsoft.WindowsApp"), ("Git", "Git.Git"), ("Zoom", "Zoom.Zoom"),
                    ("Chrome Setup", ""), ("7zip", "7zip.7zip"))}
        check("The server finds how Windows lists an app by itself, but never another product that starts like it "
              "(a kit, an SDK, a runtime)",
              guesses == {"Windows App": None, "Git": ["Git"], "Zoom": ["Zoom Workplace"], "Chrome Setup": ["Google Chrome"],
                          "7zip": ["7-Zip"]}, json.dumps(guesses))

        # an IO Store app that got a wrong name by itself under the older rules: it is checked again
        logins = {}
        for role in ("owner", "approver", "viewer"):
            name, pw = f"selftest6v-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made_users.append(security.create_user(db, name, f"Self Test 6v {role}", role, pw))
            logins[role] = PanelClient(base)
            logins[role].login(name, pw)
        owner, viewer = logins["owner"], logins["viewer"]
        st, _, js = owner.call("POST", "/api/admin/store/apps", {"name": f"Windows App {tag}", "category": "Utilities",
                                                                 "source": "winget", "winget_id": f"ST.WindowsApp{tag}",
                                                                 "needs_approval": False})
        W = js.get("app", {})
        st2, _, js2 = owner.call("POST", "/api/admin/store/apps", {"name": f"Viewer {tag}", "category": "Utilities",
                                                                   "source": "winget", "winget_id": f"ST.Viewer{tag}",
                                                                   "needs_approval": False})
        V = js2.get("app", {})
        made_apps += [x["id"] for x in (W, V) if x.get("id")]
        with db.tx() as c:
            c.execute("UPDATE store_apps SET detect_names=?, detect_auto=1 WHERE id=?",
                      (f"Windows App {tag} Certification Kit", W.get("id")))
            c.execute("UPDATE store_apps SET detect_names=?, detect_auto=1 WHERE id=?", (f"Viewer {tag} 2.0", V.get("id")))
        store.recheck_auto_detect(db)
        w_now = store.get_app(db, W.get("id")) or {}
        v_now = store.get_app(db, V.get("id")) or {}
        ev = q(db, "SELECT summary FROM events WHERE type='STORE_DETECT_FOUND' AND summary LIKE ? ORDER BY seq DESC LIMIT 1",
               f"Windows App {tag}%")
        check("A name found by itself under the older rules that is another app is taken away (and logged); a good one "
              "stays; names IT wrote are never touched",
              st == st2 == 200 and w_now.get("detect_names") == "" and v_now.get("detect_names") == f"Viewer {tag} 2.0"
              and ev and "no longer taken" in ev[0]["summary"], json.dumps([w_now.get("detect_names"), v_now.get("detect_names")]))

        # ------------------------------------------------------------ made-up laptops
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-9999-6-31-{n}", "account": f"AzureAD\\SelfTest6v{tag}",
              "upn": f"selftest6v-{tag.lower()}@example.invalid", "display_name": f"Self Test 6v {tag}"}

        def laptop(suffix):
            key = Ed25519PrivateKey.generate()
            reg = agentapi.register(db, {
                "code": enroll.create(db, "self-test 6v", 1, 1, None, "self-test")["code"],
                "name": f"SELFTEST6V{suffix}-{tag}", "serial": f"ST6V{suffix}{tag}", "model": "Self Test",
                "os_version": "Windows 11 Pro 24H2", "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)},
                "127.0.0.1")
            did = int(reg["device_id"])
            devs.append(did)
            audit.selftest_begin(db, did, "Step 6v self-test", 30)
            return did, Client(base, did, key)
        dA, cA = laptop("A")
        dB, cB = laptop("B")
        cA.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": {"problems": []}})

        # ------------------------------------------------------------ icons: asked for, sent once, shown in the panel
        names = [f"Tool {tag} One", f"Tool {tag} Two", f"Tool {tag} Three"]
        want = cA.post("/api/agent/icons", {"ask": names}).get("want")
        p1, p2 = png(64, 64), png(64, 64, b"\xf0\x40\x10\xff")
        sent = cA.post("/api/agent/icons", {"icons": [{"name": names[0], "png": base64.b64encode(p1).decode()},
                                                      {"name": names[1], "png": base64.b64encode(b"<svg/>").decode()}]})
        want2 = cA.post("/api/agent/icons", {"ask": names}).get("want")
        cB.post("/api/agent/icons", {"icons": [{"name": names[0], "png": base64.b64encode(p2).decode()}]})
        with db.conn() as c:
            have = iconbank.for_names(c, names)
        check("The laptop asks which app names the server has no icon for, and sends only those; something that is not "
              "a PNG picture is refused; the first icon of a name stays (another laptop can't change it)",
              want == names and sent.get("saved") == 1 and sent.get("refused") == 1 and want2 == names[1:]
              and have.get(names[0].lower()) == store.save_icon(db, p1, "x")["sha256"], json.dumps([want, sent, want2]))
        sha1 = have.get(names[0].lower())
        with db.tx() as c:
            c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, install_date, scope, source, "
                      "first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (dA, "m64:one", names[0], "1.0", "Self Test", "", "machine", "unknown", _utc(), _utc()))
        report = {"checked_utc": _utc(), "ok": True, "message": "", "seconds": 1, "rows": [],
                  "others": [{"id": f"ST.One{tag}", "name": names[0], "installed": "1.0", "available": "2.0", "sid": ""},
                             {"id": f"ST.WindowsApp{tag}", "name": f"Windows App {tag}", "installed": "1.0",
                              "available": "2.0", "sid": ""}]}
        cA.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": {"problems": []}, "updates": report})
        st_d, _, dd = viewer.call("GET", f"/api/admin/devices/{dA}")
        st_a, _, da = viewer.call("GET", f"/api/admin/devices/{dA}/apps")
        st_s, _, ds = viewer.call("GET", "/api/admin/store")
        orow = {r["winget_id"]: r for r in (dd.get("other_updates") or {}).get("rows", [])}
        arow = {r["name"]: r for r in da.get("rows", [])}
        srow = {r["winget_id"]: r for r in (ds.get("others") or {}).get("apps", [])}
        check("The panel shows the real icons: a laptop's updates of other apps and its installed apps, and the IO "
              "Store page's other apps",
              st_d == st_a == st_s == 200 and orow.get(f"ST.One{tag}", {}).get("icon_sha256") == sha1
              and arow.get(names[0], {}).get("icon_sha256") == sha1 and srow.get(f"ST.One{tag}", {}).get("icon_sha256") == sha1,
              json.dumps([orow.get(f"ST.One{tag}"), arow.get(names[0])])[:300])
        check("An IO Store app the laptop did not find installed (installed another way) stays an other app, so its "
              "update is not lost; the panel says it is in the IO Store",
              f"ST.WindowsApp{tag}" in orow and srow.get(f"ST.WindowsApp{tag}", {}).get("store_app") == W.get("name"))
        with db.tx() as c:
            rid = c.execute("INSERT INTO requests(kind, person_id, device_id, app_name, reason, status, created_utc, "
                            "entry_key) VALUES('uninstall', (SELECT person_id FROM devices WHERE id=?), ?, ?, 'test', "
                            "'waiting', ?, 'm64:one')", (dA, dA, names[0], _utc())).lastrowid
        st_r, _, dr = viewer.call("GET", "/api/admin/requests?status=waiting")
        rq = {r["id"]: r for r in dr.get("requests", dr.get("rows", []))} if isinstance(dr, dict) else {}
        check("Approvals: a request to uninstall an app shows its icon too (an IO Store app shows its own)",
              st_r == 200 and rq.get(rid, {}).get("app_icon") == sha1, json.dumps(rq.get(rid))[:300])
        with db.tx() as c:
            c.execute("UPDATE requests SET status='cancelled' WHERE id=?", (rid,))

        # ------------------------------------------------------------ the agent: icons, entries, no update twice or lost
        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
                self.state = {"policy": {"version": 1, "other_apps": {"allowed": False, "protected": []}}}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = types.SimpleNamespace(w=types.SimpleNamespace())
                self.client = cA
                self.device = {}
                self.app = None
                self.health = {}

            def _save_state(self):
                pass
        sid = me["sid"].lower()
        read = []
        acts = types.SimpleNamespace(admin_remove=lambda s: None,
                                     other_icon=lambda key: read.append(key) or (png(64, 64, b"\x22\x99\x44\xff")
                                                                                 if key != "m64:noicon" else None))
        ag = Agent()
        w = Work(ag, actions=acts)
        w.set_machine_apps([{"key": "m64:git", "name": "Git", "version": "2.47.1", "scope": "machine"},
                            {"key": "m64:found", "name": f"Found {tag}", "version": "1.0", "scope": "machine"},
                            {"key": "m64:noicon", "name": f"No Icon {tag}", "version": "1.0", "scope": "machine"},
                            {"key": "m64:edge", "name": "Microsoft Edge", "version": "1", "scope": "machine"},
                            {"key": f"u:{sid}:claude", "name": f"Claude {tag}", "version": "4.2", "scope": "user"},
                            {"key": f"u:{sid}:gitme", "name": f"Gitme {tag}", "version": "2.1", "scope": "user"}])
        w.set_catalog([{"id": 901, "name": f"Found {tag}", "winget_id": f"ST.Found{tag}", "updates": "auto"},
                       {"id": 902, "name": f"Gitme {tag}", "winget_id": f"ST.Gitme{tag}", "updates": "auto"},
                       {"id": 903, "name": f"Held {tag}", "winget_id": f"ST.Held{tag}", "updates": "hold"}])
        machine_rows = w._others_from([
            {"id": f"ST.Found{tag}", "name": f"Found {tag}", "installed": "1.0", "available": "2.0"},
            {"id": f"ST.Gitme{tag}", "name": f"Gitme {tag}", "installed": "2.1", "available": "2.2"},
            {"id": f"ST.Held{tag}", "name": f"Held {tag}", "installed": "1.0", "available": "2.0"},
            {"id": f"ST.Claude{tag}", "name": f"Claude {tag}", "installed": "4.2", "available": "5.0"},
            {"id": "Git.Git", "name": "Git", "installed": "2.47.1", "available": "2.56.1.2"}], "")
        person_rows = w._others_from([
            {"id": f"ST.Gitme{tag}", "name": f"Gitme {tag}", "installed": "2.1", "available": "2.2"},
            {"id": f"ST.Claude{tag}", "name": f"Claude {tag}", "installed": "4.2", "available": "5.0"}], sid)
        check("IO Store apps found installed here and the ones IT holds are left to the IO Store; an IO Store app "
              "installed another way (only in the person's own profile) stays an other app",
              [r["id"] for r in machine_rows] == [f"ST.Gitme{tag}", f"ST.Claude{tag}", "Git.Git"]
              and [r["id"] for r in person_rows] == [f"ST.Gitme{tag}", f"ST.Claude{tag}"], json.dumps(machine_rows)[:400])
        check("Each other app knows its entry in Windows' list (for its icon): for everyone, or in the person's profile",
              {r["id"]: r["key"] for r in machine_rows}.get("Git.Git") == "m64:git"
              and {r["id"]: r["key"] for r in person_rows}.get(f"ST.Claude{tag}") == f"u:{sid}:claude"
              and entry_key({"x": {"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)"}},
                            "Microsoft Visual C++ 2015-2022 Redistrib\u2026") == "x")
        ag.state["others_found"] = {"utc": _utc(), "rows": machine_rows}
        ag.state["person_others"] = {sid: {"utc": _utc(), "token": "t", "ok": True, "rows": person_rows}}
        both = sorted((r["id"], r["sid"]) for r in w.other_rows())
        check("The same app with the same version seen for everyone and in the person's profile is listed once (as "
              "theirs): Claude is not shown twice",
              both == sorted([("Git.Git", ""), (f"ST.Gitme{tag}", sid), (f"ST.Claude{tag}", sid)]), json.dumps(both))
        api = AppApi(ag, w)
        page = {a["id"]: a for a in api._others(me["sid"])["apps"]}
        check("The IO Store app's Updates page gets each other app's entry, so it shows the app's real icon",
              page.get("Git.Git", {}).get("key") == "m64:git" and page.get(f"ST.Claude{tag}", {}).get("key") == f"u:{sid}:claude")
        n_sent = w.send_icons()
        again = w.send_icons()
        with db.conn() as c:
            have2 = iconbank.for_names(c, ["Git", f"Found {tag}", f"No Icon {tag}", f"Claude {tag}", "Microsoft Edge"])
        check("The agent sends the icons of the apps here that the server has none of (from Windows, 64 x 64), once; "
              "an app without an icon or a part of Windows (Edge) is not sent",
              n_sent >= 3 and again == 0 and have2.get(f"found {tag}".lower()) and have2.get(f"claude {tag}".lower())
              and not have2.get(f"no icon {tag}".lower()) and "m64:edge" not in read, json.dumps([n_sent, again, read]))

        # ------------------------------------------------------------ the pages
        js_ = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
        pjs = panelsrc.source()      # the panel's React source (src/server/panel-src)
        check("The IO Store app shows other apps with their real icon (on the Updates page and while they update)",
              js_.count("localIcon({ name: o.name, key: o.key }") == 2 and "appIcon({ name: o.name }" not in js_)
        check("The panel shows icons in every list of apps: a laptop's installed apps, its updates of other apps, the "
              "IO Store page's other apps, Approvals",
              all(x in pjs for x in ("<AppIcon a={{ name: r.name, icon_sha256: r.icon_sha256 }} size={28} />",
                                     "<AppIconOrSet name={x.name} sha={x.icon_sha256} size={32}",
                                     "icon_sha256: r.app_icon", "In the IO Store as ")))
        check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js_, pjs)))
    finally:
        with db.tx() as c:
            for did in devs:
                c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=?", (did,))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), did))
                c.execute("DELETE FROM other_updates WHERE device_id=?", (did,))
                c.execute("DELETE FROM device_apps WHERE device_id=?", (did,))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        db.set_setting(otherupdates.KEY, json.dumps(keep_rules, sort_keys=True), "self-test")
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6v self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import apptext, logos, winact, winsys
    from iostore_agent.local import AgentFiles
    from iostore_app import appicons, pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    files = AgentFiles(args.agent_data)
    did = (files.config() or {}).get("device_id")

    machine = winsys.machine_apps()
    got_m = None
    for a in machine:
        ref = appicons.source_any(a["key"])
        pic = appicons.extract_png(ref[0], ref[1], 64) if ref else None
        if pic:
            got_m = (a["name"], pic)
            break
    check("The icon of an app installed for everyone is read from Windows (as the agent sends it)",
          got_m is not None and logos.kind_of(got_m[1]) == "image/png", got_m[0] if got_m else "no app with an icon")
    sids = winsys.loaded_user_sids() if hasattr(winsys, "loaded_user_sids") else []
    got_u = None
    for sid in sids:
        try:
            apps = winsys.user_apps(sid)
        except Exception:  # noqa: BLE001
            apps = []
        for a in apps:
            ref = appicons.source_any(a["key"])
            pic = appicons.extract_png(ref[0], ref[1], 64) if ref else None
            if pic:
                got_u = (a["name"], pic)
                break
        if got_u:
            break
    check("The icon of an app only in a person's own profile is read too (Claude, for example)",
          got_u is not None or not sids, got_u[0] if got_u else "no app with an icon in a signed-in profile")

    def ask(op, data=None, timeout=30):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
    s1 = ask("store", {"fresh": True}, 60)
    apps = s1.get("apps") or []
    exe = winact.find_winget()
    wrong = []
    for a in apps:
        if not a.get("installed"):
            continue
        row = q(db, "SELECT winget_id, detect_names FROM store_apps WHERE id=?", a["id"])
        wid = row[0]["winget_id"] if row else ""
        if exe and wid:
            code, out = winact._run([exe, "list", "--id", wid, "--exact", "--accept-source-agreements",
                                     "--disable-interactivity"], 300, keep=winact.WHOLE)
            listed = [r for r in winact.parse_search(out, 3) if r["id"].lower() == wid.lower()]
            names = [x["name"] for x in machine]
            if not listed and not any(apptext.name_matches(n, d) for n in names
                                      for d in (row[0]["detect_names"] or "").split("\n") if d.strip()):
                wrong.append(a["name"])
    check("No IO Store app is shown as installed when it is not on this PC (Windows App was)",
          s1.get("ok") is True and not wrong,
          ("shown as installed but not found: " + ", ".join(wrong)) if wrong else
          f"{sum(1 for a in apps if a.get('installed'))} of {len(apps)} IO Store app(s) installed here")
    seen = 0
    for _ in range(60):
        seen = q(db, "SELECT COUNT(*) AS n FROM app_icons WHERE device_id=?", did)[0]["n"] if did else 0
        if seen:
            break
        time.sleep(5)
    with db.conn() as c:
        total = c.execute("SELECT COUNT(*) FROM app_icons").fetchone()[0]
    check("The agent on this PC sent the server the icons of its apps (the panel shows them)", seen > 0,
          f"{seen} from this PC, {total} in all")
    return finish(db, "Step 6v self-test B")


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
