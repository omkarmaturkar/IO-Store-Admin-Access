"""Self-test, Step 11 (5.0.0-rc.30 and rc.31): the IO Store app's Settings page, app logos, the app page, notifications;
the panel's laptop page in tabs (rc.31).

    part A (nothing real is run: a pretend laptop, the demo data):
    python tests\\selftest_step11.py fake --data C:\\IOStore\\dev\\demo-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

    part B (this PC: Windows is asked whether the connection is metered; nothing changes):
    python tests\\selftest_step11.py laptop --data C:\\IOStore\\dev\\demo-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Checked:
 - Settings, like the Microsoft Store's: App updates (Update apps automatically: off means nothing updates by itself
   on the laptop and IT can't update apps there; Wait on a metered connection), Notifications for apps, Appearance
   (Dark, Light, Same as Windows), About and help. The laptop's choice reaches the server (database version 20),
   the panel's laptop page shows it, and no automatic update is made or run while it holds them.
 - An IO Store app whose icon is a website's picture or a company's logo several apps share (Microsoft's four squares)
   gets its own icon from the laptops after its first install; a file IT chose is never replaced.
 - The app's page shows About this app, How it installs, Details and Your requests again (a date function was
   declared twice in the page script, so the page stopped after its top card).
 - What IO Store collects is no longer shown to staff.
 - An uninstall from the person's own profile ends with a Windows notification (unless notifications for apps are off).
 - The panel's laptop page is in tabs (Overview, IO Store apps, Installed apps, Updates, Admin rights, Activity), so
   nothing is a long scroll away; installed apps by kind (for everyone, Microsoft Store, own profile), 20 at a time.
 - An app's page in the IO Store app: your 3 newest requests under both columns, the rest behind Show all.
 - rc.34: every IO Store app gets its own icon by itself: also a picture from before rc.30 (SQL Server Management
   Studio kept Microsoft's logo), also one the form had marked as IT's by mistake; Check brings the app's own icon
   of an app package (Claude) or an app in a person's own profile, and else the one another laptop sent. Before
   anyone has an app, its logo comes from the Microsoft Store (by its name and publisher), not its first letter.
 - rc.33: Back on pages opened from another page; Refresh on every page, also on smaller screens.
 - rc.32: the panel's messages show inside an open dialog; Give admin time says when the person is you; no empty side
   next to a long list (Suggest an app, Approvals, every two-column page); the store's rows of apps fill the width.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, laptopprefs, otherupdates, store, updates  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import SCHEMA_VERSION, Database, now_utc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402
from selftest_step10 import WIN_MODULES  # noqa: E402

TAG = format(int(time.time()) % 0xFFFFFF, "06X")


def png(rgb: tuple, size: int = 64) -> bytes:
    raw = b"".join(b"\x00" + bytes(rgb) * size for _ in range(size))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def stub_windows() -> None:
    """Windows' modules pretended where they are missing (Linux): only plain logic is run here."""
    try:
        import win32api  # noqa: F401
        return
    except ImportError:
        pass
    for name in WIN_MODULES + ("winerror", "webview"):
        sys.modules.setdefault(name, mock.MagicMock(name=name))
    import ctypes
    if not hasattr(ctypes, "windll"):
        ctypes.windll = mock.MagicMock(name="windll")
        ctypes.WinDLL = mock.MagicMock(name="WinDLL")


def top_functions(js: str) -> list[str]:
    """Functions declared at the top of the page script (two-space indent) more than once."""
    names = re.findall(r"^  function ([A-Za-z0-9_$]+)\s*\(", js, re.M)
    return sorted({n for n in names if names.count(n) > 1})


# =========================================================================== part A
def fake(args) -> int:
    cfg = load(args.data)
    db = Database(cfg)
    stub_windows()
    sys.path.insert(0, args.agent_src)
    if args.app_src:
        sys.path.insert(0, args.app_src)
    made_apps: list[int] = []
    dev_id, prefs_before = None, None
    rule_before = None
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st11a-"))
    try:
        # ------------------------------------------------------------ server: the laptop's choices
        with db.conn() as c:
            cols_dev = [r[1] for r in c.execute("PRAGMA table_info(devices)")] if db.engine == "sqlite" else \
                [r[0] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_name='devices'")]
            cols_app = [r[1] for r in c.execute("PRAGMA table_info(store_apps)")] if db.engine == "sqlite" else \
                [r[0] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_name='store_apps'")]
        check("Database version 20: each laptop keeps the person's update choices, each IO Store app where its icon "
              "came from", db.schema_version() == SCHEMA_VERSION == 20 and "prefs_json" in cols_dev
              and "icon_from" in cols_app, f"version {db.schema_version()}")
        d0 = laptopprefs.read(None)
        check("A laptop that sent nothing (an older agent) has the standard choices: automatic, wait on metered",
              d0["auto_updates"] is True and d0["hold_metered"] is True and laptopprefs.held(d0) == "")
        off = laptopprefs.clean({"auto_updates": False, "hold_metered": True, "metered": False, "by": "A", "utc": "x"})
        met = laptopprefs.clean({"auto_updates": True, "hold_metered": True, "metered": True})
        met_go = laptopprefs.clean({"auto_updates": True, "hold_metered": False, "metered": True})
        check("Held: off (the person turned automatic updates off), metered (on a metered connection and it waits "
              "there); a metered laptop that does not wait is not held",
              laptopprefs.held(off) == "auto_off" and laptopprefs.held(met) == "metered" and laptopprefs.held(met_go) == ""
              and laptopprefs.clean("no") is None and laptopprefs.clean({"auto_updates": "no"})["auto_updates"] is True)

        with db.conn() as c:
            dev = c.execute("SELECT * FROM devices WHERE status='active' ORDER BY id LIMIT 1").fetchone()
        dev = dict(dev)
        dev_id, prefs_before = dev["id"], dev.get("prefs_json")
        planned = []
        real_plan, real_oplan = updates.plan, otherupdates.plan
        updates.plan = lambda *a, **k: planned.append("store") or []
        otherupdates.plan = lambda *a, **k: planned.append("others") or []
        try:
            base = {"agent_version": "5.0.0-rc.30", "health": {}, "user": None}
            agentapi.heartbeat(db, dev, dict(base, prefs={"auto_updates": True, "hold_metered": True, "metered": False,
                                                          "by": "", "utc": ""}), "127.0.0.1")
            first = list(planned)
            planned.clear()
            agentapi.heartbeat(db, dev, dict(base, prefs={"auto_updates": False, "hold_metered": True, "metered": False,
                                                          "by": f"Self Test 11 {TAG}", "utc": now_utc()}), "127.0.0.1")
            off_planned = list(planned)
            planned.clear()
            agentapi.heartbeat(db, dev, dict(base, prefs={"auto_updates": True, "hold_metered": True, "metered": True,
                                                          "by": "", "utc": ""}), "127.0.0.1")
            met_planned = list(planned)
        finally:
            updates.plan, otherupdates.plan = real_plan, real_oplan
        with db.conn() as c:
            ev = c.execute("SELECT summary FROM events WHERE type='LAPTOP_AUTO_UPDATES' AND device_id=? ORDER BY seq DESC "
                           "LIMIT 2", (dev_id,)).fetchall()
        check("The heartbeat keeps the laptop's choices; automatic updates are planned as before when they run",
              first == ["store", "others"], str(first))
        check("Turned off on the laptop: no automatic update is made for it (IO Store apps and other apps), and the "
              "activity log says who turned it off", off_planned == [] and any(f"Self Test 11 {TAG}" in r["summary"]
                                                                                for r in ev), f"{off_planned} {[r['summary'] for r in ev]}")
        check("On a metered connection (and waiting there): none either", met_planned == [], str(met_planned))
        with db.tx() as c:
            c.execute("UPDATE devices SET prefs_json=? WHERE id=?", (json.dumps(off), dev_id))
        try:
            otherupdates.update_by_it(db, dev_id, "all", "Self Test 11")
            it_refused = None
        except otherupdates.OtherUpdatesError as exc:
            it_refused = (exc.status, exc.message)
        check("IT can't update apps on that laptop (the person decides there)",
              it_refused is not None and it_refused[0] == 409 and "turned automatic updates off" in it_refused[1],
              str(it_refused))
        with db.conn() as c:
            rule_before = otherupdates.from_conn(c)["rule"]
        otherupdates.save_rule(db, "it", "Self Test 11")
        with db.conn() as c:
            who = c.execute("SELECT upn, display_name FROM people WHERE id=?", (dev.get("person_id") or 0,)).fetchone()
        user = {"upn": who["upn"], "display_name": who["display_name"]} if who else \
            {"upn": f"selftest11-{TAG.lower()}@example.com", "display_name": "Self Test 11"}
        r_mine = otherupdates.ask_from_person(db, {"id": dev_id, "name": dev["name"]},
                                              {"winget_ids": ["ST.None" + TAG], "user": user})
        with db.tx() as c:
            c.execute("UPDATE devices SET prefs_json=NULL WHERE id=?", (dev_id,))
        try:
            otherupdates.ask_from_person(db, {"id": dev_id, "name": dev["name"]}, {"winget_ids": ["ST.None" + TAG], "user": user})
            it_only = None
        except otherupdates.OtherUpdatesError as exc:
            it_only = exc.status
        check("With IT's rule 'only IT updates other apps', the person of a laptop with automatic updates off may "
              "update them (others still may not)", r_mine.get("ok") is True and it_only == 403, f"{r_mine} {it_only}")
        check("A refused automatic update never stops a version for the other laptops (it passes by itself)",
              {"auto_off", "metered"} <= updates.PASSING)
        dsrc = (Path(__file__).resolve().parent.parent / "panel-src" / "pages" / "Device.tsx")
        dtxt = dsrc.read_text(encoding="utf-8") if dsrc.exists() else ""
        view = {}
        with db.tx() as c:
            c.execute("UPDATE devices SET prefs_json=? WHERE id=?", (json.dumps(off), dev_id))
        from iostore_server import approvals
        view = approvals.store_on_device(db, dev_id) if hasattr(approvals, "store_on_device") else None
        check("The panel's laptop page says automatic updates are off there, and who turned them off",
              ("Automatic updates are off on this laptop" in dtxt or not dsrc.exists())
              and (view is None or (view.get("auto") or {}).get("held") == "auto_off"),
              str((view or {}).get("auto"))[:120])

        # ------------------------------------------------------------ server: the app's own icon replaces a logo
        logo = store.save_icon(db, png((0, 120, 215)), "self-test")["sha256"]          # a company's logo
        own1 = store.save_icon(db, png((200, 30, 30)), "self-test")["sha256"]
        own2 = store.save_icon(db, png((30, 160, 60)), "self-test")["sha256"]
        mine = store.save_icon(db, png((240, 200, 0)), "self-test")["sha256"]

        def add(name: str, icon: str, src: str | None) -> int:
            a = store.create_app(db, {"name": name, "publisher": "Contoso", "category": "Other", "source": "winget",
                                      "winget_id": "Contoso.St11" + re.sub(r"\W", "", name)[-12:], "icon_sha256": icon,
                                      "icon_from": src, "needs_approval": False, "detect_names": name}, "self-test")
            made_apps.append(a["id"])
            return a["id"]
        a1 = add(f"St11 Studio {TAG}", logo, None)        # older entries: where the icon came from is not known
        a2 = add(f"St11 Runtime {TAG}", logo, "website")
        a3 = add(f"St11 Own {TAG}", logo, "it")            # IT chose this file: never replaced
        with db.conn() as c:
            src = {r["id"]: r["icon_from"] for r in c.execute(
                "SELECT id, icon_from FROM store_apps WHERE id IN (?,?,?)", (a1, a2, a3))}
        check("A new app keeps where its icon came from (a file IT chose: it; Check's picture: website or laptop)",
              src.get(a1) == "it" and src.get(a2) == "website" and src.get(a3) == "it", str(src))
        with db.tx() as c:
            c.execute("UPDATE store_apps SET icon_from=NULL WHERE id=?", (a1,))      # as an app made before rc.30
            c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                      (f"st11 studio {TAG}".lower(), own1, now_utc(), dev_id))
            c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                      (f"st11 runtime {TAG}".lower(), own2, now_utc(), dev_id))
            c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                      (f"st11 own {TAG}".lower(), mine, now_utc(), dev_id))
        changed = store.better_icons(db)
        with db.conn() as c:
            now = {r["id"]: (r["icon_sha256"], r["icon_from"]) for r in c.execute(
                "SELECT id, icon_sha256, icon_from FROM store_apps WHERE id IN (?,?,?)", (a1, a2, a3))}
            logged = c.execute("SELECT COUNT(*) FROM events WHERE type='STORE_APP_ICON' AND summary LIKE ?",
                               (f"%{TAG}%",)).fetchone()[0]
        check("After the first install, the laptops' icon of the app replaces a company's logo shared by several apps "
              "(Microsoft's four squares) and a website's picture; the activity log says so",
              now[a1] == (own1, "laptop") and now[a2] == (own2, "laptop") and logged >= 2, f"{changed}")
        check("A file IT chose is never replaced", now[a3] == (logo, "it"))
        check("Run again: nothing changes (it is the app's own icon now)", store.better_icons(db) == [])

        # ------------------------------------------------------------ rc.34: every app gets its own icon by itself
        ms = store.save_icon(db, png((0, 164, 239), 256), "self-test")["sha256"]        # one app's company logo
        own4 = store.save_icon(db, png((104, 33, 122)), "self-test")["sha256"]
        big5 = store.save_icon(db, png((20, 120, 90), 256), "self-test")["sha256"]      # the app's own, 256 x 256
        own5 = store.save_icon(db, png((20, 120, 90)), "self-test")["sha256"]           # the same, 64 x 64
        old6 = store.save_icon(db, png((250, 120, 10), 256), "self-test")["sha256"]     # from before (marked IT's)
        own6 = store.save_icon(db, png((90, 90, 200)), "self-test")["sha256"]
        mine7 = store.save_icon(db, png((5, 5, 5), 256), "self-test")["sha256"]         # IT's own file, after rc.30
        own7 = store.save_icon(db, png((200, 200, 200)), "self-test")["sha256"]
        a4 = add(f"St11 Ssms {TAG}", ms, "it")
        a5 = add(f"St11 Sharp {TAG}", big5, "it")
        a6 = add(f"St11 Marked {TAG}", old6, "it")
        a7 = add(f"St11 Chosen {TAG}", mine7, "it")
        with db.tx() as c:
            c.execute("UPDATE store_apps SET icon_from=NULL WHERE id IN (?,?)", (a4, a5))   # made before rc.30
            c.execute("UPDATE store_icons SET uploaded_utc='2000-01-01T00:00:00Z' WHERE sha256=?", (old6,))
            for nk, sha in ((f"st11 ssms {TAG}", own4), (f"st11 sharp {TAG}", own5), (f"st11 marked {TAG}", own6),
                            (f"st11 chosen {TAG}", own7)):
                c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                          (nk.lower(), sha, now_utc(), dev_id))
        db.set_setting(store.ICON_MARKS_FIXED, "", "self-test")
        fixed = store.repair_icon_marks(db)
        again = store.repair_icon_marks(db)
        store.better_icons(db)
        with db.conn() as c:
            now2 = {r["id"]: (r["icon_sha256"], r["icon_from"]) for r in c.execute(
                "SELECT id, icon_sha256, icon_from FROM store_apps WHERE id IN (?,?,?,?)", (a4, a5, a6, a7))}
        check("A picture from before rc.30 that only one app has (Microsoft's logo on SQL Server Management Studio) is "
              "replaced by the app's own icon from the laptops (before: only a logo several apps shared)",
              now2[a4] == (own4, "laptop"), str(now2.get(a4)))
        check("A picture from before rc.30 that is already the app's own icon (bigger) stays, and is marked as its own",
              now2[a5] == (big5, "laptop"), str(now2.get(a5)))
        check("A picture the form marked as IT's by mistake (it was there before rc.30) gets the app's own icon; one "
              "IT chose since stays; the repair runs once",
              fixed >= 1 and again == 0 and now2[a6] == (own6, "laptop") and now2[a7] == (mine7, "it"),
              f"{fixed} {again} {now2.get(a6)} {now2.get(a7)}")
        check("An app's icon is also looked for by its name without the company in front (Windows lists Microsoft SQL "
              "Server Management Studio 22 as SQL Server Management Studio 22)",
              "SQL Server Management Studio 22" in store._icon_names({"name": "Microsoft SQL Server Management Studio 22",
                                                                       "publisher": "Microsoft Corporation",
                                                                       "detect_names": ""}))
        a8 = add(f"St11 Fresh {TAG}", "", None)
        with db.tx() as c:
            c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                      (f"st11 claude {TAG}".lower(), own4, now_utc(), dev_id))
        upd = store.update_app(db, a8, dict(store.get_app(db, a8), detect_names=f"St11 Claude {TAG}",
                                            icon_sha256="", icon_from=""), "self-test")
        check("An app saved without an icon gets its own icon at once when a laptop has the app (not 10 minutes later)",
              upd.get("icon_sha256") == own4, str(upd.get("icon_sha256"))[:12])
        from iostore_server import approvals, storelogo
        jid = approvals.start_winget_check(db, "Contoso.St11Claude", dev_id, "self-test")["job_id"]
        with db.conn() as c:
            dev_row = dict(c.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        approvals.job_result(db, dev_row, jid, {"ok": True, "message": "found", "details": {
            "found": True, "name": f"St11 Claude {TAG}", "publisher": "Contoso", "installed_name": f"St11 Claude {TAG}"}})
        storelogo.forget()
        with mock.patch.object(storelogo, "_get", side_effect=OSError("offline")):     # not in the Microsoft Store
            jl = (approvals.job_for_it(db, jid)["job"].get("logo") or {})
        check("Check: when the laptop sent no icon (an app package like Claude, read by an older agent), the panel gets "
              "the app's own icon another laptop sent",
              jl.get("mime") == "image/png" and jl.get("b64") and "website" not in jl.get("from", ""), str(jl.get("from")))
        try:
            import base64 as b64m
            import types
            from iostore_agent import work as agent_work
            wk = agent_work.Work.__new__(agent_work.Work)
            asked = []
            wk.machine = {"m64:other": {"name": "Other"}}
            wk.x = types.SimpleNamespace(installed_icon=lambda k: asked.append(k) or (png((1, 2, 3), 256) if "pkg" in k or
                                                                                      k.startswith("store:") else None),
                                         website_logo=lambda urls: None)
            wk.icon_candidates = lambda: {"claude": ("Claude", "store:claude_pzs8sxrjxfjjc"),
                                          "postman": ("Postman", "u:s-1-12-1-1:postman")}
            lg = wk._check_logo({"installed_name": "Claude", "name": "Claude"}) or {}
            asked2 = list(asked)
            wk._check_logo({"installed_name": "Postman", "name": "Postman"})
            check("Agent: Check reads the icon of an app package (Claude) and of an app in a person's own profile, not "
                  "only programs for everyone",
                  lg.get("from") == "the app installed on this laptop" and b64m.b64decode(lg.get("b64", "")) and
                  asked2 == ["store:claude_pzs8sxrjxfjjc"] and asked[-1] == "u:s-1-12-1-1:postman", str(asked))
        except Exception as exc:  # noqa: BLE001
            check("Agent: Check reads the icon of an app package (Claude) and of an app in a person's own profile, not "
                  "only programs for everyone", False, f"{type(exc).__name__}: {exc}")
        # ------------------------------------------------------------ rc.34: the Microsoft Store's logo (pretend internet)
        asked: list = []
        found = {"Payload": {"SearchResults": [
            {"ProductId": "9P6K58THS811", "Title": f"St11 Claude {TAG}", "PublisherName": "Anthropic, PBC",
             "Images": [{"ImageType": "logo", "Url": "https://store-images.s-microsoft.com/image/apps.1.claude"}]},
            {"ProductId": "9NOTTHEAPP01", "Title": f"St11 Claude {TAG} Chat Helper", "PublisherName": "Someone Else",
             "Images": [{"ImageType": "logo", "Url": "https://store-images.s-microsoft.com/image/apps.2.other"}]},
            {"ProductId": "XPZOOM000001", "Title": f"St11 Zoom {TAG} - Meetings", "PublisherName":
             "Zoom Video Communications, Inc.", "Images": [{"ImageType": "logo", "Url":
                                                             "https://images-eds-ssl.xboxlive.com/image?url=z&format=source"}]},
            {"ProductId": "9SMALL000001", "Title": f"St11 Small {TAG}", "PublisherName": "Contoso Ltd",
             "Images": [{"ImageType": "logo", "Url": "https://store-images.s-microsoft.com/image/apps.3.small"}]},
            {"ProductId": "9BIG00000001", "Title": f"St11 Big {TAG}", "PublisherName": "Contoso",
             "Images": [{"ImageType": "logo", "Url": "https://store-images.s-microsoft.com/image/apps.4.big"}]},
            {"ProductId": "9EVIL0000001", "Title": f"St11 Evil {TAG}", "PublisherName": "Contoso",
             "Images": [{"ImageType": "logo", "Url": "https://evil.example.invalid/logo.png"}]}]}}

        def internet(url, limit, accept):
            asked.append(url)
            if url.startswith(storelogo.SEARCH_URL):
                return json.dumps(found).encode(), "application/json"
            if "apps.1.claude" in url:
                return png((217, 119, 87), 256), "image/png"
            if "apps.3.small" in url or "apps.4.big" in url:
                return png((10, 200, 120), 256), "image/png"
            if "xboxlive" in url and "w=256" in url and "format=png" in url:
                return png((45, 140, 255), 256), "image/png"
            raise OSError("no such picture")
        storelogo.forget()
        cl = storelogo.find(f"St11 Claude {TAG}", "Anthropic PBC", internet)
        zm = storelogo.find(f"St11 Zoom {TAG}", "Zoom Communications, Inc.", internet)
        no1 = storelogo.find(f"St11 Claude {TAG}", "OpenAI", internet)
        no2 = storelogo.find(f"St11 Evil {TAG}", "Contoso", internet)
        check("The Microsoft Store's logo: found by the app's name and publisher (Anthropic, PBC is Anthropic PBC; a "
              "subtitle after a dash is fine); another publisher or a similar name is never taken; only Microsoft's "
              "picture servers; a 256 x 256 copy is asked for first",
              cl.get("mime") == "image/png" and "Microsoft Store" in cl.get("from", "") and zm.get("data")
              and any("format=png" in u and "w=256" in u for u in asked) and not no1.get("data") and not no2.get("data")
              and not any("evil.example" in u for u in asked),
              f"{cl.get('from')} | {zm.get('none')} | {no1.get('none')} | {no2.get('none')}")
        tiny = store.save_icon(db, png((1, 1, 1)), "agent on a laptop")["sha256"]              # 64 x 64 own icon
        sharp = store.save_icon(db, png((2, 2, 2), 256), "self-test")["sha256"]                # 256 x 256 own icon

        def add2(name: str, publisher: str, icon: str, src) -> int:
            a = store.create_app(db, {"name": name, "publisher": publisher, "category": "Other", "source": "winget",
                                      "winget_id": "Contoso.St11L" + re.sub(r"\W", "", name)[-12:], "icon_sha256": icon,
                                      "icon_from": src, "needs_approval": False}, "self-test")
            made_apps.append(a["id"])
            return a["id"]
        b1 = add2(f"St11 Claude {TAG}", "Anthropic, PBC", "", None)
        b2 = add2(f"St11 Zoom {TAG}", "Zoom Communications, Inc.", mine, "it")
        b3 = add2(f"St11 Small {TAG}", "Contoso", tiny, "laptop")
        b4 = add2(f"St11 Big {TAG}", "Contoso", sharp, "laptop")
        storelogo.forget()
        got_logos = store.store_logos(db, [b1, b2, b3, b4], fetch=internet, wait=True)
        with db.conn() as c:
            now3 = {r["id"]: r["icon_from"] for r in c.execute(
                "SELECT id, icon_from FROM store_apps WHERE id IN (?,?,?,?)", (b1, b2, b3, b4))}
            logged3 = c.execute("SELECT COUNT(*) FROM events WHERE type='STORE_APP_ICON' AND summary LIKE ?",
                                (f"%{TAG}: its logo from the Microsoft Store%",)).fetchone()[0]
        check("Before anyone has it, an app with no icon gets its Microsoft Store logo (not its first letter); a small "
              "64 x 64 icon gives way to it; a file IT chose and a sharp own icon stay; the activity log says so",
              now3 == {b1: "store", b2: "it", b3: "store", b4: "laptop"} and logged3 == 2, f"{now3} {got_logos}")
        check("The laptops' small icon never replaces the Microsoft Store's logo", store.better_icons(db) == [] or
              all(n not in store.better_icons(db) for n in (f"St11 Claude {TAG}", f"St11 Small {TAG}")))
        jid2 = approvals.start_winget_check(db, "Anthropic.St11Claude", dev_id, "self-test")["job_id"]
        approvals.job_result(db, dev_row, jid2, {"ok": True, "message": "found", "details": {
            "found": True, "name": f"St11 Claude {TAG}", "publisher": "Anthropic, PBC"}})
        storelogo.forget()
        with mock.patch.object(storelogo, "_get", side_effect=internet):
            jl2 = (approvals.job_for_it(db, jid2)["job"].get("logo") or {})
            n_asked = len(asked)
            approvals.job_for_it(db, jid2)
        check("Check: an app that is on no laptop gets its Microsoft Store logo in the form (Claude), worked out once "
              "per check (the panel asks every 2 seconds)",
              "Microsoft Store" in jl2.get("from", "") and jl2.get("b64") and len(asked) == n_asked, str(jl2.get("from")))
        app_src = (Path(__file__).resolve().parent.parent / "iostore_server" / "app.py").read_text(encoding="utf-8")
        check("The Microsoft Store is asked by the real server only (after IT saves an app, and every 10 minutes), never "
              "by the demo or a test copy",
              "store_logos_here(self.db, self.cfg)" in app_src and app_src.count("store.store_logos_later(db, app[\"id\"])") == 2
              and '"TEST-COPY.txt"' in app_src)
        form = (Path(__file__).resolve().parent.parent / "panel-src" / "pages" / "StoreForm.tsx")
        ftxt2 = form.read_text(encoding="utf-8") if form.exists() else ""
        css = Path(__file__).resolve().parent.parent / "iostore_server" / "web" / "assets" / "app.css"
        ctxt = css.read_text(encoding="utf-8") if css.exists() else ""
        check("The panel: Check's own icon replaces any picture but a file IT chose; saving keeps 'not known' (no "
              "longer marks it IT's); long values (the winget ID, a website) wrap in Check's answer",
              not form.exists() or ('now.iconFrom !== "it" && now.iconFrom !== "laptop"' in ftxt2
                                    and 'icon_from: s.iconSha ? s.iconFrom : ""' in ftxt2 and "A picture from before" in ftxt2
                                    and ".fact>*{min-width:0;overflow-wrap:anywhere}" in ctxt))
        form = (Path(__file__).resolve().parent.parent / "panel-src" / "pages" / "StoreForm.tsx")
        ftxt = form.read_text(encoding="utf-8") if form.exists() else ""
        check("The panel's form says when the icon came from a website (and that its own icon replaces it), and sends "
              "where it came from", not form.exists() or ("icon_from: s.iconSha" in ftxt and "From the app&apos;s website"
                                                           in ftxt and 'iconFrom: "it"' in ftxt))
        work_src = (Path(args.agent_src) / "iostore_agent" / "work.py").read_text(encoding="utf-8")
        check("The agent offers an installed IO Store app's icon 90 seconds after the install (not up to 30 minutes)",
              "ICONS_AFTER_INSTALL_SECONDS = 90" in work_src and "ICONS_AFTER_INSTALL_SECONDS)" in work_src)

        # ------------------------------------------------------------ server: IT uninstalls every app on a laptop
        from iostore_server import otherapps, views
        fake_sid = "s-1-5-21-0-0-0-1001"
        rows = {"store": (f"store:st11tool{TAG.lower()}_abcdefghijklm", f"St11 Store Tool {TAG}", "store"),
                "user": (f"u:{fake_sid}:st11own{TAG.lower()}", f"St11 Own Tool {TAG}", "user"),
                "pkg": (f"u:{fake_sid}:pkg:st11pkg{TAG.lower()}_abcdefghijklm", f"St11 Package {TAG}", "user"),
                "kept": ("store:microsoft.desktopappinstaller_8wekyb3d8bbwe", "App Installer", "store")}
        with db.tx() as c:
            had_kept = c.execute("SELECT 1 FROM device_apps WHERE device_id=? AND app_key=?",
                                 (dev_id, rows["kept"][0])).fetchone() is not None
            for k, (key, name, scope) in rows.items():
                if k == "kept" and had_kept:
                    continue
                c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, install_date, scope, "
                          "source, first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (dev_id, key, name, "1.0", "Contoso", "", scope, "unknown", now_utc(), now_utc()))
        made_jobs: list[int] = []
        try:
            asked = {}
            for k in ("store", "user", "pkg"):
                r = otherapps.uninstall_by_it(db, dev_id, rows[k][0], "Self Test 11")
                made_jobs.append(r["job_id"])
                asked[k] = r.get("ok")
            with db.tx() as c:          # never run on the laptop: these apps are not real
                c.execute(f"UPDATE jobs SET status='cancelled' WHERE id IN ({','.join('?' * len(made_jobs))})", made_jobs)
            with db.conn() as c:
                pls = [json.loads(c.execute("SELECT payload FROM jobs WHERE id=?", (j,)).fetchone()[0]) for j in made_jobs]
            check("IT can uninstall a Microsoft Store app and apps in a person's own profile from the laptop's page "
                  "(before: only apps installed for everyone had the button)",
                  asked == {"store": True, "user": True, "pkg": True}
                  and [p_["entry_key"] for p_ in pls] == [rows["store"][0], rows["user"][0], rows["pkg"][0]]
                  and [p_["entry_scope"] for p_ in pls] == ["store", "user", "user"], str(asked))
            try:
                otherapps.uninstall_by_it(db, dev_id, rows["kept"][0], "Self Test 11")
                kept_err = None
            except otherapps.OtherAppsError as exc:
                kept_err = (exc.status, exc.message)
            check("What the IO Store, Intune or Windows needs stays (App Installer: winget), with the reason",
                  kept_err is not None and kept_err[0] == 409 and "winget" in kept_err[1], str(kept_err))
            try:
                otherapps.ask_uninstall(db, {"id": dev_id, "name": dev["name"]}, {"key": rows["store"][0]})
                person_err = None
            except otherapps.OtherAppsError as exc:
                person_err = exc.status
            check("People still uninstall only apps installed for everyone through the IO Store app (their own apps: "
                  "My apps)", person_err == 400, str(person_err))
            with db.tx() as c:
                c.execute("UPDATE jobs SET status='failed', finished_utc=?, result=? WHERE id=?",
                          (now_utc(), f"{rows['user'][1]}: it has no silent uninstaller", made_jobs[1]))
            listed = {r_["key"]: r_ for r_ in views.device_apps(db, dev_id, q=f"{TAG}")["rows"]}
            allk = {r_["key"]: r_ for r_ in views.device_apps(db, dev_id, q="App Installer")["rows"]}
            check("The panel's list says why an app stays, and why the last uninstall failed (on the app's row)",
                  (allk.get(rows["kept"][0]) or {}).get("kept", "").startswith("Kept:")
                  and (listed.get(rows["user"][0]) or {}).get("last", {}).get("ok") is False
                  and "no silent uninstaller" in (listed[rows["user"][0]]["last"]["result"] or "")
                  and listed[rows["store"][0]]["kept"] == "", str({k: (v.get("kept"), v.get("last")) for k, v in listed.items()})[:200])
        finally:
            with db.tx() as c:
                for k, (key, _n, _s) in rows.items():
                    if k == "kept" and had_kept:
                        continue
                    c.execute("DELETE FROM device_apps WHERE device_id=? AND app_key=?", (dev_id, key))
                if made_jobs:
                    c.execute(f"UPDATE jobs SET status='cancelled' WHERE id IN ({','.join('?' * len(made_jobs))}) "
                              "AND status IN ('queued','sent')", made_jobs)
        dtsx = dtxt
        uitxt = (Path(__file__).resolve().parent.parent / "panel-src" / "lib" / "ui.tsx")
        utxt = uitxt.read_text(encoding="utf-8") if uitxt.exists() else ""
        apptxt = (Path(__file__).resolve().parent.parent / "panel-src" / "shell" / "App.tsx")
        atxt = apptxt.read_text(encoding="utf-8") if apptxt.exists() else ""
        check("The panel's laptop page is in tabs: Overview, IO Store apps, Installed apps, Updates, Admin rights, Activity "
              "(before: one long page); a link can open a tab (?tab=), the arrow keys move between them",
              not dsrc.exists() or (all(x in dtsx for x in ('<Tabs label="Laptop" idBase="dev"', 'role="tabpanel"',
                                                             '"IO Store apps"', '"Installed apps"', '"Updates"', '"Admin rights"',
                                                             '"Activity"', '"?tab=" + key'))
                                    and 'role="tablist"' in utxt and 'e.key === "ArrowRight"' in utxt
                                    and "tab={route.params.tab}" in atxt))
        check("Installed apps: by kind (all, for everyone, Microsoft Store, own profile), searched, 20 at a time with "
              "Previous and Next; the activity shows 20 at a time", not dsrc.exists() or (
                  "const APPS_PAGE = 20;" in dtsx and '{ key: "store", label: "Microsoft Store" }' in dtsx
                  and "<Pager d={{ rows: pageRows" in dtsx and '"&limit=20" +' in dtsx))
        ui_t = utxt
        api_t = (Path(__file__).resolve().parent.parent / "panel-src" / "lib" / "api.ts")
        apit = api_t.read_text(encoding="utf-8") if api_t.exists() else ""
        give_t = (Path(__file__).resolve().parent.parent / "panel-src" / "lib" / "admintime.tsx")
        givet = give_t.read_text(encoding="utf-8") if give_t.exists() else ""
        check("A message from the panel (a refusal, a missing field) is shown inside the open dialog, not hidden under "
              "it (rc.32: Give admin time seemed to do nothing)", not api_t.exists() or (
                  "export function modalOpen(on: boolean)" in apit and "<ModalMessage />" in ui_t
                  and 'className={"toast inmodal show"' in ui_t and "t.show && !inModal()" in atxt))
        pcss = (Path(__file__).resolve().parent.parent / "iostore_server" / "web" / "assets" / "app.css").read_text(encoding="utf-8")
        check("Approvals: the shorter side (the list, or the picked request) stays in view, so no side is left empty",
              ".split>*{position:sticky;top:16px}" in pcss and ".toast.inmodal{" in pcss)
        navt = (Path(__file__).resolve().parent.parent / "panel-src" / "lib" / "nav.ts")
        nav_t = navt.read_text(encoding="utf-8") if navt.exists() else ""
        pers = (Path(__file__).resolve().parent.parent / "panel-src" / "pages" / "Person.tsx")
        pers_t = pers.read_text(encoding="utf-8") if pers.exists() else ""
        check("Back on the pages opened from another page (a laptop, an Intune-only laptop, a person, one laptop's "
              "activity): to the page you came from in the panel, or the page above when opened directly (rc.33)",
              not navt.exists() or ("export function goBack(fallback: string)" in nav_t and "window.history.back()" in nav_t
                                    and dtsx.count('<BackButton fallback="#/devices" />') == 2
                                    and '<BackButton fallback="#/users" />' in pers_t))
        check("Refresh stays in the top bar on smaller screens too (it was hidden with the 'Updated' time below 1320 "
              "pixels; now only its word goes below 1100)", ".topright .refreshbar>.updtime{display:none}" in pcss
              and ".topright .refreshbar>.small{display:none}" not in pcss and 'className="rlabel">Refresh' in atxt)
        check("Give admin time says before the click when the person signed in is you (nobody gives admin time to "
              "themselves, unless IT allows it for testing), and its button waits", not give_t.exists() or (
                  "const selfBlocked = !!(t && t.self && !d.self_until);" in givet and "|| selfBlocked}" in givet))
        app_src_py = (Path(__file__).resolve().parent.parent / "iostore_server" / "app.py").read_text(encoding="utf-8")
        check("The server tells the dialog which person is you, and until when testing allows it",
              'r["self"] = bool(me) and' in app_src_py and '"self_until": await run_in_threadpool(selfapproval.until, db)'
              in app_src_py)
        check("The panel shows Uninstall on every app's row (each kind says how the laptop does it), Try again after a "
              "failure", not dsrc.exists() or ("function uninstallQuestion(r: AppRow)" in dtsx and "mayUn ? <ActButton"
                                               in dtsx and 'r.scope === "machine" ? <ActButton' not in dtsx
                                               and '"Try again"' in dtsx and "failedText(r)" in dtsx))

        # ------------------------------------------------------------ agent: the choices, the metered connection, jobs
        from iostore_agent import laptopprefs as lp
        st: dict = {}
        g = lp.get(st)
        cur, ch = lp.change(st, {"auto_updates": False}, "Self Test")
        check("Agent: standard choices; a change is kept with who made it", g["auto_updates"] is True and ch == ["auto_updates"]
              and st["laptop_prefs"]["auto_updates"] is False and st["laptop_prefs"]["by"] == "Self Test")
        check("Agent: off holds automatic updates", lp.held(st) == "auto_off")
        lp.change(st, {"auto_updates": True}, "Self Test")
        lp.set_metered(st, True, "Fixed", now=1000.0)
        check("Agent: on a metered connection automatic updates wait; an answer older than 15 minutes is not used",
              lp.held(st, now=1100.0) == "metered" and lp.held(st, now=1000.0 + 16 * 60) == "" and
              lp.report(st, now=1100.0)["metered"] is True)
        jobs = {
            "auto": {"kind": "install", "payload": {"update": {"auto": True}}},
            "person": {"kind": "install", "payload": {"update": {"auto": False}}},
            "new": {"kind": "install", "payload": {}},
            "other_auto": {"kind": "other_update", "payload": {"auto": True, "by": "auto"}},
            "other_it": {"kind": "other_update", "payload": {"auto": False, "by": "it"}},
            "other_person": {"kind": "other_update", "payload": {"auto": False, "by": "person"}},
        }
        kinds = {k: lp.is_auto(j) for k, j in jobs.items()}
        check("Agent: held are automatic updates and those IT started; what the person pressed and new installs run",
              kinds == {"auto": True, "person": False, "new": False, "other_auto": True, "other_it": True,
                        "other_person": False}, str(kinds))
        try:
            from iostore_agent import work as agent_work
            w = agent_work.Work.__new__(agent_work.Work)

            class FakeAgent:
                def __init__(self):
                    import threading
                    self.state = {"laptop_prefs": {"auto_updates": False}}
                    self.state_lock = threading.RLock()
                    self.next = {}

                def _save_state(self):
                    pass
            w.agent = FakeAgent()
            answered = []
            w.answer = lambda path, result: answered.append((path, result)) or {}
            res = w.run_job({"id": 77, "kind": "install", "payload": {"name": "Contoso Tool", "update": {"auto": True}}})
            check("Agent: an automatic update arriving while they are off is answered at once, not run, with why",
                  res.get("ok") is False and (res.get("details") or {}).get("problem") == "auto_off"
                  and answered and answered[0][0] == "/api/agent/jobs/77/result", str(res)[:160])
        except Exception as exc:  # noqa: BLE001
            check("Agent: an automatic update arriving while they are off is answered at once, not run, with why",
                  False, f"{type(exc).__name__}: {exc}")
        # agent: how each kind of app is uninstalled
        try:
            import threading
            from iostore_agent import work as agent_work

            class Collector:
                def __init__(self):
                    self.store = [{"key": "store:contoso.tool_abcdefghijklm", "name": "Contoso Tool"}]
                    self.w = self

                def store_apps(self):
                    return list(self.store)

                def user(self):
                    return {"sid": signed["sid"]}

            class Ag:
                def __init__(self):
                    self.state = {"store_apps": [{"key": "store:contoso.tool_abcdefghijklm"}],
                                  "user_packages": {"s-1-5-21-9-9-9-1001": [{"key": "u:s-1-5-21-9-9-9-1001:pkg:contoso.pk_abcdefghijklm"}]}}
                    self.state_lock = threading.RLock()
                    self.next = {}
                    self.collector = Collector()

                def _save_state(self):
                    pass
            signed = {"sid": ""}
            calls = []

            class X:
                @staticmethod
                def remove_family(fam, sid=""):
                    calls.append(("family", fam, sid))
                    if fam.startswith("contoso.tool"):
                        w.agent.collector.store = []          # gone from Windows' list
                    return {"ok": True, "exit_code": 0, "message": "Uninstalled for everyone" if not sid else
                            "Uninstalled for this person", "output": ""}
            w = agent_work.Work.__new__(agent_work.Work)
            w.agent, w.x = Ag(), X()
            w._signed_in_sid = lambda: signed["sid"]
            persons = []
            w._as_person = lambda job, action, key="", silent=False: persons.append((action, key, silent)) or \
                {"ok": True, "exit_code": 0, "message": "Postman is uninstalled.", "steps": []}
            r_store = w._uninstall_entry("store:contoso.tool_abcdefghijklm", "Contoso Tool", {}, {"payload": {}})
            check("Agent: a Microsoft Store app is removed for everyone, as SYSTEM, and the list is read again at once",
                  r_store.get("ok") is True and calls[0] == ("family", "contoso.tool_abcdefghijklm", "")
                  and w.agent.state["store_apps"] == [] and w.agent.next.get("apps") == 0.0, str(r_store)[:160])
            sid = "s-1-5-21-9-9-9-1001"
            signed["sid"] = sid
            r_own = w._uninstall_entry(f"u:{sid}:postman", "Postman", {}, {"id": 9, "payload": {}})
            check("Agent: an app in the signed-in person's own profile is uninstalled by their IO Store app, as them, "
                  "silently (never as SYSTEM)", r_own.get("ok") is True and persons == [("remove_own", f"u:{sid}:postman", True)]
                  and len(calls) == 1, str(r_own)[:160])
            signed["sid"] = ""
            r_away = w._uninstall_entry(f"u:{sid}:postman", "Postman", {}, {"id": 10, "payload": {}})
            r_pkg = w._uninstall_entry(f"u:{sid}:pkg:contoso.pk_abcdefghijklm", "Contoso Pack", {}, {"id": 11, "payload": {}})
            check("Agent: the person is not signed in: their own app waits for them (the reason says so); an app package "
                  "is removed for them as SYSTEM (Windows removes it) and leaves their remembered list",
                  r_away.get("ok") is False and (r_away.get("details") or {}).get("problem") == "person_away"
                  and r_pkg.get("ok") is True and calls[-1] == ("family", "contoso.pk_abcdefghijklm", sid.upper())
                  and w.agent.state["user_packages"][sid] == [], f"{r_away.get('message')} | {r_pkg}"[:200])
            bad = w._uninstall_entry("x:something", "Thing", {}, {"payload": {}})
            check("Agent: anything else is refused", bad.get("ok") is False)
        except Exception as exc:  # noqa: BLE001
            import traceback
            check("Agent: how each kind of app is uninstalled", False, f"{type(exc).__name__}: {exc} | "
                  + traceback.format_exc().strip().splitlines()[-3][:200])
        wa = (Path(args.agent_src) / "iostore_agent" / "winact.py").read_text(encoding="utf-8")
        check("Agent: a Store app is removed for everyone and no longer added for new people; one person's only with "
              "-User (as SYSTEM)", "def remove_family(family: str, sid: str = \"\"" in wa and "Remove-AppxProvisionedPackage"
              in wa and "Remove-AppxPackage -Package $x.PackageFullName -User $u" in wa
              and "Remove-AppxPackage -Package $x.PackageFullName -AllUsers" in wa)

        api_src = (Path(args.agent_src) / "iostore_agent" / "appapi.py").read_text(encoding="utf-8")
        check("Agent: the IO Store app asks the settings, changes them, and reports the connection; with automatic "
              "updates off the Updates page gets Update buttons", all(x in api_src for x in (
                  '"settings": AppApi.op_settings', '"set_settings": AppApi.op_set_settings', '"net_cost": AppApi.op_net_cost',
                  'if rule == "auto" and mine_rules:', 'self.work.auto_held() == "auto_off"')))
        ag_src = (Path(args.agent_src) / "iostore_agent" / "agent.py").read_text(encoding="utf-8")
        check("Agent: the heartbeat carries the choices", 'data["prefs"] = laptopprefs.report(self.work.state)' in ag_src)

        # ------------------------------------------------------------ the IO Store app
        if args.app_src:
            from iostore_app import netcost, notices
            cases = {"cost|Unrestricted|False|False|False": (False, "Unrestricted"),
                     "cost|Fixed|False|False|False": (True, "Fixed"), "cost|Variable|False|False|True": (True, "Variable"),
                     "cost|Unrestricted|True|False|False": (True, "Unrestricted, roaming"),
                     "cost|Unknown|False|False|False": (None, "Unknown"), "none": (None, "no internet connection"),
                     "error|Unable to find type": (None, "error: Unable to find type"), "": (None, "no answer")}
            got = {k: netcost.parse(k) for k in cases}
            check("Metered connection: Windows' words are read (Fixed and Variable are paid by use; roaming too; "
                  "Unrestricted is not; anything else is not known)", got == cases,
                  str({k: v for k, v in got.items() if cases[k] != v})[:160])
            titles = {"Postman is installed": True, "Git is updated": True, "Postman is uninstalled": True,
                      "Git updates when you close it": True, "Postman could not be installed": False,
                      "IT said no to Zoom": False, "Admin time has ended": False, "Restart needed": False,
                      "Git closes at 17:30 to update": False, "IT approved Zoom": False}
            seen = {t: notices.is_app_done({"title": t}) for t in titles}
            check("Notifications for apps (Settings) cover installed, updated, uninstalled; problems, IT's answers, "
                  "admin time, restarts and IT's deadlines always show", seen == titles,
                  str({k: v for k, v in seen.items() if titles[k] != v}))
            tray = (Path(args.app_src) / "iostore_app" / "tray.py").read_text(encoding="utf-8")
            check("The small icon next to the clock leaves those out when they are off, and asks Windows about the "
                  "connection every 3 minutes", "quiet and notices.is_app_done(n)" in tray
                  and "METERED_SECONDS = 180" in tray and 'safe_ask("net_cost"' in tray)

            os.environ["LOCALAPPDATA"] = str(tmp)
            from iostore_app import window
            api = window.Api(mock.MagicMock())
            r = [api.set_pref("theme", "system"), api.set_pref("theme", "blue"), api.set_pref("notify_apps", False),
                 api.set_pref("notify_apps", "no"), api.set_pref("other", 1)]
            check("Your own choices: Dark, Light or Same as Windows; notifications for apps on or off; nothing else",
                  [x.get("ok") for x in r] == [True, False, True, False, False]
                  and r[2]["prefs"] == {"theme": "system", "notify_apps": False}, str([x.get("ok") for x in r]))
            shown = []
            with mock.patch.object(window, "safe_ask", lambda *a, **k: {"ok": True}), \
                    mock.patch("iostore_app.toast.run_helper", lambda action, data, py, **k: shown.append(data["title"]) or {"ok": True}):
                api._mine_ended("u:s-1:Postman", "Postman", {"ok": True})
                api._mine_ended("u:s-1:Zoom", "Zoom", {"ok": False, "error": "Its uninstaller asks for admin rights."})
                api.set_pref("notify_apps", True)
                api._mine_ended("u:s-1:Git", "Git", {"ok": True})
            check("An uninstall from your own profile ends with a Windows notification; with notifications for apps "
                  "off only a problem is shown", shown == ["Zoom could not be uninstalled", "Git is uninstalled"], str(shown))

            from iostore_app import personjob
            got_job, sent = [], []
            out_pj = personjob.run({"id": 21, "action": "remove_own", "key": "u:s-1-5-21-9-9-9-1001:postman",
                                    "winget_id": "", "silent": True},
                                   lambda op, d: sent.append(op) or {"ok": True}, mock.MagicMock())
            check("The IO Store app takes IT's uninstall of an app in its person's profile (it has no winget ID)",
                  sent and sent[0] == "person_job_start" and out_pj.get("id") == 21, str(sent))
            pj_src = (Path(args.app_src) / "iostore_app" / "personjob.py").read_text(encoding="utf-8")
            mine_src = (Path(args.app_src) / "iostore_app" / "mine.py").read_text(encoding="utf-8")
            check("It runs it silently for IT: an uninstaller that only has a window is not started (the person can "
                  "uninstall it themselves in My apps)", "uninstall(key, log, silent=True) if job.get(\"silent\")" in pj_src
                  and 'if silent and how == "window":' in mine_src and '"code": "no_silent"' in mine_src)

            js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
            html = (Path(args.app_src) / "iostore_app" / "ui" / "index.html").read_text(encoding="utf-8")
            check("No function is declared twice in the page script (a second dayText replaced the first, so the "
                  "app's page stopped after its top card)", top_functions(js) == [] and "function dayAtText(d)" in js,
                  str(top_functions(js)))
            check("The app's page draws About this app, How it installs, Details and Your requests after its top card",
                  all(x in js for x in ('"About this app"', '"How it installs"', '"Details"', '"Your requests for it"'))
                  and 'fact("In the IO Store since", dayText(a.added_utc))' in js)
            css_app = (Path(args.app_src) / "iostore_app" / "ui" / "app.css").read_text(encoding="utf-8")
            check("An app's page shows your 3 newest requests for it across the whole width under both columns, the rest "
                  "behind Show all (in its own scroll), so no side is left empty however often you asked (rc.31)",
                  "var REQS_SHOWN = 3;" in js and 'mine.slice(0, S.appReqAll ? mine.length : REQS_SHOWN)' in js
                  and '"Show all " + mine.length' in js and 'appBox.appendChild(h("div", { class: "card pad reqcard" }' in js
                  and ".apppage>.reqcard{margin-top:16px}" in css_app and ".reqcard .rows.mini.all{max-height:" in css_app)
            check("No empty side next to a long list (rc.32): in two columns the shorter one stays in view; Suggest an app "
                  "shows your 4 newest suggestions, the rest behind Show all; the store's rows of apps fill the width",
                  ".cols>*{position:sticky;top:0}" in css_app and "var SUGS_SHOWN = 4;" in js
                  and 'mine.slice(0, sugAll ? mine.length : SUGS_SHOWN)' in js
                  and ".grid.mini{grid-template-columns:repeat(auto-fit," in css_app
                  and ".nowstrip{display:grid;grid-template-columns:repeat(auto-fit," in css_app)
            check("The IO Store app: Refresh on Admin time, Suggest an app and Settings too (the other pages had one), "
                  "and Back on an app's page", "function refreshBtn(load)" in js and js.count("refreshBtn(function ()") == 3
                  and 'class: "btn quiet back"' in js)
            check("What IO Store collects is not shown to staff any more", "What IO Store collects" not in js
                  and "collectCard" not in js)
            check("Settings is in the menu (where the Dark and Light switch was); the page has App updates, "
                  "Notifications, Appearance (Same as Windows) and About and help",
                  'data-page="settings"' in html and 'id="darkBtn"' not in html and "PAGES.settings" in js
                  and all(x in js for x in ('"App updates"', '"Update apps automatically"', '"Wait on a metered connection"',
                                            '"Notifications"', '"Appearance"', '"Same as Windows"', '"About and help"',
                                            '(prefers-color-scheme: dark)')))
            check("The Updates page says when automatic updates are off or wait on a metered connection",
                  '"Automatic updates are off"' in js and '"On a metered connection"' in js)
            node = shutil.which("node") or ("/opt/node22/bin/node" if os.path.exists("/opt/node22/bin/node") else "")
            if node:
                import subprocess
                rr = subprocess.run([node, "--check", str(Path(args.app_src) / "iostore_app" / "ui" / "app.js")],
                                    capture_output=True, text=True, timeout=60)
                check("The page's script is valid JavaScript", rr.returncode == 0, (rr.stderr or "")[-120:])
    except Exception as exc:  # noqa: BLE001 - the result says where it stopped
        import traceback
        check("The self-test ran to its end", False, f"{type(exc).__name__}: {exc} | "
              + traceback.format_exc().strip().splitlines()[-3][:200])
    finally:
        with db.tx() as c:
            if dev_id is not None:
                c.execute("UPDATE devices SET prefs_json=? WHERE id=?", (prefs_before, dev_id))
            for a in made_apps:
                c.execute("UPDATE store_apps SET active=0, name=name || ' (self-test)' WHERE id=?", (a,))
            c.execute("DELETE FROM app_icons WHERE nkey LIKE ?", (f"st11 %{TAG.lower()}",))
        if rule_before is not None:
            try:
                otherupdates.save_rule(db, rule_before, "Self Test 11")
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 11 self-test, part A")


# =========================================================================== part B (Windows, this PC)
def laptop(args) -> int:
    cfg = load(args.data)
    db = Database(cfg)
    sys.path.insert(0, args.app_src)
    try:
        from iostore_app import netcost
        t0 = time.monotonic()
        value, kind = netcost.read()
        took = time.monotonic() - t0
        check("Windows says whether this PC's connection is metered (read as you, as the small icon does)",
              not kind.startswith("error") and kind != "no answer" and took < 30,
              f"{'metered' if value else 'not metered' if value is False else 'not known'} ({kind}), {took:.1f} s")
    except Exception as exc:  # noqa: BLE001
        import traceback
        check("The self-test ran to its end", False, f"{type(exc).__name__}: {exc} | "
              + traceback.format_exc().strip().splitlines()[-3][:200])
    return finish(db, "Step 11 self-test, part B")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake", "laptop"])
    p.add_argument("--base", default="")
    p.add_argument("--data", required=True)
    p.add_argument("--agent-src", required=True)
    p.add_argument("--app-src", default="")
    args = p.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
