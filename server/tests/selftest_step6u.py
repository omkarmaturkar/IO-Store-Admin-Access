"""Step 6u self-test: Check fills the IO Store form by itself (logo included), a longer description, and updates of
every app installed on the laptops (not only IO Store apps), without admin rights.

    python tests\\selftest_step6u.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6u.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A: the demo server with made-up laptops (a test laptop and two others), and the agent's and the IO Store
app's own code with a made-up winget and a made-up website on this PC. Nothing changes on this PC. Test apps,
laptops and accounts are taken out at the end.
Part B: this PC, for real: winget's details of Git (as Check reads them), the logo (the installed app's own icon,
or its website's picture), winget's list of every app with a newer version (for everyone, and in your own
profile), and the agent on this PC reports them to the server. Nothing is installed or updated by the test.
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

from iostore_server import agentapi, approvals, audit, enroll, otherupdates, security, store, updates  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"

# what "winget show" prints for Check (the agent's reader takes the indent away): a description over two lines,
# release notes with a line that looks like a field, tags, and the installer
SHOW = ("Found Self Test Editor [ST.Editor]\n"
        "Version: 3.4.1\n"
        "Publisher: Self Test Software\n"
        "Publisher Url: https://example.invalid/\n"
        "Author: Jane Doe\n"
        "Description:\n"
        "A small editor for code and notes.\n"
        "It opens big files fast.\n"
        "Homepage: https://editor.example.invalid/\n"
        "License: MIT\n"
        "Release Notes:\n"
        "## What's new\n"
        "* **Faster** search\n"
        "Version: this line belongs to the notes\n"
        "* Fixes the crash when printing\n"
        "Release Notes Url: https://editor.example.invalid/notes\n"
        "Tags:\n"
        "editor\n"
        "developer-tools\n"
        "code\n"
        "Installer:\n"
        "Installer Type: inno\n"
        "Installer Url: https://editor.example.invalid/setup.exe\n")

# "winget list --upgrade-available" with every app: an IO Store app, Edge (a part of Windows), a protected app, a
# shortened ID and an app whose installed version winget can't tell
ALL_LIST = ("Name                          Id                          Version       Available     Source\n"
            "----------------------------------------------------------------------------------------------\n"
            "Git                           Git.Git                     2.47.1        2.56.1.2      winget\n"
            "Self Test Tool                ST.StoreAppXXXXXX           1.0           2.0           winget\n"
            "Microsoft Edge                Microsoft.Edge              130.0         131.0         winget\n"
            "FortiClient VPN               Fortinet.FortiClientVPN     7.2.0         7.4.0         winget\n"
            "Visual Studio Code            Microsoft.VisualStudioCo\u2026   1.95.3        1.105.1       winget\n"
            "Python 3.12                   Python.Python.3.12          < 3.12.8      3.12.8        winget\n")
EXPORT = json.dumps({"Sources": [{"Packages": [{"PackageIdentifier": "Microsoft.VisualStudioCode", "Version": "1.95.3"},
                                               {"PackageIdentifier": "Git.Git", "Version": "2.47.1"}]}]})
PERSON_LIST = ("   -\r   \\\r"
               "Name           Id                     Version  Available  Source\r\n"
               "------------------------------------------------------------------\r\n"
               "Postman        Postman.Postman        11.20.0  11.71.4    winget\r\n"
               "Spotify Music  Spotify.Spot\u2026          1.2.40   1.2.52     winget\r\n")
PERSON_EXPORT = json.dumps({"Sources": [{"Packages": [{"PackageIdentifier": "Spotify.Spotify", "Version": "1.2.40"},
                                                      {"PackageIdentifier": "Postman.Postman", "Version": "11.20.0"}]}]})


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def q(db, sql, *a):
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def png(w: int, h: int) -> bytes:
    raw = b"".join(b"\x00" + b"\x10\x80\xf0\xff" * w for _ in range(h))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def ico(sizes) -> bytes:
    head = struct.pack("<HHH", 0, 1, len(sizes))
    return head + b"".join(struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, 10, 0) for s in sizes)


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import logos, wingettext
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client
    from iostore_agent.local import AgentFiles
    from iostore_agent.work import Work
    from iostore_app import personjob

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = "".join(secrets.choice("ABCDEF") for _ in range(6))   # letters only: never read as a version
    made_users, made_apps, devs = [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6u-"))
    keep_rules = otherupdates.get(db)
    try:
        # ------------------------------------------------------------ the database
        tables = db.tables()
        jobs_sql = db.table_sql("jobs")
        check("Database 16: what each laptop found for the apps that are not in the IO Store, each new version's way "
              "out, and a new kind of job (other_update); the jobs keep their details",
              max(MIGRATIONS) >= 16 and db.schema_version() == max(MIGRATIONS)
              and {"other_updates", "other_update_versions"} <= tables and "'other_update'" in jobs_sql
              and "details" in jobs_sql)

        # ------------------------------------------------------------ winget's words
        sh = wingettext.parse_show(SHOW)
        check("Check reads all of winget show: name, version, publisher, author, the whole description (its lines "
              "kept), the release notes (a line inside them that looks like a field stays in them), tags, website, "
              "license and installer",
              sh.get("name") == "Self Test Editor" and sh.get("version") == "3.4.1" and sh.get("author") == "Jane Doe"
              and sh.get("description") == "A small editor for code and notes.\nIt opens big files fast."
              and "Version: this line belongs to the notes" in sh.get("release_notes", "")
              and sh.get("release_notes_url") == "https://editor.example.invalid/notes"
              and sh.get("tags") == ["editor", "developer-tools", "code"] and sh.get("installer_type") == "inno"
              and sh.get("homepage") == "https://editor.example.invalid/" and sh.get("license") == "MIT"
              and wingettext.installer_in(SHOW) is True, json.dumps(sh)[:500])
        s32 = wingettext.signed32
        codes = {c: wingettext.upgrade_answer(s32(c)) for c in (0, 0x8A15002B, 0x8A15004F, 0x8A150101, 0x8A150068)}
        check("winget upgrade's answers in plain words: updated, no update it can install, already up to date, the app "
              "is open (passes by itself), pinned",
              codes[0] == (True, "Updated", "") and codes[0x8A15002B][0] is False and codes[0x8A15002B][2] == "not_applicable"
              and codes[0x8A15004F][0] is True and codes[0x8A150101][2] == "app_open" and codes[0x8A150068][2] == "pinned"
              and "app_open" in updates.PASSING, json.dumps(codes)[:400])
        known = wingettext.parse_export(EXPORT)
        check("winget export gives the whole ID of a row winget list shortened (only when one ID fits)",
              wingettext.full_id("Microsoft.VisualStudioCo\u2026", known) == "Microsoft.VisualStudioCode"
              and wingettext.full_id("Microsoft.\u2026", dict(known, **{"microsoft.edge": ("Microsoft.Edge", "1")})) == ""
              and wingettext.parse_export("not json") == {})
        cleaned = wingettext.clean_output(PERSON_LIST)
        pr = wingettext.parse_upgrades(cleaned)
        check("What the person's IO Store app sends is read like the agent's own winget output (spinner left out)",
              pr["table"] and [r["id"] for r in pr["rows"]] == ["Postman.Postman", "Spotify.Spot\u2026"], cleaned[:200])

        # ------------------------------------------------------------ the logo from the app's website
        big, small = png(180, 180), png(32, 32)
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>'
        check("A picture's type and size are read from its bytes (PNG, ICO with several sizes, SVG); anything else is "
              "not a picture",
              logos.kind_of(big) == "image/png" and logos.side_of(big, "image/png") == 180
              and logos.side_of(ico([16, 32, 0]), "image/x-icon") == 256 and logos.kind_of(svg) == "image/svg+xml"
              and logos.kind_of(b"<html>") == "")
        page = (b'<html><head><link rel="icon" href="/favicon-32.png" sizes="32x32">'
                b'<link rel="apple-touch-icon" href="/apple.png"><link rel="mask-icon" href="/mask.svg">'
                b'<link rel="icon" type="image/png" href="https://cdn.example.invalid/logo-192.png" sizes="192x192"></head></html>')
        links = logos.icon_links(page.decode(), "https://editor.example.invalid/start")
        check("The page's own pictures are found, the biggest first (a size given, apple-touch-icon 180, a plain icon); "
              "the mask icon is left out",
              [u for _s, u in links] == ["https://cdn.example.invalid/logo-192.png", "https://editor.example.invalid/apple.png",
                                         "https://editor.example.invalid/favicon-32.png"], json.dumps(links))
        site = {"https://editor.example.invalid/": (page, "https://editor.example.invalid/", "text/html"),
                "https://cdn.example.invalid/logo-192.png": (b"<html>not found</html>", "", "text/html"),
                "https://editor.example.invalid/apple.png": (big, "", "image/png"),
                "https://editor.example.invalid/favicon-32.png": (small, "", "image/png")}
        asked = []

        def get(url, limit):
            asked.append(url)
            return site.get(url)
        got = logos.from_website(["https://github.com/someone/editor", "https://editor.example.invalid/"], get)
        check("The logo comes from the website: a picture that is not one is skipped, a big one is taken; a code-hosting "
              "site (its own logo) is skipped",
              got is not None and got["data"] == big and got["from"].endswith("/apple.png")
              and not any("github.com" in u for u in asked), json.dumps([got and got["from"], asked]))
        site2 = {"https://tiny.example.invalid/": (b"<html></html>", "https://tiny.example.invalid/", "text/html"),
                 "https://tiny.example.invalid/favicon.ico": (ico([16]), "", "image/x-icon")}
        check("A picture smaller than 48 x 48 is not taken (it would be blurred); no picture at all: no logo",
              logos.from_website(["https://tiny.example.invalid/"], lambda u, n: site2.get(u)) is None
              and logos.from_website(["https://none.example.invalid/"], lambda u, n: None) is None)

        def resolver(ip):
            return lambda host, port, proto=0: [(2, 1, 6, "", (ip, port))]
        check("Only addresses on the internet are read: not this PC, not the office network, not file: or ftp:",
              logos.public_url("https://example.com/", resolver("93.184.215.14"))
              and not logos.public_url("https://x.example/", resolver("127.0.0.1"))
              and not logos.public_url("https://x.example/", resolver("10.1.2.3"))
              and not logos.public_url("https://x.example/", resolver("172.30.31.69"))
              and not logos.public_url("file:///C:/Windows/win.ini", resolver("93.184.215.14"))
              and not logos.public_url("ftp://example.com/", resolver("93.184.215.14")))

        # ------------------------------------------------------------ made-up laptops and IT accounts
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-9999-6-21-{n}", "account": f"AzureAD\\SelfTest6u{tag}",
              "upn": f"selftest6u-{tag.lower()}@example.invalid", "display_name": f"Self Test 6u {tag}"}
        other = {"sid": f"S-1-12-1-9999-6-22-{n}", "account": f"AzureAD\\SelfTest6uB{tag}",
                 "upn": f"selftest6ub-{tag.lower()}@example.invalid", "display_name": f"Self Test 6u B {tag}"}
        logins = {}
        for role in ("owner", "approver", "viewer"):
            name, pw = f"selftest6u-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made_users.append(security.create_user(db, name, f"Self Test 6u {role}", role, pw))
            logins[role] = PanelClient(base)
            logins[role].login(name, pw)
        owner, approver, viewer = logins["owner"], logins["approver"], logins["viewer"]

        def laptop(suffix, tester=False):
            key = Ed25519PrivateKey.generate()
            reg = agentapi.register(db, {
                "code": enroll.create(db, "self-test 6u", 1, 1, None, "self-test")["code"],
                "name": f"SELFTEST6U{suffix}-{tag}", "serial": f"ST6U{suffix}{tag}", "model": "Self Test",
                "os_version": "Windows 11 Pro 24H2", "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)},
                "127.0.0.1")
            did = int(reg["device_id"])
            devs.append(did)
            audit.selftest_begin(db, did, "Step 6u self-test", 30)
            if tester:
                with db.tx() as c:
                    c.execute("UPDATE devices SET store_tester=1 WHERE id=?", (did,))
            return did, Client(base, did, key)
        dT, cT = laptop("T", tester=True)
        dN, cN = laptop("N")
        dM, cM = laptop("M")

        def hb(cl, upd=None, user=None):
            body = {"agent_version": "test", "user": user or me, "health": {"problems": [], "defender": {"on": True}}}
            if upd is not None:
                body["updates"] = upd
            return cl.post("/api/agent/heartbeat", body)

        def jobs(cl):
            return cl.post("/api/agent/jobs", {}).get("jobs", [])

        def answer(cl, job, ok, message="", problem=""):
            return cl.post(f"/api/agent/jobs/{job['id']}/result", {"ok": ok, "message": message, "exit_code": 0 if ok else 1,
                                                                   "details": {"problem": problem} if problem else {}})

        def report(others, ok=True):
            return {"checked_utc": _utc(), "ok": ok, "message": "", "seconds": 3, "rows": [], "others": others}

        for cl in (cT, cN, cM):
            hb(cl)
        # an IO Store app that updates itself: winget lists it too, but IT said to leave it
        st, _, js = owner.call("POST", "/api/admin/store/apps", {"name": f"Store{tag} Tool", "category": "Utilities",
                                                                 "source": "winget", "winget_id": f"ST.StoreApp{tag}",
                                                                 "needs_approval": False, "update_rule": "self"})
        S = js.get("app", {})
        if S.get("id"):
            made_apps.append(S["id"])

        # ------------------------------------------------------------ the description: longer, with lines
        long_desc = ("A tool for the whole team.\r\n\r\n\r\n" + "It does many things. " * 60).strip()
        st_d, _, jd = owner.call("POST", "/api/admin/store/apps", {"name": f"Desc{tag} Tool", "category": "Utilities",
                                                                   "source": "winget", "winget_id": f"ST.Desc{tag}",
                                                                   "needs_approval": True, "description": long_desc})
        D = jd.get("app", {})
        if D.get("id"):
            made_apps.append(D["id"])
        st_l, _, jl = owner.call("POST", f"/api/admin/store/apps/{D.get('id')}",
                                 {"name": f"Desc{tag} Tool", "category": "Utilities", "source": "winget",
                                  "winget_id": f"ST.Desc{tag}", "description": "x" * (store.DESCRIPTION_MAX + 1)})
        st_c, _, _ = owner.call("POST", f"/api/admin/store/apps/{D.get('id')}",
                                {"name": f"Desc{tag} Tool", "category": "Utilities", "source": "winget",
                                 "winget_id": f"ST.Desc{tag}", "description": "Bad\x07bell"})
        check("The description can be long (up to 2,000 characters) with its lines kept (at most one empty line in a "
              "row); a longer one or control characters are refused with a message",
              st_d == 200 and store.DESCRIPTION_MAX == 2000 and D.get("description", "").startswith("A tool for the whole team.\n\nIt does")
              and len(D.get("description", "")) > 1000 and st_l == 400 and "2000" in str(jl.get("error")) and st_c == 400,
              f"{st_d} {st_l} {jl.get('error')}")

        # ------------------------------------------------------------ the laptops report every other app
        G, P, O = f"ST.Gitish{tag}", f"ST.Postish{tag}", f"ST.Spotish{tag}"
        others_n = [{"id": G, "name": "Gitish", "installed": "2.47.1", "available": "2.56.1.2", "sid": ""},
                    {"id": f"ST.StoreApp{tag}", "name": "Self Test Tool", "installed": "1.0", "available": "2.0", "sid": ""},
                    {"id": f"ST.Viewer{tag}", "name": "Viewer\u2026", "installed": "1.0", "available": "1.5", "sid": ""},
                    {"id": P, "name": "Postish", "installed": "11.20.0", "available": "11.71.4",
                     "sid": me["sid"].lower()},
                    {"id": O, "name": "Spotish", "installed": "1.2.40", "available": "1.2.52",
                     "sid": other["sid"].lower()},
                    {"id": "bad id!", "name": "x", "installed": "1", "available": "2", "sid": ""},
                    {"id": "No.Version", "name": "x", "installed": "1", "available": "", "sid": ""}]
        hb(cN, report(others_n))
        hb(cT, report([others_n[0]]))
        hb(cM, report([dict(others_n[0], installed="2.40.0")]))
        rows = {(r["winget_id"], r["user_sid"]): r for r in q(db, "SELECT * FROM other_updates WHERE device_id=?", dN)}
        check("The server keeps each laptop's other apps with a newer version (for everyone, and in a person's own "
              "profile); IO Store apps IT said to leave and wrong rows are left out; a shortened name loses its ...",
              set(rows) == {(G, ""), (f"ST.Viewer{tag}", ""), (P, me["sid"].lower()),
                            (O, other["sid"].lower())}
              and rows[(f"ST.Viewer{tag}", "")]["name"] == "Viewer", json.dumps(sorted(map(list, rows)))[:400])
        hb(cN, {"checked_utc": _utc(), "ok": True, "rows": [], "message": ""})
        hb(cN, report(others_n[:1], ok=False))
        check("A report without other apps (an older agent) or a check that did not work keeps what the server has",
              len(q(db, "SELECT * FROM other_updates WHERE device_id=?", dN)) == 4)
        st_s, _, ss = viewer.call("GET", "/api/admin/store")
        mine = {a["winget_id"]: a for a in (ss.get("others") or {}).get("apps", [])}
        g = mine.get(G, {})
        check("The panel's IO Store page lists the other apps with a newer version: the newest, how many laptops and "
              "which versions they have",
              st_s == 200 and g.get("version") == "2.56.1.2" and g.get("laptops") == 3
              and g.get("installed", {}).get("2.40.0") == 1 and f"ST.StoreApp{tag}" not in mine
              and ss["others"].get("rule") in ("person", "auto", "it"), json.dumps(g)[:300])
        st_dev, _, dv = viewer.call("GET", f"/api/admin/devices/{dN}")
        dr = {(r["winget_id"], r["sid"]) for r in (dv.get("other_updates") or {}).get("rows", [])}
        check("The laptop's page lists them too, with who they are installed for", st_dev == 200 and len(dr) == 4
              and (P, me["sid"].lower()) in dr)

        # ------------------------------------------------------------ the person clicks Update (standard rule)
        owner.call("POST", "/api/admin/other-updates/rule", {"rule": "person"})
        lap = cN.post("/api/agent/store", {}).get("other_updates", {})
        check("The laptop's IO Store list says IT's rule for other apps, the held apps, and each update found there",
              lap.get("rule") == "person" and G.lower() + "|" in lap.get("rows", {}) and isinstance(lap.get("hold"), list))
        r1 = cN.post("/api/agent/other-updates", {"winget_ids": [G, P, O,
                                                                 "Gone.App"], "user": me})
        started = {x["winget_id"]: x for x in r1.get("started", [])}
        refused = {x["winget_id"]: x for x in r1.get("refused", [])}
        jl = {j["payload"]["winget_id"]: j for j in jobs(cN)}
        check("The person updates other apps without approval: one for everyone and one in their own profile start at "
              "once; another person's app and an app with no newer version are refused with a reason",
              set(started) == {G, P} and set(refused) == {O, "Gone.App"}
              and jl.get(G, {}).get("kind") == "other_update"
              and jl[G]["payload"]["scope"] == "machine" and jl[G]["payload"]["to"] == "2.56.1.2"
              and jl.get(P, {}).get("payload", {}).get("scope") == "user"
              and jl[P]["payload"]["user_sid"] == me["sid"].lower(), json.dumps(r1)[:400])
        r1b = cN.post("/api/agent/other-updates", {"winget_ids": [G], "user": me})
        check("Pressing Update again while it runs makes no second job",
              (r1b.get("started") or [{}])[0].get("already") is True
              and len(q(db, "SELECT id FROM jobs WHERE device_id=? AND kind='other_update' AND status IN ('queued','sent')", dN)) == 2)
        answer(cN, jl[G], True, "Git: Updated")
        answer(cN, jl[P], False, "Postman: The app is open on the laptop. Close it and try again.", "app_open")
        left = {r["winget_id"] for r in q(db, "SELECT winget_id FROM other_updates WHERE device_id=?", dN)}
        ev = {r["type"] for r in q(db, "SELECT type FROM events WHERE device_id=? AND type LIKE 'STORE_OTHER%'", dN)}
        check("Updated: the laptop is up to date for that app; failed: it stays, and both are in the activity log",
              G not in left and P in left
              and {"STORE_OTHER_UPDATE_ASKED", "STORE_OTHER_UPDATED", "STORE_OTHER_UPDATE_FAILED"} <= ev, str(ev))

        # ------------------------------------------------------------ IT: hold, the laptop's page, every laptop
        st_h1, _, _ = approver.call("POST", "/api/admin/other-updates/hold", {"winget_id": G, "hold": True})
        st_h2, _, _ = owner.call("POST", "/api/admin/other-updates/hold", {"winget_id": G, "hold": True})
        r2 = cM.post("/api/agent/other-updates", {"winget_ids": [G], "user": me})
        st_e, _, je = owner.call("POST", "/api/admin/other-updates/everywhere", {"winget_id": G})
        held_pol = (hb(cM).get("policy", {}).get("updates") or {}).get("others", {})
        check("IT holds an app (Never update, IT owner only): people can't update it, IT can't push it, and the laptops "
              "are told",
              st_h1 == 403 and st_h2 == 200 and not r2.get("started") and "keeps" in (r2.get("refused") or [{}])[0].get("why", "")
              and st_e == 409 and G.lower() in held_pol.get("hold", []), json.dumps([r2, je])[:300])
        owner.call("POST", "/api/admin/other-updates/hold", {"winget_id": G, "hold": False})
        st_v, _, _ = viewer.call("POST", f"/api/admin/devices/{dN}/other-updates", {"all": True})
        st_a, _, ja = approver.call("POST", f"/api/admin/devices/{dN}/other-updates", {"all": True})
        st_e2, _, je2 = approver.call("POST", "/api/admin/other-updates/everywhere", {"winget_id": G})
        kinds = q(db, "SELECT device_id, json_extract(payload,'$.winget_id') AS w FROM jobs WHERE kind='other_update' "
                      "AND status='queued' AND device_id IN (?,?,?)", dN, dT, dM)
        check("IT updates a laptop's other apps (Update all) or one app on every laptop that has an older version "
              "(an IT viewer can't)",
              st_v == 403 and st_a == 200 and ja.get("jobs", 0) >= 2 and st_e2 == 200 and je2.get("laptops") == 2
              and {(dT, G), (dM, G)} <= {(k["device_id"], k["w"]) for k in kinds}, json.dumps([ja, je2]))
        with db.tx() as c:
            c.execute(f"UPDATE jobs SET status='cancelled' WHERE kind='other_update' AND status='queued' "
                      f"AND device_id IN ({dN},{dT},{dM})")

        # ------------------------------------------------------------ automatic: test laptops first
        st_r1, _, _ = approver.call("POST", "/api/admin/other-updates/rule", {"rule": "auto"})
        st_r2, _, _ = owner.call("POST", "/api/admin/other-updates/rule", {"rule": "often"})
        st_r3, _, _ = owner.call("POST", "/api/admin/other-updates/rule", {"rule": "auto"})
        with db.tx() as c:
            c.execute("UPDATE other_update_versions SET first_seen_utc=?, stopped_utc=NULL, released_utc=NULL WHERE wkey=?",
                      (_utc(), G.lower()))
        hb(cT)
        hb(cM)
        tj = [j for j in jobs(cT) if j["kind"] == "other_update"]
        mj = [j for j in jobs(cM) if j["kind"] == "other_update"]
        check("Automatic (IT owner only; a wrong rule is refused): the test laptop updates at once, the other laptops wait",
              st_r1 == 403 and st_r2 == 400 and st_r3 == 200 and [j["payload"]["winget_id"] for j in tj] == [G]
              and tj[0]["payload"]["auto"] is True and not mj, json.dumps(tj)[:300])
        answer(cT, tj[0], False, "Git: The installer failed.", "installer_failed")
        stopped = q(db, "SELECT stopped_utc, stopped_note FROM other_update_versions WHERE wkey=? AND version='2.56.1.2'",
                    G.lower())
        alert = q(db, "SELECT severity FROM events WHERE type='STORE_OTHER_UPDATE_STOPPED' ORDER BY seq DESC LIMIT 1")
        r3 = cM.post("/api/agent/other-updates", {"winget_ids": [G], "user": me})
        check("It fails on the test laptop: that version stops for the other laptops (people can't update it either) and "
              "IT gets an alert",
              stopped and stopped[0]["stopped_utc"] and alert and alert[0]["severity"] == "alert"
              and "IT stopped" in (r3.get("refused") or [{}])[0].get("why", ""), json.dumps(r3)[:300])
        st_g, _, _ = owner.call("POST", "/api/admin/other-updates/release", {"winget_id": G, "version": "2.56.1.2"})
        hb(cM)
        mj2 = [j for j in jobs(cM) if j["kind"] == "other_update"]
        check("IT gives it to everyone now: the other laptops update it at their next heartbeat",
              st_g == 200 and [j["payload"]["winget_id"] for j in mj2] == [G])
        owner.call("POST", "/api/admin/other-updates/rule", {"rule": "it"})
        from iostore_agent.client import ServerError
        try:
            r4 = cN.post("/api/agent/other-updates", {"winget_ids": [f"ST.Viewer{tag}"], "user": me})
            r4_status = 200
        except ServerError as exc:
            r4, r4_status = {"error": exc.message}, exc.status
        check("Only IT: people can't update other apps (the server refuses it, in words for the person)",
              r4_status == 403 and "IT updates these apps" in r4.get("error", ""), json.dumps(r4)[:200])
        owner.call("POST", "/api/admin/other-updates/rule", {"rule": "person"})

        # ------------------------------------------------------------ Check: the logo with the answer
        did_chk = dN
        with db.tx() as c:
            jid = approvals._new_job(c, did_chk, "winget_check", {"winget_id": "ST.Editor"}, "self-test")
        jobs(cN)
        logo = {"mime": "image/png", "b64": base64.b64encode(big).decode(), "from": "https://editor.example.invalid/apple.png"}
        cN.post(f"/api/agent/jobs/{jid}/result", {"ok": True, "message": "ST.Editor: found", "details": {"found": True,
                                                                                                    "name": "Self Test Editor"},
                                                  "logo": logo})
        st_j, _, jj = owner.call("GET", f"/api/admin/jobs/{jid}")
        det = q(db, "SELECT details FROM jobs WHERE id=?", jid)[0]["details"]
        with db.tx() as c:
            jid2 = approvals._new_job(c, did_chk, "winget_check", {"winget_id": "ST.Editor"}, "self-test")
        jobs(cN)
        cN.post(f"/api/agent/jobs/{jid2}/result", {"ok": True, "message": "found", "details": {"found": True},
                                                   "logo": {"mime": "image/png", "b64": base64.b64encode(b"<script>").decode()}})
        st_j2, _, jj2 = owner.call("GET", f"/api/admin/jobs/{jid2}")
        check("Check's answer brings the app's logo: the panel gets the picture, the job keeps only a note of it; "
              "something that is not a picture is dropped",
              st_j == 200 and (jj["job"].get("logo") or {}).get("b64") == logo["b64"]
              and json.loads(det).get("logo", {}).get("bytes") == len(big) and len(det) < 1000
              and st_j2 == 200 and jj2["job"].get("logo") is None)

        # ------------------------------------------------------------ the agent: Check fills in everything
        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
                self.state = {"policy": dict(hb(cN).get("policy", {}))}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = types.SimpleNamespace(w=types.SimpleNamespace())
                self.client = cN
                self.device = {}
                self.app = None
                self.health = {}

            def _save_state(self):
                pass

        icons_asked = []

        def check_winget(wid):
            d = wingettext.parse_show(SHOW)
            d.update({"found": True, "everyone": True, "person": False, "seconds": 4, "exit_code": 0,
                      "installed_name": "Self Test Ed\u2026", "installed_version": "3.0"})
            d["description"] = d["description"] + " More." * 900
            return d
        acts = types.SimpleNamespace(check_winget=check_winget, admin_remove=lambda sid: None,
                                     installed_icon=lambda key: icons_asked.append(key) or png(256, 256),
                                     website_logo=lambda urls: None)
        ag = Agent()
        w = Work(ag, actions=acts)
        w.set_machine_apps([{"key": "m64:editor", "name": "Self Test Editor", "version": "3.0", "scope": "machine"},
                            {"key": "m64:stool", "name": "Self Test Tool", "version": "1.0", "scope": "machine"},
                            {"key": "m64:git", "name": "Git", "version": "2.47.1", "scope": "machine",
                             "publisher": "The Git Development Community"},
                            {"key": "m64:forti", "name": "FortiClient VPN", "version": "7.2.0", "scope": "machine",
                             "publisher": "Fortinet Technologies Inc"}])
        res = w._winget_check({"id": 1, "payload": {"winget_id": "ST.Editor"}})
        dt = res.get("details", {})
        check("Check on the laptop answers with everything for the form: description, release notes, tags, website, "
              "the name Windows lists it by (made whole from the installed apps), and the installed app's own icon as the "
              "logo; the answer stays under the server's limit",
              res.get("ok") and dt.get("installed_name") == "Self Test Editor" and dt.get("tags") == ["editor", "developer-tools", "code"]
              and "Faster" in dt.get("release_notes", "") and dt.get("homepage") == "https://editor.example.invalid/"
              and icons_asked == ["m64:editor"] and (res.get("logo") or {}).get("mime") == "image/png"
              and res["logo"]["from"] == "the app installed on this laptop" and len(json.dumps(dt)) <= 7000,
              json.dumps({k: (v if not isinstance(v, str) else v[:40]) for k, v in dt.items()})[:500])
        acts.installed_icon = lambda key: None
        acts.website_logo = lambda urls: {"mime": "image/png", "data": big, "from": urls[0] + "apple.png", "side": 180}
        res2 = w._winget_check({"id": 2, "payload": {"winget_id": "ST.Editor"}})
        check("Not installed on that laptop (or no icon): the logo comes from the app's website",
              (res2.get("logo") or {}).get("from") == "https://editor.example.invalid/apple.png")
        with ag.state_lock:
            pass
        sent = []

        class Offline:
            def post(self, path, data):
                from iostore_agent.client import ServerError
                sent.append(path)
                raise ServerError(0, "network", "offline")
        ag.client = Offline()
        w.answer("/api/agent/jobs/5/result", res2)
        ag.client = cN
        check("An answer the server can't take now is kept for later, without the picture",
              ag.state.get("pending_answers") and "logo" not in ag.state["pending_answers"][-1]["data"])
        ag.state["pending_answers"] = []

        # ------------------------------------------------------------ the agent: every other app, for everyone
        calls = []
        store_cat = [{"id": 1, "name": "Self Test Tool", "winget_id": f"ST.StoreApp{tag}", "updates": "auto"}]

        def check_updates(list_ids, show_ids, everything=False):
            calls.append(everything)
            rows = wingettext.parse_upgrades(ALL_LIST.replace("XXXXXX", tag))["rows"]
            known_ = wingettext.parse_export(EXPORT)
            whole = []
            for r in rows:
                wid = wingettext.full_id(r["id"], known_) if r["cut"] else r["id"]
                if wid and not r["version"].startswith("<"):
                    whole.append({"id": wid, "name": r["name"], "installed": r["version"], "available": r["available"]})
            return {"ok": True, "found": {}, "newest": {}, "message": "", "all": whole}
        acts.check_updates = check_updates
        ag.state["policy"] = dict(ag.state["policy"], other_apps={"allowed": True, "protected": ["forticlient"]})
        w.set_catalog(store_cat)
        w.check_updates("test")
        for _ in range(50):
            if not w.upd["running"]:
                break
            time.sleep(0.1)
        rep = w.update_report() or {}
        ids = sorted(r["id"] for r in rep.get("others", []))
        check("The agent's daily check reads every app winget lists with a newer version and reports the other apps: "
              "not IO Store apps found installed here, not parts of Windows (Edge), not apps IT protects; a shortened ID "
              "made whole",
              calls == [True] and ids == ["Git.Git", "Microsoft.VisualStudioCode"]
              and all(r["sid"] == "" for r in rep["others"]), json.dumps(rep.get("others"))[:400])

        # ------------------------------------------------------------ the agent: the person's own apps
        api = AppApi(ag, w)
        callers = {"me": dict(me), "other": dict(other)}
        st_me = api.handle({"v": 1, "op": "status", "data": {}}, callers["me"])
        token = st_me.get("person_check")
        ok_in = api.handle({"v": 1, "op": "person_updates", "data": {"token": token, "exit_code": 0, "list": PERSON_LIST,
                                                                     "export": PERSON_EXPORT}}, callers["me"])
        st_me2 = api.handle({"v": 1, "op": "status", "data": {}}, callers["me"])
        st_other = api.handle({"v": 1, "op": "status", "data": {}}, callers["other"])
        rep2 = w.update_report() or {}
        mine_rows = sorted((r["id"], r["sid"]) for r in rep2.get("others", []) if r["sid"])
        check("After the agent's check, each person's IO Store app reads the apps in their own profile (as them), once; "
              "the agent keeps them per person (shortened IDs made whole) and reports them",
              bool(token) and ok_in.get("ok") and st_me2.get("person_check") is None and st_other.get("person_check") == token
              and mine_rows == [("Postman.Postman", me["sid"].lower()), ("Spotify.Spotify", me["sid"].lower())],
              json.dumps(mine_rows))
        bad = api.handle({"v": 1, "op": "person_updates", "data": {"token": "", "list": ""}}, callers["me"])
        check("An answer that is not for a check the agent asked for is refused", bad.get("ok") is False)

        # the IO Store app's Updates page: what each person sees
        api._other_rules = {"rule": "auto", "hold": ["microsoft.visualstudiocode"],
                            "rows": {"git.git|": {"version": "2.56.1.2", "when_utc": _utc(60 * 24), "stopped": False}}}
        seen_me = {a["id"]: a for a in api._others(me["sid"])["apps"]}
        seen_other = {a["id"] for a in api._others(other["sid"])["apps"]}
        api._other_rules = {"rule": "it", "hold": [], "rows": {}}
        seen_it = api._others(me["sid"])
        check("The Updates page shows the apps for everyone and your own (not another person's); a held app is not "
              "shown; with the automatic rule each says when it comes; with Only IT none is shown",
              set(seen_me) == {"Git.Git", "Postman.Postman", "Spotify.Spotify"} and seen_me["Postman.Postman"]["mine"] is True
              and seen_me["Git.Git"]["when_utc"] and seen_me["Git.Git"]["mine"] is False
              and seen_other == {"Git.Git"} and seen_it["apps"] == [], json.dumps(list(seen_me.values()))[:400])
        api._other_rules = {}

        # Update in the app: the server makes the jobs, the agent shows "Updating" until they come
        with db.tx() as c:
            c.execute("DELETE FROM other_updates WHERE device_id=?", (dN,))
            for wid, sid, iv, av in (("Git.Git", "", "2.47.1", "2.56.1.2"),
                                     ("Postman.Postman", me["sid"].lower(), "11.20.0", "11.71.4")):
                c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                          "available_version, found_utc) VALUES(?,?,?,?,?,?,?,?)", (dN, wid.lower(), wid, sid, wid, iv, av, _utc()))
        owner.call("POST", "/api/admin/other-updates/rule", {"rule": "person"})
        r_up = api.handle({"v": 1, "op": "update_other", "data": {"ids": ["Git.Git", "Postman.Postman"]}}, callers["me"])
        busy = w.busy_others()
        got_jobs = {j["payload"]["winget_id"]: j for j in jobs(cN) if j["kind"] == "other_update"}
        check("Update all in the IO Store app: the agent asks the server (no approval), and the page shows Updating at once",
              r_up.get("ok") and r_up.get("started") == 2 and set(got_jobs) == {"Git.Git", "Postman.Postman"}
              and w.other_key("Git.Git") in busy and w.other_key("Postman.Postman", me["sid"]) in busy, json.dumps(r_up))

        # the job: as SYSTEM for everyone, by the person's IO Store app for their own
        progress = []
        acts.upgrade_winget = lambda wid, on_progress=None: (on_progress("Downloading 5 MB of 10 MB"),
                                                              progress.append(dict(w.progress)),
                                                              {"ok": True, "exit_code": 0, "message": "Updated", "output": "Successfully installed",
                                                               "steps": [{"step": "Installing", "seconds": 3}]})[-1]
        res_m = w.run_job(got_jobs["Git.Git"])
        check("An app for everyone is updated by the agent (winget upgrade, as SYSTEM) with progress for the app; then "
              "it is no longer listed",
              res_m.get("ok") and progress and progress[0].get(w.other_key("Git.Git")) == "Downloading 5 MB of 10 MB"
              and "Git.Git" not in {r["id"] for r in w.other_rows()}
              and not q(db, "SELECT 1 FROM other_updates WHERE device_id=? AND wkey='git.git'", dN), json.dumps(res_m)[:300])
        box: dict = {}

        def person_app():
            for _ in range(100):
                pj = w.person_job_for(me["sid"])
                if pj:
                    box["job"] = pj
                    w.person_job_update(pj["id"], me["sid"], "running")
                    w.person_job_update(pj["id"], me["sid"], "progress", {"text": "Installing"})
                    box["progress"] = dict(w.progress)
                    w.person_job_update(pj["id"], me["sid"], "done", {"exit_code": 0, "output": "Successfully installed"})
                    return
                time.sleep(0.05)
        t = threading.Thread(target=person_app)
        t.start()
        res_u = w.run_job(got_jobs["Postman.Postman"])
        t.join(10)
        check("An app in the person's own profile is updated by their IO Store app, as them (winget upgrade --scope user)",
              res_u.get("ok") and box.get("job", {}).get("action") == "upgrade"
              and box.get("job", {}).get("winget_id") == "Postman.Postman"
              and box.get("progress", {}).get(w.other_key("Postman.Postman", me["sid"])) == "Installing"
              and personjob.command("winget.exe", box.get("job", {}))[1:3] == ["upgrade", "--id"]
              and "--scope" in personjob.command("winget.exe", box.get("job", {})), json.dumps([res_u, box.get("job")])[:400])

        # the IO Store app (tray) reads the person's own apps
        said = []

        class Proc:
            def __init__(self, cmd, stdout=None, **kw):
                self.pid = 1
                if cmd[1] == "list":
                    stdout.write(PERSON_LIST.encode("utf-8"))
                else:
                    Path(cmd[cmd.index("-o") + 1]).write_text(PERSON_EXPORT, encoding="utf-8")
                self.cmd = cmd

            def wait(self, timeout=None):
                return 0
        log_ = types.SimpleNamespace(info=lambda *a: None)
        personjob.list_upgrades("TOKEN", lambda op, data: said.append((op, data)) or {"ok": True}, log_, popen=Proc,
                                winget=lambda: "winget.exe")
        sent_ = said[0][1] if said else {}
        check("The IO Store app reads the person's own apps with winget list --upgrade-available --scope user, and winget "
              "export when an ID is shortened, then tells the agent",
              said and said[0][0] == "person_updates" and sent_.get("token") == "TOKEN" and "Postman.Postman" in sent_.get("list", "")
              and "Spotify.Spotify" in sent_.get("export", ""), json.dumps(sent_)[:300])
        said.clear()
        personjob.list_upgrades("T2", lambda op, data: said.append((op, data)) or {"ok": True}, log_, popen=Proc,
                                winget=lambda: None)
        check("No winget for the person: the agent is told", said and said[0][1].get("no_winget") is True)

        # ------------------------------------------------------------ the pages
        js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
        css = (Path(args.app_src) / "iostore_app" / "ui" / "app.css").read_text(encoding="utf-8")
        win = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
        tray = (Path(args.app_src) / "iostore_app" / "tray.py").read_text(encoding="utf-8")
        pjs = panelsrc.source()      # the panel's React source (src/server/panel-src)
        check("The IO Store app: the Updates page has Other apps on this laptop with Update and Update all, the count "
              "beside Updates includes them, the small icon next to the clock reads the person's own apps",
              all(x in js for x in ("Other apps on this laptop", 'call("update_other"', "othersList().length", "askOther(free)",
                                    "Only for you", "Your apps are up to date"))
              and 'safe_ask("update_other"' in win and "personjob.list_upgrades" in tray and "person_check" in tray
              and "-webkit-line-clamp:3" in css)
        check("The panel: Check fills the form in by itself (logo, version, description, What's new, category, How "
              "Windows lists it) with a button to replace every field; the description is a large box with a counter",
              all(x in pjs for x in ("fillFromCheck(job.details, job.logo, false)", "Use winget's details for every field",
                                     "Filled in from winget: ", 'className="in taller" rows={6}', "DESC_MAX = 2000",
                                     "guessCategory(dt)", "notesText(dt.release_notes", "uploadIcon(new Blob(")))
        check("The panel: other apps on the IO Store page (Update on every laptop, Never update, Add to the IO Store), on "
              "the laptop's page (Update, Update all) and their rule in Settings, App updates",
              all(x in pjs for x in ("Other apps with a newer version", "/api/admin/other-updates/everywhere",
                                     "/api/admin/other-updates/hold", "Updates of other apps", "/other-updates\", { all: true }",
                                     "/api/admin/other-updates/rule", "Other apps (not in the IO Store)")))
        check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js, css, win, tray, pjs)))
    finally:
        with db.tx() as c:
            for did in devs:
                c.execute("UPDATE requests SET status='cancelled' WHERE device_id=? AND status IN ('waiting','approved')", (did,))
                c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=?", (did,))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), did))
                c.execute("DELETE FROM other_updates WHERE device_id=?", (did,))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        db.set_setting(otherupdates.KEY, json.dumps(keep_rules, sort_keys=True), "self-test")
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6u self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import logos, winact, winsys, wingettext
    from iostore_agent.local import AgentFiles
    from iostore_app import appicons, personjob, pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    exe = winact.find_winget()
    check("winget is on this PC", bool(exe), exe or "not found")
    if exe:
        t0 = time.monotonic()
        r = winact.check_winget("Git.Git")
        check("Check reads all of winget's details of Git: version, publisher, description, website, tags, installer",
              r.get("found") is True and r.get("version") and r.get("publisher") and r.get("description")
              and r.get("homepage") and r.get("installer_type"),
              f"{r.get('name')} {r.get('version')} by {r.get('publisher')}; {len(r.get('description') or '')} characters of "
              f"description, {len(r.get('release_notes') or '')} of release notes, tags {r.get('tags')}, "
              f"{int(time.monotonic() - t0)} s")
        if r.get("installed_name"):
            check("Git is installed on this PC: Check gives the name Windows lists it by, and its version",
                  bool(r.get("installed_version")), f"{r['installed_name']} {r.get('installed_version')}")
        machine = {a["key"]: a for a in winsys.machine_apps()}
        name = (r.get("installed_name") or "Git").lower()
        keys = [k for k, a in machine.items() if str(a.get("name") or "").lower() == name]
        pic = None
        for k in keys[:3]:
            ref = appicons.source_for(k, "")
            pic = appicons.extract_png(ref[0], ref[1], 256) if ref else None
            if pic:
                break
        if keys:
            check("The logo: the installed app's own icon is read (as Windows shows it in Settings, Apps)",
                  bool(pic) and logos.kind_of(pic) == "image/png",
                  f"{len(pic)} bytes, {logos.side_of(pic, 'image/png')} px" if pic else f"no icon for {keys[0]}")
        site = logos.from_website([u for u in (r.get("homepage"), r.get("publisher_url")) if u])
        check("The logo from the app's website (only to see it works here; Check uses the installed app's icon first)",
              True, f"{site['from']}, {site['mime']}, {len(site['data'])} bytes" if site
              else "the website gave no picture of 48 x 48 or bigger, or this PC can't reach it (IT can pick a picture)")
        t1 = time.monotonic()
        u = winact.check_updates([], [], everything=True)
        rows = u.get("all") or []
        check("winget's list of EVERY app with a newer version on this PC (installed for everyone) is read",
              u.get("ok") is True and isinstance(u.get("all"), list),
              f"{len(rows)} app(s) in {int(time.monotonic() - t1)} s"
              + (": " + ", ".join(f"{x['name']} {x['installed']} -> {x['available']}" for x in rows[:6]) if rows else ""))
    said = []
    log_ = types.SimpleNamespace(info=lambda *a: None)
    personjob.list_upgrades("B", lambda op, data: said.append(data) or {"ok": True}, log_)
    got = wingettext.parse_upgrades(wingettext.clean_output((said or [{}])[0].get("list") or ""))
    check("The apps in your own profile with a newer version are read as you (what the IO Store app does)",
          bool(said) and (got["table"] or got["none"] or said[0].get("exit_code") == 0),
          f"{len(got['rows'])} app(s)" + (": " + ", ".join(f"{x['id']} -> {x['available']}" for x in got["rows"][:5])
                                         if got["rows"] else ""))

    # the agent on this PC, end to end: Check now, then the server has every other app it found
    files = AgentFiles(args.agent_data)
    did = (files.config() or {}).get("device_id")
    before = time.strftime(ISO, time.gmtime())

    def ask(op, data=None, timeout=30):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
    s1 = ask("store", {"fresh": True}, 60)
    check("The agent on this PC answers the IO Store app with the other apps too", s1.get("ok") is True and "others" in s1,
          s1.get("error") or f"rule: {(s1.get('others') or {}).get('rule')}")
    rr = ask("check_updates")
    for _ in range(12):
        if not rr.get("ok") or rr.get("started") or (rr.get("updates") or {}).get("running"):
            break
        time.sleep(15)
        rr = ask("check_updates")
    st = rr.get("updates") or {}
    for _ in range(150):
        if rr.get("ok") and not st.get("running") and st.get("checked_utc", "") >= before:
            break
        time.sleep(3)
        st = (ask("store", {"fresh": True}, 60).get("updates") or {})
    seen = None
    for _ in range(90):        # up to 3 minutes: the server may be busy a moment (the agent sends it when it answers)
        row = q(db, "SELECT updates_checked_utc FROM devices WHERE id=?", did) if did else []
        if row and (row[0]["updates_checked_utc"] or "") >= before:
            seen = row[0]
            break
        time.sleep(2)
    found = q(db, "SELECT name, installed_version, available_version, user_sid FROM other_updates WHERE device_id=?",
              did) if did else []
    check("The agent on this PC checked every app and the server got the list",
          seen is not None, (f"{len(found)} other app(s) with a newer version"
                             + (": " + ", ".join(f"{f['name']} {f['installed_version']} -> {f['available_version']}"
                                                 + (" (only for you)" if f["user_sid"] else "") for f in found[:8])
                                if found else "")) if seen else "not reported in time")
    return finish(db, "Step 6u self-test B")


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
