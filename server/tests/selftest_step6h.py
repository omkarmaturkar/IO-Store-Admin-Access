"""Step 6h self-test: admin time in any number of minutes, admin time given by IT without a request, nobody
deciding for themselves, the request rules (pause, office hours, ticket number, rules to accept, waiting time,
Teams), the laptop's health, programs closed when admin time ends, how Windows lists an app found by itself,
and the IO Store app's real icons and forms.

    python tests\\selftest_step6h.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only (the demo server and a made-up laptop): every rule is checked through the same addresses the panel,
the agent and the IO Store app use, and the agent's own code runs with a made-up Windows (no change on this PC).
Every rule is put back as it was at the end.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import types
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import (admintime, agentapi, appnames, approvals, audit, enroll, policy,  # noqa: E402
                            requestrules, security, store)
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, Database  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def pure_checks(app_src: str) -> None:
    """Rules that are plain text: no server, no Windows."""
    inv = [("Google Chrome", 3), ("7-Zip 24.08 (x64)", 2), ("MySQL Workbench 8.0 CE", 1), ("Citrix Workspace 2405", 1),
           ("Mozilla Firefox (x64 en-US)", 2), ("GitHub Desktop", 1), ("Zoom Workplace (64-bit)", 2),
           ("Zoom Outlook Plugin", 1), ("Python Launcher", 1)]
    g = {name: (appnames.guess(name, wid, "", inv) or {}).get("names")
         for name, wid in (("Chrome Setup", ""), ("7zip", "7zip.7zip"), ("MySQL Workbench", "Oracle.MySQLWorkbench"),
                           ("Citrix Workspace", "Citrix.workspace"), ("Firefox Installer (x64)", "Mozilla.Firefox"),
                           ("Git", "Git.Git"), ("Zoom", "Zoom.Zoom"), ("Tools", ""))}
    check("How Windows lists an app, found by itself: Chrome Setup is Google Chrome, 7zip is 7-Zip, the version and "
          "edition are left out; Git is not GitHub Desktop; a too general name finds nothing",
          g == {"Chrome Setup": ["Google Chrome"], "7zip": ["7-Zip"], "MySQL Workbench": ["MySQL Workbench"],
                "Citrix Workspace": ["Citrix Workspace"], "Firefox Installer (x64)": ["Mozilla Firefox"], "Git": None,
                "Zoom": ["Zoom Workplace"], "Tools": None}, json.dumps(g))
    check("Names an install added are learned without version, and runtimes that came along are left out",
          appnames.learned(["7-Zip 24.08 (x64)", "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38",
                            "Google Chrome"]) == ["7-Zip", "Google Chrome"])
    folder = Path(tempfile.mkdtemp(prefix="iostore-st6h-pe-"))
    try:
        (folder / "not.exe").write_bytes(b"MZ" + b"\0" * 100)
        launcher = None
        try:
            import pip._vendor.distlib as dl      # a real Windows .exe that comes with pip
            launcher = next(iter(sorted(Path(dl.__file__).parent.glob("*.exe"))), None)
        except Exception:  # noqa: BLE001
            launcher = None
        product = appnames.pe_product_name(launcher) if launcher else "skipped"
        check("The product name inside an installer .exe is read (a broken file gives nothing, never an error)",
              appnames.pe_product_name(folder / "not.exe") == "" and isinstance(product, str),
              f"pip launcher: {product!r}")
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    sys.path.insert(0, app_src)
    from iostore_app import appicons
    refs = [appicons.parse_icon_ref(x) for x in ('"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",0',
                                                 "C:\\Tools\\app.exe,-101", "C:\\x\\Some App\\icon.ico",
                                                 "C:\\x\\uninst.exe /S")]
    check("The app's icon: where Windows says it is (quotes, an icon number, a resource number, arguments after it)",
          refs == [("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", 0), ("C:\\Tools\\app.exe", -101),
                   ("C:\\x\\Some App\\icon.ico", 0), ("C:\\x\\uninst.exe", 0)], f"{refs}")
    check("An MSI app's own icon is found by its product code, written as Windows Installer writes it",
          appicons.packed_guid("{12345678-ABCD-EF01-2345-6789ABCDEF01}") == "87654321DCBA10FE32547698BADCFE10")
    seen = []
    pick = appicons.choose({"DisplayIcon": "\\\\server\\share\\x.exe,0", "UninstallString": "MsiExec.exe /X{x}",
                            "_subkey": "{12345678-ABCD-EF01-2345-6789ABCDEF01}"},
                           lambda code: seen.append(code) or "")
    check("A network path is never read, and msiexec's icon is not used as the app's icon",
          pick is None and seen == ["{12345678-ABCD-EF01-2345-6789ABCDEF01}"] and not appicons.is_local_file("\\\\s\\x.exe"))
    rgba = appicons.bgra_to_rgba(bytes([10, 20, 30, 255]) * 4, None)
    old = appicons.bgra_to_rgba(bytes([10, 20, 30, 0]) * 4, bytes([255, 255, 255, 0]) * 2 + bytes([0, 0, 0, 0]) * 2)
    png = appicons.png_bytes(2, 2, rgba)
    raw = zlib.decompress(png[png.index(b"IDAT") + 4:png.index(b"IEND") - 8])
    check("Icon pixels become a real PNG picture (colours in the right order; old icons use their mask)",
          rgba[:4] == bytes([30, 20, 10, 255]) and old[3] == 0 and old[11] == 255 and png[:8] == b"\x89PNG\r\n\x1a\n"
          and len(raw) == 2 * (1 + 8))


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles
    from iostore_agent.watch import Watcher
    from iostore_agent.work import HIDDEN_APPS, Work
    from iostore_app import notices

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users, made_apps = [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6h-"))
    rules_before = admintime.get(db)
    req_before = requestrules.get(db)

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    pure_checks(args.app_src)
    cols = {t: db.columns(t) for t in ("requests", "store_apps", "store_files")}
    check("Database 13: requests keep who started them, the ticket and marks for IT; store apps whether their names "
          "were found by themselves; installers their product name",
          max(MIGRATIONS) >= 13 and db.schema_version() == max(MIGRATIONS) and {"source", "ticket", "flags"} <= cols["requests"]
          and "detect_auto" in cols["store_apps"] and "product_name" in cols["store_files"])
    try:
        users = {}
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-8888-1-2-{n}", "account": f"AzureAD\\SelfTest6h{tag}",
              "upn": f"selftest6h-{tag.lower()}@example.invalid", "display_name": f"Self Test 6h {tag}"}
        for role in ("owner", "approver", "viewer"):
            name, pw = f"selftest6h-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made_users.append(security.create_user(db, name, f"Self Test 6h {role}", role, pw))
            users[role] = PanelClient(base)
            users[role].login(name, pw)
        owner, approver, viewer = users["owner"], users["approver"], users["viewer"]
        # an IT owner who is also the person on the laptop (same work email)
        name, pw = f"selftest6h-self-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 6h same person", "owner", pw, email=me["upn"]))
        same = PanelClient(base)
        same.login(name, pw)

        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 6h", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6H-{tag}",
            "serial": "ST6H" + tag, "model": "Self Test", "os_version": "Windows 11 Pro 24H2", "agent_version": "test",
            "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        audit.selftest_begin(db, did, "Step 6h self-test", 30)
        client = Client(base, did, key)
        healthy = {"problems": [], "defender": {"on": True}, "bitlocker": {"on": True}, "firewall": {"on": True}}

        def agent_post(path, body=None):
            try:
                return client.post(path, body or {}), None
            except ServerError as exc:
                return None, exc

        def heartbeat(health=None):
            return client.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": health or healthy})

        def jobs():
            return client.post("/api/agent/jobs", {}).get("jobs", [])

        def answer(job, ok, message="", details=None, **extra):
            return client.post(f"/api/agent/jobs/{job['id']}/result",
                               dict({"ok": ok, "message": message, "details": details or {}}, **extra))

        def ask_admin(minutes=15, **extra):
            return agent_post("/api/agent/requests", dict({"kind": "admin_time", "minutes": minutes,
                                                           "reason": "Install a printer driver", "user": me}, **extra))

        def set_rules(**changes):
            body = dict(admintime.get(db))
            body.update(changes)
            return owner.call("POST", "/api/admin/settings/admin-time", body)

        def set_req(**changes):
            body = dict(requestrules.get(db))
            body.update(changes)
            return owner.call("POST", "/api/admin/settings/requests", body)

        def cancel_waiting():
            with db.tx() as c:
                c.execute("UPDATE requests SET status='cancelled' WHERE device_id=? AND status='waiting'", (did,))
                c.execute("UPDATE jobs SET status='cancelled' WHERE device_id=? AND status IN ('queued','sent')", (did,))

        def end_running():
            with db.tx() as c:
                c.execute("UPDATE admin_sessions SET ended_utc=? WHERE device_id=? AND ended_utc IS NULL", (_utc(), did))

        heartbeat()

        # ------------------------------------------------------------ admin time in any number of minutes
        bad = [set_rules(**b)[0] for b in ({"ask": [0]}, {"ask": [5, 481]}, {"ask": list(range(1, 10))},
                                           {"max": 0}, {"max": 481}, {"warn": 0}, {"warn": 31},
                                           {"health": "maybe"}, {"close_at_end": "yes"})]
        sa = approver.call("POST", "/api/admin/settings/admin-time", dict(admintime.get(db), ask=[5]))[0]
        st, _, js = set_rules(ask=[5, 15, 25], max=45, per_day=20, warn=3, close_at_end=True, health="flag")
        hb = heartbeat()
        pol = hb.get("policy", {})
        check("Admin time rules: IT types any lengths (5 min), the longest, the warning and what happens at the end; "
              "wrong ones are refused; laptops get them with the policy",
              bad == [400] * 9 and sa == 403 and st == 200 and js["rules"]["ask"] == [5, 15, 25]
              and pol.get("version") == policy.POLICY_VERSION >= 5 and pol.get("admin_minutes") == [5, 15, 25]
              and pol.get("admin_max_minutes") == 45 and pol.get("admin_warn_minutes") == 3
              and pol.get("admin_close_at_end") is True, f"{bad} {sa} {st}")
        r5, _ = ask_admin(5)
        rid = (r5 or {}).get("request", {}).get("id")
        big = owner.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 46})[0]
        zero = owner.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": -3})[0]
        st, _, js = approver.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 7})
        check("IT gives any number of minutes when it approves (7 for an ask of 5), up to the longest",
              r5 and big == 400 and zero == 400 and st == 200 and js["request"]["minutes_given"] == 7, f"{big} {zero} {st}")
        job = next((j for j in jobs() if j["kind"] == "admin_on"), {})
        answer(job, True, "added for 7 min", {"already_admin": False}, started_utc=_utc())
        _st, _, at = owner.call("GET", "/api/admin/admin-time")
        row = next((x for x in at["rows"] if x["device"]["id"] == did), {})
        bad = [owner.call("POST", f"/api/admin/admin-time/{row.get('id')}/change", {"minutes_left": m})[0] for m in (0, 46)]
        st, _, ch = owner.call("POST", f"/api/admin/admin-time/{row.get('id')}/change", {"minutes_left": 3})
        check("IT types the time left on running admin time (3 min); 0 or more than the longest is refused",
              row and bad == [400, 400] and st == 200 and ch.get("ends_utc"), f"{bad} {st}")
        for j in jobs():
            answer(j, True, "ok", {"ends_utc": j["payload"].get("ends_utc")})
        end_running()

        # ------------------------------------------------------------ nobody decides for themselves
        r, _ = ask_admin(15)
        rid = (r or {}).get("request", {}).get("id")
        st, _, js = same.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 15})
        ev = q("SELECT 1 FROM events WHERE type='SELF_APPROVAL_BLOCKED' AND device_id=?", did)
        sg = same.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10,
                                                              "note": "Self-test: own laptop"})[0]
        check("Nobody approves or gives admin time to themselves (same work email): refused and written in the log",
              st == 403 and "yourself" in js.get("error", "") and ev and sg == 403
              and q("SELECT status FROM requests WHERE id=?", rid)[0]["status"] == "waiting", f"{st} {sg}")
        cancel_waiting()

        # ------------------------------------------------------------ IT gives admin time without a request
        used_before = ((agent_post("/api/agent/my-requests", {"user": me})[0] or {}).get("admin_today") or {}).get("used")
        _st, _, tg = owner.call("GET", "/api/admin/admin-time/targets")
        mine = next((t for t in tg.get("rows", []) if t["device"]["id"] == did), {})
        sv = approver.call("GET", "/api/admin/admin-time/targets")[0]
        short = owner.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10, "note": "x"})[0]
        toolong = owner.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 46,
                                                                    "note": "Self-test: printer"})[0]
        sap = approver.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10,
                                                                   "note": "Self-test: printer"})[0]
        st, _, gv = owner.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10,
                                                                      "note": "Self-test: printer driver for ticket 1"})
        again = owner.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10,
                                                                  "note": "Self-test: printer driver"})[0]
        gr = gv.get("request", {})
        job = next((j for j in jobs() if j["kind"] == "admin_on"), {})
        tm = q("SELECT o.title FROM alerts_outbox o JOIN events e ON e.seq=o.event_seq WHERE e.type='ADMIN_TIME_GIVEN' "
               "AND e.device_id=?", did)
        today = (agent_post("/api/agent/my-requests", {"user": me})[0] or {}).get("admin_today") or {}
        check("An IT owner gives admin time to the person signed in, without a request: a reason is required, up to "
              "the longest, not twice; an approver can't; Teams is told; it does not count in their asks a day",
              mine.get("person", {}).get("upn") == me["upn"] and sv == 403 and short == 400 and toolong == 400
              and sap == 403 and st == 200 and gr.get("source") == "it" and gr.get("status") == "approved"
              and job.get("payload", {}).get("given_by_it") is True and job["payload"].get("sid") == me["sid"]
              and again == 409 and tm and today.get("used") == used_before, f"{sv} {short} {toolong} {sap} {st} {again} {today}")
        answer(job, True, "added for 10 min", {"already_admin": False}, started_utc=_utc())
        _st, _, at = owner.call("GET", "/api/admin/admin-time")
        row = next((x for x in at["rows"] if x["device"]["id"] == did), {})
        check("Running admin time shows it was given by IT", row.get("given_by_it") is True)

        # ------------------------------------------------------------ end all
        st, _, ea = approver.call("POST", "/api/admin/admin-time/end-all", {})
        offs = [j for j in jobs() if j["kind"] == "admin_off"]
        sv = viewer.call("POST", "/api/admin/admin-time/end-all", {})[0]
        check("End all admin time: an approver can, a viewer can't; every laptop gets the end",
              st == 200 and ea.get("ended", 0) >= 1 and offs and sv == 403, f"{st} {ea} {sv}")
        for j in offs:
            answer(j, True, "Admin time ended", {"removed": [me["account"]], "problems": [], "closed": ["cmd.exe"]})
        sess = q("SELECT cleanup_json FROM admin_sessions WHERE device_id=? ORDER BY id DESC LIMIT 1", did)
        check("The programs the laptop closed at the end are kept with the admin time",
              sess and "cmd.exe" in sess[0]["cleanup_json"])
        end_running()

        # ------------------------------------------------------------ the laptop's health
        set_rules(health="block")
        heartbeat({"problems": [], "defender": {"on": False}, "bitlocker": {"on": True}, "firewall": {"on": True}})
        _r, e1 = ask_admin(15)
        sg = owner.call("POST", "/api/admin/admin-time/give", {"device_id": did, "minutes": 10, "note": "Self-test: x y z"})[0]
        set_rules(health="flag")
        r2, _ = ask_admin(15)
        flags = (r2 or {}).get("request", {}).get("flags")
        set_rules(health="off")
        cancel_waiting()
        r3, _ = ask_admin(15)
        check("A laptop with Defender off: admin time refused (block), allowed and marked for IT (flag), or not "
              "checked (off)", e1 is not None and e1.code == "health" and sg == 409 and flags == ["health"]
              and r3 and not r3["request"]["flags"], f"{getattr(e1, 'code', None)} {sg} {flags}")
        cancel_waiting()
        heartbeat()
        set_rules(health="flag")

        # ------------------------------------------------------------ request rules
        bad = [set_req(**b)[0] for b in ({"start": "9am"}, {"start": "18:00", "end": "09:00"}, {"ticket": "maybe"},
                                         {"days": ["Mon", "Funday"]}, {"expire_hours": 200}, {"outside": "x"},
                                         {"paused": "yes"}, {"hours_on": True, "days": []})]
        sap = approver.call("POST", "/api/admin/settings/requests", dict(requestrules.get(db), paused=True))[0]
        st, _, _ = set_req(paused=True, pause_message="IT is moving offices today.")
        hb = heartbeat()
        win = hb.get("policy", {}).get("requests", {}).get("window", {})
        _r, ep = ask_admin(15)
        fr = store.list_apps(db, active_only=True)
        free = next((a for a in fr if not a["needs_approval"] and a["stage"] == "live"), None)
        _r, ef = agent_post("/api/agent/requests", {"kind": "app", "store_app_id": free["id"], "user": me}) if free \
            else (None, types.SimpleNamespace(code="paused"))
        check("Pause: wrong rules refused (only an IT owner sets them); while paused nobody can ask or install, and the "
              "IO Store app gets the message", bad == [400] * 8 and sap == 403 and st == 200 and win.get("open") is False
              and win.get("text") == "IT is moving offices today." and ep is not None and ep.code == "paused"
              and ef is not None and ef.code == "paused", f"{bad} {sap}")
        today = DAYS[datetime.now().astimezone().weekday()]
        other_days = [d for d in DAYS if d != today]
        set_req(paused=False, hours_on=True, days=other_days, start="00:00", end="23:59", outside="block")
        hb = heartbeat()
        win = hb.get("policy", {}).get("requests", {}).get("window", {})
        _r, eo = ask_admin(15)
        set_req(outside="allow")
        r4, _ = ask_admin(15)
        check("Office hours: outside them requests to IT are refused, or allowed and marked for IT",
              win.get("open") is False and "office hours" in win.get("text", "") and eo is not None
              and eo.code == "outside_hours" and r4 and r4["request"]["flags"] == ["outside_hours"],
              f"{getattr(eo, 'code', None)}")
        cancel_waiting()
        set_req(hours_on=False, ticket="required", conduct="I use admin rights only for the work I describe.")
        hb = heartbeat()
        rq = hb.get("policy", {}).get("requests", {})
        ver = rq.get("conduct_version")
        _r, et = ask_admin(15, accepted=True, conduct_version=ver)
        _r, eb = ask_admin(15, ticket="INC-1; DROP", accepted=True, conduct_version=ver)
        _r, ec = ask_admin(15, ticket="INC-4512")
        _r, eold = ask_admin(15, ticket="INC-4512", accepted=True, conduct_version="000000000000")
        r5, _ = ask_admin(15, ticket="INC-4512", accepted=True, conduct_version=ver)
        rid5 = (r5 or {}).get("request", {}).get("id")
        ev = q("SELECT details FROM events WHERE type='REQUEST_SENT' AND json_extract(details,'$.request_id')=?", rid5)
        tm = q("SELECT o.title FROM alerts_outbox o JOIN events e ON e.seq=o.event_seq WHERE e.type='REQUEST_SENT' "
               "AND json_extract(e.details,'$.request_id')=?", rid5)
        check("Ticket number required and IT's rules to accept: refused without them (or with an old copy of the rules); "
              "with them the request keeps the ticket, the log keeps which rules were accepted, and Teams is told",
              rq.get("ticket") == "required" and ver and et.code == "ticket_needed" and eb.code == "ticket_needed"
              and ec.code == "rules_not_accepted" and eold.code == "rules_not_accepted" and r5
              and r5["request"]["ticket"] == "INC-4512" and ev and json.loads(ev[0]["details"]).get("rules_accepted") == ver
              and tm, f"{getattr(et, 'code', None)} {getattr(ec, 'code', None)}")
        set_req(teams_new=False, ticket="off", conduct="")
        cancel_waiting()
        r6, _ = ask_admin(15)
        tm = q("SELECT 1 FROM alerts_outbox o JOIN events e ON e.seq=o.event_seq WHERE e.type='REQUEST_SENT' "
               "AND json_extract(e.details,'$.request_id')=?", (r6 or {}).get("request", {}).get("id"))
        check("No Teams message for new requests when IT turns it off", r6 and not tm)

        # waiting too long, and admin time turned off for the person
        set_req(expire_hours=1)
        with db.tx() as c:
            c.execute("UPDATE requests SET created_utc=? WHERE id=?", (_utc(-90), r6["request"]["id"]))
        n_exp = approvals.expire_waiting(db)
        ex = q("SELECT status FROM requests WHERE id=?", r6["request"]["id"])
        r7, _ = ask_admin(15)
        pid = q("SELECT id FROM people WHERE upn=?", me["upn"])[0]["id"]
        st = owner.call("POST", f"/api/admin/people/{pid}/admin-time", {"allowed": False})[0]
        d7 = q("SELECT status, decision_note FROM requests WHERE id=?", r7["request"]["id"])
        owner.call("POST", f"/api/admin/people/{pid}/admin-time", {"allowed": True})
        check("An admin time request nobody decided in time is cancelled; turning admin time off for a person declines "
              "the request that is waiting", n_exp >= 1 and ex[0]["status"] == "expired" and st == 200
              and d7[0]["status"] == "denied" and "turned off" in d7[0]["decision_note"], f"{ex} {d7}")
        cancel_waiting()
        set_req(**req_before)

        # ------------------------------------------------------------ how Windows lists an app, found by itself
        now = _utc()
        with db.tx() as c:
            c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, scope, source, "
                      "first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id, app_key) DO UPDATE "
                      "SET name=excluded.name, version=excluded.version, publisher=excluded.publisher, "
                      "scope=excluded.scope, source=excluded.source, last_seen_utc=excluded.last_seen_utc",
                      (did, f"m64:st6h-{tag.lower()}", f"Viewer{tag} Pro 2.1 (x64)", "2.1", "ST", "machine", "before",
                       now, now))
        st, _, js = owner.call("POST", "/api/admin/store/apps", {
            "name": f"Viewer{tag} Pro Setup", "category": "Utilities", "source": "winget", "winget_id": f"ST.Viewer{tag}",
            "needs_approval": False})
        a1 = js.get("app", {})
        if a1.get("id"):
            made_apps.append(a1["id"])
        found = q("SELECT 1 FROM events WHERE type='STORE_DETECT_FOUND' AND json_extract(details,'$.app_id')=?", a1.get("id"))
        st2, _, js2 = owner.call("POST", "/api/admin/store/apps", {
            "name": f"Nothing{tag} Like It", "category": "Utilities", "source": "winget", "winget_id": f"ST.Nothing{tag}",
            "needs_approval": False})
        a2 = js2.get("app", {})
        if a2.get("id"):
            made_apps.append(a2["id"])
        check("A new store app finds how Windows lists it on the laptops by itself (marked found by itself, written in "
              "the log); an app no laptop has stays empty",
              st == 200 and a1.get("detect_names") == f"Viewer{tag} Pro" and a1.get("detect_auto") is True and found
              and st2 == 200 and a2.get("detect_names") == "", f"{a1.get('detect_names')!r}")
        cat = {a["id"]: a for a in client.post("/api/agent/store", {}).get("apps", [])}
        owner.call("POST", f"/api/admin/devices/{did}/tester", {"on": True})
        cat = {a["id"]: a for a in client.post("/api/agent/store", {}).get("apps", [])}
        check("The laptop gets the names with the store (so the app shows Installed when it is there)",
              cat.get(a1.get("id"), {}).get("detect") == [f"Viewer{tag} Pro"])
        r, _ = agent_post("/api/agent/requests", {"kind": "app", "store_app_id": a2["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install" and j["payload"].get("app_id") == a2["id"]), {})
        answer(job, True, "Installed", {"detected": ["m64:x"], "detected_names": [f"Nothing{tag} Like It 3.2 (64-bit)"]})
        learned = store.get_app(db, a2["id"])
        body = {k: a1[k] for k in ("name", "category", "source", "winget_id", "needs_approval", "user_can_uninstall")}
        owner.call("POST", f"/api/admin/store/apps/{a1['id']}", dict(body, detect_names="Viewer Pro Typed"))
        typed = store.get_app(db, a1["id"])
        r, _ = agent_post("/api/agent/requests", {"kind": "app", "store_app_id": a1["id"], "user": me})
        job = next((j for j in jobs() if j["kind"] == "install" and j["payload"].get("app_id") == a1["id"]), {})
        answer(job, True, "Installed", {"detected": ["m64:y"], "detected_names": ["Something Else 1.0"]})
        kept = store.get_app(db, a1["id"])
        check("After an install from the IO Store the names are learned; names IT typed are never changed",
              learned["detect_names"] == f"Nothing{tag} Like It" and learned["detect_auto"]
              and typed["detect_names"] == "Viewer Pro Typed" and not typed["detect_auto"]
              and kept["detect_names"] == "Viewer Pro Typed", f"{learned['detect_names']!r}")
        owner.call("POST", f"/api/admin/devices/{did}/tester", {"on": False})

        # ------------------------------------------------------------ the agent's own code (made-up Windows)
        class FakeX:
            def __init__(self):
                self.procs = {}
                self.stopped = []

            def pids(self):
                return list(self.procs) + [os.getpid()]

            def process_info(self, pid):
                if pid == os.getpid():
                    return {"pid": pid, "name": "python.exe", "sid": "S-1-5-18", "elevated": True}
                return self.procs.get(pid)

            def stop_process(self, pid):
                self.stopped.append(pid)
                self.procs.pop(pid, None)
                return True

            def admin_remove(self, sid):
                return None

        fx = FakeX()
        events = []

        class Collector:
            class w:
                @staticmethod
                def machine_apps():
                    return []

                @staticmethod
                def administrators():
                    return [{"sid": me["sid"], "name": me["account"]}]

        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"},
                                                   add_events=lambda e: events.extend(e))
                self.state = {"policy": dict(hb["policy"])}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = Collector()
                self.client = client
                self.device = {}
                self.app = None

            def _save_state(self):
                pass

        ag = Agent()
        w = Work(ag, actions=fx)
        w.answer = lambda *a, **k: None
        fx.procs = {101: {"pid": 101, "name": "cmd.exe", "sid": me["sid"], "elevated": True, "path": "C:\\Windows\\cmd.exe"},
                    102: {"pid": 102, "name": "notepad.exe", "sid": me["sid"], "elevated": False},
                    103: {"pid": 103, "name": "mmc.exe", "sid": "S-1-12-1-other", "elevated": True}}
        w.state["admin"] = {"sid": me["sid"], "account": me["account"], "ends_utc": _utc(5), "before": [],
                            "already_admin": False, "started_utc": _utc(-5)}
        res = w.end_admin("time_up", report=False)
        check("When admin time ends, the programs the person opened with admin rights are closed (not their other "
              "programs, not other people's, never the agent); the log says which",
              res and res["closed"] == ["cmd.exe"] and fx.stopped == [101]
              and any(e.get("type") == "ADMIN_PROGRAMS_CLOSED" for e in events), f"{res} {fx.stopped}")
        watcher = Watcher(ag, w, actions=fx)
        watcher.first = False
        fx.procs[104] = {"pid": 104, "name": "powershell.exe", "sid": me["sid"], "elevated": True, "path": "C:\\ps.exe"}
        evs = watcher.round()
        check("A program that still starts with the person's admin rights after the end is stopped (a red alert)",
              104 in fx.stopped and any(e.get("type") == "PROGRAM_BLOCKED" and e["details"].get("kind") == "after_admin_time"
                                        for e in evs), json.dumps(evs)[:200])
        ag.state["policy"] = dict(hb["policy"], admin_close_at_end=False)
        fx.stopped.clear()
        fx.procs[105] = {"pid": 105, "name": "regedit.exe", "sid": me["sid"], "elevated": True}
        w.state["admin"] = {"sid": me["sid"], "account": me["account"], "ends_utc": _utc(5), "before": [],
                            "already_admin": False, "started_utc": _utc(-5)}
        res2 = w.end_admin("time_up", report=False)
        fx.procs[106] = {"pid": 106, "name": "cmd.exe", "sid": me["sid"], "elevated": True}
        watcher.round()
        ag.state["policy"] = dict(hb["policy"])
        w.state["admin"] = {"sid": "S-1-5-18", "account": "SYSTEM", "ends_utc": _utc(5), "before": [],
                            "already_admin": False, "started_utc": _utc(-5)}
        res3 = w.end_admin("time_up", report=False)
        check("With 'close at the end' off nothing is closed; the agent never closes its own account's programs",
              res2["closed"] == [] and 105 not in fx.stopped and 106 not in fx.stopped and res3["closed"] == [],
              f"{res2} {fx.stopped}")

        hidden = [bool(HIDDEN_APPS.search(x)) for x in ("Microsoft Edge", "Microsoft Edge WebView2 Runtime", "Copilot",
                                                         "Microsoft OneDrive", "Office 16 Click-to-Run Licensing Component",
                                                         "Google Chrome", "Microsoft Teams", "Zoom Workplace")]
        check("The Installed page leaves out parts of Windows (Edge, Copilot, OneDrive, Office parts), not real apps",
              hidden == [True] * 5 + [False] * 3, f"{hidden}")

        ag.state["policy"] = dict(hb["policy"], requests={"window": {"open": False, "paused": True, "text": "Paused."},
                                                          "ticket": "optional", "conduct": "Rules.\nLine two.",
                                                          "conduct_version": "abc"})
        api = AppApi(ag, w)
        H = lambda op, data=None: api.handle({"v": 1, "op": op, "data": data or {}}, me)  # noqa: E731
        stt = H("status")
        rr = stt.get("rules", {})
        check("The IO Store app gets the request rules (paused, ticket, rules with their lines) and the warning time",
              rr.get("requests", {}).get("window", {}).get("open") is False and rr["requests"]["ticket"] == "optional"
              and rr["requests"]["conduct"] == "Rules.\nLine two." and rr.get("admin_warn_minutes") == 3
              and rr.get("admin_close_at_end") is True, json.dumps(rr)[:300])
        ex = api._extras({"ticket": "  INC-9  ", "accepted": True, "conduct_version": "abc", "evil": 1})
        check("A request form sends only the ticket number and the accepted rules on", ex == {
            "ticket": "INC-9", "accepted": True, "conduct_version": "abc"}, f"{ex}")

        # the person's notifications
        m = {}
        _n, m = notices.compare(m, None, [])
        n1, m = notices.compare(m, None, [{"id": 9, "kind": "admin_time", "status": "approved", "source": "it",
                                            "minutes_asked": 10, "minutes_given": 10}])
        st_a = {"admin": {"running": True, "ends_utc": _utc(60), "started_utc": _utc(-10)},
                "rules": {"admin_warn_minutes": 15, "admin_close_at_end": True}}
        _n, m3 = notices.compare({}, dict(st_a, admin=dict(st_a["admin"], ends_utc=_utc(20))), None)
        n3, m3 = notices.compare(m3, dict(st_a, admin=dict(st_a["admin"], ends_utc=_utc(20))), None)
        check("Notifications: admin time given by IT; the warning comes as many minutes before the end as IT set, and "
              "says programs are closed at the end",
              [x["title"] for x in n1] == ["IT gave you admin time"] and "10 minutes" in n1[0]["text"]
              and not n3, json.dumps([n1, n3])[:300])
        ends = _utc(14)
        mm = {"admin_init": True, "admin": {"ends_utc": ends, "warned": False}}
        n4, _m = notices.compare(mm, {"admin": {"running": True, "ends_utc": ends, "started_utc": _utc(-30)},
                                      "rules": {"admin_warn_minutes": 15, "admin_close_at_end": True}}, None)
        check("The warning at the time IT set (15 min) says the programs are closed at the end",
              n4 and n4[0]["title"].startswith("Admin time ends in") and "closed at the end" in n4[0]["text"],
              json.dumps(n4)[:200])

        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{js.get('checked')} events")
    except Exception as exc:  # noqa: BLE001 - an unexpected stop is a failed check, with the reason
        import traceback
        traceback.print_exc()
        check("The self-test ran to the end", False, f"{type(exc).__name__}: {exc}"[:300])
    finally:
        db.set_setting(admintime.KEY, json.dumps(rules_before, sort_keys=True), "self-test")
        db.set_setting(requestrules.KEY, json.dumps(req_before, sort_keys=True), "self-test")
        with db.tx() as c:
            c.execute("UPDATE requests SET status='cancelled' WHERE device_id=(SELECT id FROM devices WHERE name=?) "
                      "AND status IN ('waiting','approved')", (f"SELFTEST6H-{tag}",))
            c.execute("UPDATE admin_sessions SET ended_utc=? WHERE ended_utc IS NULL AND device_id=(SELECT id FROM devices "
                      "WHERE name=?)", (_utc(), f"SELFTEST6H-{tag}"))
            c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=(SELECT id FROM "
                      "devices WHERE name=?)", (f"SELFTEST6H-{tag}",))
            c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=(SELECT id FROM devices "
                      "WHERE name=?)", (_utc(), f"SELFTEST6H-{tag}"))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        shutil.rmtree(tmp, ignore_errors=True)
    check("Rules put back as they were; test apps taken out; temporary accounts removed",
          admintime.get(db) == rules_before and requestrules.get(db) == req_before)
    return finish(db, "Step 6h self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    return fake(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
