"""Step 6n self-test: app updates the laptops find by themselves, IT's rule for each app, and automatic updates that
go to the test laptops first.

    python tests\\selftest_step6n.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
    python tests\\selftest_step6n.py laptop --data C:\\IOStore\\dev\\data --agent-src C:\\IOStore\\src\\agent
           --app-src C:\\IOStore\\src\\app

Part A: the demo server with made-up laptops (a test laptop and two others), and the agent's own code with a
made-up winget. Nothing changes on this PC. Test apps and accounts are taken out at the end.
Part B: this PC. winget's real list of apps with a newer version is read, and the agent on this PC checks for
updates for real and tells the server. Nothing is installed by the test itself.
"""

from __future__ import annotations

import argparse
import ast
import json
import secrets
import shutil
import sys
import tempfile
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, enroll, policy, security, store, updates  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import MIGRATIONS, Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"

# what "winget list --upgrade-available" prints: a long ID shortened with ..., and a second table for pinned apps
LIST = ("Name                          Id                        Version       Available     Source\n"
        "--------------------------------------------------------------------------------------------\n"
        "Notepad++ (64-bit x64)        Notepad++.Notepad++       8.7.1         8.7.4         winget\n"
        "Self Test Tool                ST.SelfTestTool           1.0           2.0           winget\n"
        "Microsoft Visual C++ 2015-20\u2026 Microsoft.VCRedist.2015+\u2026 14.40.33810.0 14.42.34433.0 winget\n"
        "Python 3.12                   Python.Python.3.12        < 3.12.8      3.12.8        winget\n"
        "4 upgrades available.\n\n"
        "The following packages have an upgrade available, but require explicit targeting for upgrade:\n"
        "Name  Id         Version Available Source\n"
        "-----------------------------------------\n"
        "Zoom  Zoom.Zoom  6.2.5   6.3.0     winget\n")


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def q(db, sql, *a):
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import appapi, wingettext
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client
    from iostore_agent.local import AgentFiles
    from iostore_agent.work import Work

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users, made_apps, devs = [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6n-"))
    keep_rules = updates.get(db)

    cols = db.columns("store_apps")
    dcols = db.columns("devices")
    tables = db.tables()
    check("Database 15 or newer: each store app has an update rule (automatic as standard); what the laptops found and "
          "each new version's way out are kept",
          max(MIGRATIONS) >= 15 and db.schema_version() == max(MIGRATIONS) and "update_rule" in cols
          and {"app_updates", "update_versions"} <= tables and {"updates_checked_utc", "updates_note"} <= dcols)
    try:
        n = int(tag, 16)
        me = {"sid": f"S-1-12-1-9999-6-14-{n}", "account": f"AzureAD\\SelfTest6n{tag}",
              "upn": f"selftest6n-{tag.lower()}@example.invalid", "display_name": f"Self Test 6n {tag}"}
        other = {"sid": f"S-1-12-1-9999-6-15-{n}", "account": f"AzureAD\\SelfTest6nB{tag}",
                 "upn": f"selftest6nb-{tag.lower()}@example.invalid", "display_name": f"Self Test 6n B {tag}"}
        logins = {}
        for role in ("owner", "approver"):
            name, pw = f"selftest6n-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made_users.append(security.create_user(db, name, f"Self Test 6n {role}", role, pw))
            logins[role] = PanelClient(base)
            logins[role].login(name, pw)
        owner, approver = logins["owner"], logins["approver"]

        def laptop(suffix, tester=False):
            key = Ed25519PrivateKey.generate()
            reg = agentapi.register(db, {
                "code": enroll.create(db, "self-test 6n", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6N{suffix}-{tag}",
                "serial": f"ST6N{suffix}{tag}", "model": "Self Test", "os_version": "Windows 11 Pro 24H2",
                "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
            did = int(reg["device_id"])
            devs.append(did)
            audit.selftest_begin(db, did, "Step 6n self-test", 30)
            if tester:
                with db.tx() as c:
                    c.execute("UPDATE devices SET store_tester=1 WHERE id=?", (did,))
            return did, Client(base, did, key)
        dT, cT = laptop("T", tester=True)
        dN, cN = laptop("N")
        dM, cM = laptop("M")

        def hb(cl, upd=None, user=None, installed=None):
            body = {"agent_version": "test", "user": user or me, "health": {"problems": [], "defender": {"on": True}}}
            if upd is not None:
                body["updates"] = upd
            if installed is not None:
                body["store_installed"] = installed
            return cl.post("/api/agent/heartbeat", body)

        def jobs(cl):
            return cl.post("/api/agent/jobs", {}).get("jobs", [])

        def answer(cl, job, ok, message="", problem=""):
            cl.post(f"/api/agent/jobs/{job['id']}/result", {"ok": ok, "message": message, "exit_code": 0 if ok else 1,
                                                            "details": {"problem": problem} if problem else {}})

        def report(rows, ok=True, message=""):
            return {"checked_utc": _utc(), "ok": ok, "message": message, "seconds": 3, "rows": rows}

        for cl in (cT, cN, cM):
            hb(cl)

        # ------------------------------------------------------------ IT's rule per app
        base_body = {"category": "Utilities", "source": "winget", "needs_approval": False}
        st, _, js = owner.call("POST", "/api/admin/store/apps", dict(base_body, name=f"Auto{tag} Tool",
                                                                      winget_id=f"ST.Auto{tag}",
                                                                      setup_commands="echo set up"))
        A = js.get("app", {})
        st2, _, js2 = owner.call("POST", "/api/admin/store/apps", dict(base_body, name=f"Person{tag} Tool",
                                                                        winget_id=f"ST.Person{tag}", update_rule="person"))
        P = js2.get("app", {})
        st3, _, js3 = owner.call("POST", "/api/admin/store/apps", dict(base_body, name=f"Mine{tag} Tool",
                                                                        winget_id=f"ST.Mine{tag}", scope="user"))
        U = js3.get("app", {})
        made_apps += [x["id"] for x in (A, P, U) if x.get("id")]
        st_bad, _, _ = owner.call("POST", "/api/admin/store/apps", dict(base_body, name=f"Bad{tag} Tool",
                                                                         winget_id=f"ST.Bad{tag}", update_rule="often"))
        keep = dict(base_body, name=P.get("name"), winget_id=P.get("winget_id"))     # an older panel page: no rule
        owner.call("POST", f"/api/admin/store/apps/{P.get('id')}", keep)
        check("An app updates by itself as standard; IT can choose the person clicks Update (or hold, or it updates "
              "itself); a wrong choice is refused, and an older panel page keeps the choice",
              st == st2 == st3 == 200 and A.get("update_rule") == "auto" and P.get("update_rule") == "person"
              and st_bad == 400 and (store.get_app(db, P["id"]) or {}).get("update_rule") == "person")
        with db.tx() as c:
            c.execute(f"UPDATE store_apps SET stage='live' WHERE id IN ({A['id']}, {P['id']}, {U['id']})")
        cat = {a["id"]: a for a in cN.post("/api/agent/store", {}).get("apps", [])}
        check("The laptop's store list says how each app is updated, and still has no install options",
              cat.get(A["id"], {}).get("updates") == "auto" and cat.get(P["id"], {}).get("updates") == "person"
              and "install_args" not in cat.get(A["id"], {}) and "setup_commands" not in cat.get(A["id"], {}))

        # ------------------------------------------------------------ Settings, App updates; Check all laptops now
        st_get, _, sj = owner.call("GET", "/api/admin/settings")
        st_wrong, _, _ = owner.call("POST", "/api/admin/settings/updates", {"wait_days": 31})
        st_appr, _, _ = approver.call("POST", "/api/admin/settings/updates", {"wait_days": 2})
        st_set, _, _ = owner.call("POST", "/api/admin/settings/updates", {"wait_days": 3})
        check("Settings, App updates: the other laptops wait 3 days as standard (0 to 30); only an IT owner changes it",
              st_get == 200 and sj.get("updates", {}).get("rules", {}).get("wait_days") == keep_rules["wait_days"]
              and sj["updates"].get("wait_max") == 30 and st_wrong == 400 and st_appr == 403 and st_set == 200
              and updates.get(db)["wait_days"] == 3, json.dumps(sj.get("updates")))
        st_now, _, _ = owner.call("POST", "/api/admin/updates/check-now", {})
        st_now2, _, _ = approver.call("POST", "/api/admin/updates/check-now", {})
        pol = hb(cN).get("policy", {})
        check("Check all laptops now: the laptops get the time with their rules, and check again at once (owners only)",
              st_now == 200 and st_now2 == 403 and pol.get("version") == policy.POLICY_VERSION == 7
              and pol.get("updates", {}).get("check_after_utc") == updates.get(db)["check_after_utc"] != ""
              and pol["updates"].get("check_hours") == 24, json.dumps(pol.get("updates")))

        # ------------------------------------------------------------ what the laptops found
        rows = [{"app_id": A["id"], "sid": "", "installed": "1.0", "available": "2.0"},
                {"app_id": P["id"], "sid": "", "installed": "3.0", "available": "3.1"},
                {"app_id": A["id"], "sid": "not a sid", "installed": "1.0", "available": "2.0"},
                {"app_id": 99999999, "sid": "", "installed": "1", "available": "2"},
                {"app_id": P["id"], "sid": "", "installed": "3.0"}]
        hb(cN, report(rows))
        hb(cM, report(rows[:2]))
        found = q(db, "SELECT * FROM app_updates WHERE device_id=?", dN)
        dev = q(db, "SELECT updates_checked_utc, updates_note FROM devices WHERE id=?", dN)[0]
        vers = q(db, "SELECT * FROM update_versions WHERE store_app_id=?", A["id"])
        check("A laptop's update check is kept (one row per app with a newer version; wrong rows are left out), with "
              "when it checked; each new version is noted once",
              sorted((r["store_app_id"], r["available_version"]) for r in found) == sorted([(A["id"], "2.0"), (P["id"], "3.1")])
              and dev["updates_checked_utc"] and dev["updates_note"] == "" and len(vers) == 1 and vers[0]["version"] == "2.0",
              f"{found} {dev} {vers}")
        jn = jobs(cN)
        check("A laptop that is not a test laptop does not get the new version yet (it waits 3 days); nothing is made "
              "for an app the person updates themselves", jn == [], json.dumps(jn)[:200])
        hb(cT, report(rows[:2]))
        jt = jobs(cT)
        auto = [j for j in jt if j["payload"].get("app_id") == A["id"]]
        pl = auto[0]["payload"] if auto else {}
        crt = q(db, "SELECT created_by FROM jobs WHERE id=?", auto[0]["id"])[0]["created_by"] if auto else ""
        check("The test laptop gets it at once: an install job marked as an automatic update (from 1.0 to 2.0), without "
              "IT's setup after install; none for the app the person updates",
              len(jt) == 1 and pl.get("update") == {"from": "1.0", "to": "2.0", "auto": True} and pl.get("setup") == []
              and pl.get("winget_id") == f"ST.Auto{tag}" and crt == updates.AUTO_BY, json.dumps(jt)[:300])
        catN = {a["id"]: a for a in cN.post("/api/agent/store", {}).get("apps", [])}
        catT = {a["id"]: a for a in cT.post("/api/agent/store", {}).get("apps", [])}
        first = vers[0]["first_seen_utc"] if vers else ""
        check("The IO Store app is told when the update comes: the test laptop now, the others 3 days after it was found",
              (catT.get(A["id"], {}).get("rollout") or {}).get("when_utc") == first
              and (catN.get(A["id"], {}).get("rollout") or {}).get("when_utc") == updates.everyone_utc(first, None, 3)
              and catN[A["id"]]["rollout"]["version"] == "2.0", f"{catT.get(A['id'], {}).get('rollout')} "
                                                              f"{catN.get(A['id'], {}).get('rollout')}")

        # ------------------------------------------------------------ failures on the test laptop
        answer(cT, auto[0], False, "The app is open on the laptop. Close it and try again.", "app_open")
        stop1 = q(db, "SELECT stopped_utc FROM update_versions WHERE store_app_id=? AND version='2.0'", A["id"])[0]
        hb(cT)
        again = jobs(cT)
        check("An update that failed because the app was open does not stop the version, and is not tried again "
              "within 20 hours", stop1["stopped_utc"] is None and again == [], json.dumps(again)[:200])
        with db.tx() as c:
            c.execute("UPDATE jobs SET created_utc=? WHERE id=?", (_utc(-21 * 60), auto[0]["id"]))
        hb(cT)
        again = [j for j in jobs(cT) if j["payload"].get("app_id") == A["id"]]
        answer(cT, again[0], False, "The installer failed (it says: contact support).", "installer_failed") if again else None
        stopped = q(db, "SELECT stopped_utc, stopped_note FROM update_versions WHERE store_app_id=? AND version='2.0'", A["id"])[0]
        alert = q(db, "SELECT status, kind FROM alerts WHERE akey=? ORDER BY id DESC LIMIT 1", f"update:{A['id']}")
        check("After 20 hours it is tried again; when the installer itself fails on a test laptop, the version is stopped "
              "for the others, with a red alert", bool(again) and stopped["stopped_utc"] and "SELFTEST6NT" in stopped["stopped_note"]
              and alert and alert[0]["status"] == "open" and alert[0]["kind"] == "store", f"{stopped} {alert}")
        with db.tx() as c:
            c.execute("UPDATE update_versions SET first_seen_utc=? WHERE store_app_id=? AND version='2.0'",
                      (_utc(-4 * 1440), A["id"]))
        hb(cN)
        check("A stopped version does not reach the other laptops, also after the 3 days", jobs(cN) == [])

        # ------------------------------------------------------------ IT gives it to everyone
        st_rel_v, _, _ = approver.call("POST", f"/api/admin/store/apps/{A['id']}/release", {"version": "2.0"})
        st_rel_x, _, _ = owner.call("POST", f"/api/admin/store/apps/{A['id']}/release", {"version": "9.9"})
        st_rel_p, _, _ = owner.call("POST", f"/api/admin/store/apps/{P['id']}/release", {"version": "3.1"})
        st_rel, _, _ = owner.call("POST", f"/api/admin/store/apps/{A['id']}/release", {"version": "2.0"})
        alert2 = q(db, "SELECT status FROM alerts WHERE akey=? ORDER BY id DESC LIMIT 1", f"update:{A['id']}")
        hb(cN)
        jn = [j for j in jobs(cN) if j["payload"].get("app_id") == A["id"]]
        check("Give to everyone now (IT owners): the alert closes, and the other laptops get the update at their next "
              "heartbeat; an unknown version or an app the person updates is refused",
              st_rel == 200 and st_rel_v == 403 and st_rel_x == 404 and st_rel_p == 409 and alert2 and
              alert2[0]["status"] == "resolved" and len(jn) == 1 and jn[0]["payload"]["update"]["to"] == "2.0",
              f"{st_rel} {st_rel_v} {st_rel_x} {st_rel_p} {alert2} {jn}")
        if jn:
            answer(cN, jn[0], True, f"Auto{tag} Tool: Installed")
        left = q(db, "SELECT * FROM app_updates WHERE device_id=? AND store_app_id=?", dN, A["id"])
        logged = q(db, "SELECT summary FROM events WHERE type='STORE_UPDATED' AND device_id=? ORDER BY seq DESC LIMIT 1", dN)
        check("A finished update: the laptop is up to date for that app, and the log says it was an automatic update",
              left == [] and logged and "updated to 2.0" in logged[0]["summary"] and "automatic update" in logged[0]["summary"],
              f"{left} {logged}")

        # ------------------------------------------------------------ hold, updates itself, at most 3 waiting
        owner.call("POST", f"/api/admin/store/apps/{A['id']}", dict(base_body, name=A["name"], winget_id=A["winget_id"],
                                                                     setup_commands="echo set up", update_rule="hold"))
        hb(cT, report([{"app_id": A["id"], "sid": "", "installed": "2.0", "available": "2.1"}]))
        held = jobs(cT)
        owner.call("POST", f"/api/admin/store/apps/{A['id']}", dict(base_body, name=A["name"], winget_id=A["winget_id"],
                                                                     setup_commands="echo set up", update_rule="self"))
        hb(cT)
        itself = jobs(cT)
        check("Hold and 'the app updates itself': no automatic update, also on a test laptop", held == [] and itself == [])
        more = []
        for i in range(5):
            st_m, _, jm = owner.call("POST", "/api/admin/store/apps", dict(base_body, name=f"Many{i}{tag} Tool",
                                                                           winget_id=f"ST.Many{i}{tag}"))
            if jm.get("app", {}).get("id"):
                more.append(jm["app"]["id"])
        made_apps.extend(more)
        with db.tx() as c:
            c.execute(f"UPDATE store_apps SET stage='live' WHERE id IN ({','.join(map(str, more))})")
        hb(cT, report([{"app_id": x, "sid": "", "installed": "1", "available": "2"} for x in more]))
        many = jobs(cT)
        check("At most 3 automatic updates wait on a laptop at a time (the rest come when those are done)",
              len(many) == 3 and all(j["payload"].get("update", {}).get("auto") for j in many), str(len(many)))
        for j in many:
            answer(cT, j, True, "Installed")
        hb(cT)
        rest = jobs(cT)
        check("... then the next ones", len(rest) == 2, str(len(rest)))
        for j in rest:
            answer(cT, j, True, "Installed")

        # ------------------------------------------------------------ an app only in a person's own profile
        hb(cT, report([{"app_id": U["id"], "sid": other["sid"].lower(), "installed": "1.0", "available": "1.5"}]))
        not_signed = jobs(cT)
        hb(cT, user=other)
        signed = [j for j in jobs(cT) if j["payload"].get("app_id") == U["id"]]
        check("An app only in a person's profile is updated by their IO Store app, as them: only while that person is "
              "signed in", not_signed == [] and len(signed) == 1 and signed[0]["payload"].get("scope") == "user"
              and signed[0]["payload"].get("user_sid") == other["sid"].lower(), json.dumps(signed)[:300])
        if signed:
            answer(cT, signed[0], True, "Installed")

        # ------------------------------------------------------------ the person clicks Update
        hb(cM, installed=[{"app_id": P["id"], "present": True, "utc": ""}])
        r_upd = cM.post("/api/agent/requests", {"kind": "app", "store_app_id": P["id"], "update": True, "user": me})
        hb(cM)
        jm = [j for j in jobs(cM) if j["payload"].get("app_id") == P["id"]]
        if jm:
            answer(cM, jm[0], True, "Installed")
        lg = q(db, "SELECT summary FROM events WHERE type='STORE_UPDATED' AND device_id=? ORDER BY seq DESC LIMIT 1", dM)
        check("Update clicked by the person: no approval, the job knows the version found (3.0 to 3.1), the log says who asked",
              r_upd.get("request", {}).get("status") in ("approved", "done") and len(jm) == 1
              and jm[0]["payload"].get("update") == {"from": "3.0", "to": "3.1", "auto": False}
              and lg and "updated to 3.1" in lg[0]["summary"] and "asked by" in lg[0]["summary"], f"{jm} {lg}")

        # ------------------------------------------------------------ the panel
        hb(cN, installed=[{"app_id": A["id"], "present": True, "utc": ""}, {"app_id": P["id"], "present": True, "utc": ""}])
        st_s, _, sd = owner.call("GET", "/api/admin/store")
        mineA = next((a for a in sd.get("apps", []) if a["id"] == A["id"]), {})
        mineP = next((a for a in sd.get("apps", []) if a["id"] == P["id"]), {})
        st_d, _, dd = owner.call("GET", f"/api/admin/devices/{dN}")
        srows = {r["app_id"]: r for r in (dd.get("store") or {}).get("rows", [])}
        check("The panel's IO Store page shows the newest version found, on how many laptops and how far it went",
              st_s == 200 and (mineA.get("update_found") or {}).get("version") == "2.0" and sd.get("update_wait_days") == 3
              and mineA["update_found"].get("updated") == 1
              and (mineP.get("update_found") or {}).get("version") == "3.1" and mineP["update_found"].get("laptops") == 1,
              f"{mineA.get('update_found')} {mineP.get('update_found')}")
        check("The laptop's page says when it last checked for updates, and which apps have a newer version there",
              st_d == 200 and (dd.get("store") or {}).get("updates_checked_utc")
              and (srows.get(P["id"], {}).get("update") or {}).get("available") == "3.1", json.dumps(dd.get("store"))[:400])

        # ------------------------------------------------------------ the agent: winget's list of updates
        got = wingettext.parse_upgrades(LIST)
        ids = {r["id"]: r for r in got["rows"]}
        check("winget's list of updates is read: each app's ID, version and newer version, a shortened ID marked, the "
              "pinned apps too",
              got["table"] and not got["none"] and ids.get("Notepad++.Notepad++", {}).get("available") == "8.7.4"
              and ids.get("Python.Python.3.12", {}).get("version") == "< 3.12.8" and ids.get("Zoom.Zoom", {}).get("available") == "6.3.0"
              and ids.get("Microsoft.VCRedist.2015+\u2026", {}).get("cut") is True and len(got["rows"]) == 5, json.dumps(got)[:300])
        none = wingettext.parse_upgrades("No installed package found matching input criteria.")
        check("'Nothing to update' is known; versions are compared by their numbers",
              none["none"] and not none["rows"] and wingettext.version_newer("24.09", "24.08.00.0")
              and not wingettext.version_newer("24.08", "24.08.0.0") and not wingettext.version_newer("abc", "1.0"))

        src = (Path(args.agent_src) / "iostore_agent" / "winact.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        fns = [x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name in ("check_updates", "_tail")]
        consts = [x for x in tree.body if isinstance(x, ast.Assign) and getattr(x.targets[0], "id", "") in ("WHOLE", "UPDATE_SHOW_MAX")]
        calls, outputs = [], {"list": (0, LIST)}
        import re as _re
        ns = {"re": _re}

        def run(cmd, timeout, on_output=None, keep=12):
            """Like the agent's _run: what winget printed (with its spinner, as Windows gives it) goes through _tail."""
            calls.append(cmd[1:4])
            if cmd[1] == "list":
                code, text = outputs["list"]
            else:
                wid = cmd[3]
                code, text = (0, f"Found Thing [{wid}]\nVersion: 9.1\nPublisher: X\n") if wid != "Gone.App" else \
                    (wingettext.WINGET_NO_PACKAGE, "")
            raw = ("   -\r   \\\r   |\r   /\r" + text).replace("\n", "\r\n").encode("utf-8")
            return code, ns["_tail"](raw, keep)
        ns.update({"time": time, "find_winget": lambda: "winget.exe", "_run": run, "parse_upgrades": wingettext.parse_upgrades,
                   "parse_show": wingettext.parse_show, "WINGET_NO_PACKAGE": wingettext.WINGET_NO_PACKAGE})
        exec(compile(ast.Module(body=consts + fns, type_ignores=[]), "winact.py", "exec"), ns)
        kept = ns["_tail"](LIST.replace("\n", "\r\n").encode("utf-8") + b"\r  -\r  |\r", ns["WHOLE"])
        srch = ns["_tail"](b"\r   -\r   \\\rName     Id               Version Source\r\n------------------------------------------\r\n"
                           b"Postman  Postman.Postman  12.31.7 winget\r\n", ns["WHOLE"])
        check("The agent's reader of what winget prints keeps the dash line under a table's header (it drops only the "
              "spinner), so winget's tables are read: the list of updates, and Did you mean in Check",
              wingettext.parse_upgrades(kept)["table"] and len(wingettext.parse_upgrades(kept)["rows"]) == 5
              and wingettext.parse_search(srch) == [{"name": "Postman", "id": "Postman.Postman", "version": "12.31.7"}]
              and "|" not in kept.splitlines(), srch)
        res = ns["check_updates"](["Notepad++.Notepad++", "Microsoft.VCRedist.2015+x64", "7zip.7zip"], ["Postman.Postman", "Gone.App"])
        shows = sorted(c[2] for c in calls if c[0] == "show")
        check("The check: winget list for apps installed for everyone (winget compares itself), winget show for a shortened "
              "row and for apps only in a person's profile; nothing is installed",
              res["ok"] and res["found"].get("notepad++.notepad++") == {"installed": "8.7.1", "available": "8.7.4"}
              and "7zip.7zip" not in res["found"] and res["newest"].get("microsoft.vcredist.2015+x64") == "9.1"
              and res["newest"].get("postman.postman") == "9.1" and "gone.app" not in res["newest"]
              and shows == ["Gone.App", "Microsoft.VCRedist.2015+x64", "Postman.Postman"]
              and not any(c[0] in ("install", "upgrade") for c in calls), json.dumps(res)[:400])
        calls.clear()
        outputs["list"] = (0, "Nom  Identifiant  Version  Disponible\n----------------------------------\nX  X.X  1  2\n")
        res2 = ns["check_updates"](["Notepad++.Notepad++"], [])
        outputs["list"] = (-1978335231, "Failed")
        res3 = ns["check_updates"](["Notepad++.Notepad++"], [])
        check("winget in another language: each app is asked with winget show; a winget that fails is reported",
              res2["ok"] and res2["newest"].get("notepad++.notepad++") == "9.1" and res3["ok"] is False and "code" in res3["message"],
              f"{res2} {res3}")

        # ------------------------------------------------------------ the agent: when it checks, what it reports
        class Agent:
            def __init__(self):
                self.files = types.SimpleNamespace(dir=tmp, config=lambda: {"name": "LAP"}, add_events=lambda e: None)
                self.state = {"policy": dict(pol)}
                self.state_lock = threading.Lock()
                self.next = {"apps": 99.0, "heartbeat": 99.0, "health": 99.0}
                self.collector = types.SimpleNamespace(w=types.SimpleNamespace())
                self.client = cN
                self.device = {}
                self.app = None
                self.health = {}

            def _save_state(self):
                pass

        asked = []

        def fake_check(list_ids, show_ids):
            asked.append((list(list_ids), list(show_ids)))
            return {"ok": True, "found": {"st.list": {"installed": "1.0", "available": "1.2"}},
                    "newest": {"st.mine": "5.0"}, "message": ""}
        ag = Agent()
        w = Work(ag, actions=types.SimpleNamespace(check_updates=fake_check, admin_remove=lambda sid: None))
        sid = me["sid"].lower()
        raw_cat = [
            {"id": 1, "name": "List App", "winget_id": "ST.List", "updates": "auto"},
            {"id": 2, "name": "File App", "source": "file", "version": "3.2", "updates": "person"},
            {"id": 3, "name": "Mine App", "winget_id": "ST.Mine", "for_person": True, "updates": "auto"},
            {"id": 4, "name": "Fresh App", "winget_id": "ST.Fresh", "updates": "hold"},
            {"id": 5, "name": "Absent App", "winget_id": "ST.Absent"}]
        w.set_catalog(raw_cat)
        w.machine = None
        check("The first check waits until the agent has read the installed apps (about 10 minutes after it starts), "
              "and never while a job runs", w.check_updates("test") is False and w.upd["running"] is False)
        w.set_machine_apps([{"key": "m64:list", "name": "List App", "version": "1.0", "scope": "machine"},
                            {"key": "m64:file", "name": "File App", "version": "3.1", "scope": "machine"},
                            {"key": "m64:fresh", "name": "Fresh App", "version": "7.0", "scope": "machine"},
                            {"key": f"u:{sid}:mine", "name": "Mine App", "version": "4.0", "scope": "user"}])
        w.current = {"id": 1, "kind": "install"}
        busy = w.check_updates("test")
        w.current = None
        started = w.check_updates("test")
        for _ in range(50):
            if not w.upd["running"]:
                break
            time.sleep(0.1)
        rep_ = w.update_report() or {}
        got_rows = sorted((r["app_id"], r["sid"], r["installed"], r["available"]) for r in rep_.get("rows", []))
        check("The check asks winget list about apps for everyone, winget show about apps in a person's profile, and an "
              "installer file is newer when IT's version is",
              busy is False and started is True and asked and asked[0] == (["ST.Fresh", "ST.List"], ["ST.Mine"])
              and got_rows == [(1, "", "1.0", "1.2"), (2, "", "3.1", "3.2"), (3, sid, "4.0", "5.0")]
              and ag.next["heartbeat"] == 0.0, f"{asked} {got_rows}")
        w.update_report_sent(rep_)
        check("What it found goes once with the next heartbeat, and is kept for the IO Store app",
              w.update_report() is None and {k: v for k, v in (w.update_for(3, me["sid"]) or {}).items() if k != "seen"} ==
              {"app_id": 3, "sid": sid, "installed": "4.0", "available": "5.0"} and w.update_for(3, "S-1-5-21-9") is None)
        mono = time.monotonic()
        first_ask = w.check_updates("the person asked", 600)
        while w.upd["running"]:
            time.sleep(0.05)
        second_ask = w.check_updates("the person asked", 600)
        check("Check now by the person: at once, then not again within 10 minutes; the next daily check is a day later",
              first_ask is True and second_ask is False and w.upd["next"] - mono > 23 * 3600)
        asked.clear()
        w.state["policy"] = dict(pol, updates={"check_hours": 24, "check_after_utc": _utc(5)})
        w.it_asked_updates()
        while w.upd["running"]:
            time.sleep(0.05)
        w.it_asked_updates()
        check("IT's Check all laptops now: the agent checks once more at once, not again for the same request",
              len(asked) == 1, str(len(asked)))

        w.upd["next"] = time.monotonic() + 9 * 3600
        w.set_catalog(raw_cat)                        # the same list again: nothing to check
        same = w.upd["next"] - time.monotonic() > 8 * 3600
        w.set_catalog(raw_cat + [{"id": 6, "name": "New App", "winget_id": "ST.New", "updates": "auto"}])
        soon = w.upd["next"] - time.monotonic() <= 61
        agent_src = (Path(args.agent_src) / "iostore_agent" / "agent.py").read_text(encoding="utf-8")
        check("IT adds or changes an IO Store app: the agent reads the list at once and checks for updates a minute "
              "later (not at the next daily check)", same and soon and "self.refresh_catalog()" in agent_src)

        api = AppApi(ag, w)
        w.state["store_installed"] = {}
        when = _utc(3 * 1440)
        apps = [appapi._app(a) for a in (
            {"id": 1, "name": "List App", "winget_id": "ST.List", "updates": "auto", "version": "",
             "rollout": {"version": "1.2", "when_utc": when, "stopped": False}},
            {"id": 2, "name": "File App", "source": "file", "version": "3.2", "updates": "person"},
            {"id": 4, "name": "Fresh App", "winget_id": "ST.Fresh", "updates": "hold"})]
        w.state["updates_found"]["rows"].append({"app_id": 4, "sid": "", "installed": "7.0", "available": "7.5"})
        listed = {a["id"]: a for a in api._for_app(apps, me["sid"])}
        a1, a2, a4 = listed.get(1, {}), listed.get(2, {}), listed.get(4, {})
        check("The IO Store app: an automatic update says when it comes (no Update button); IT's newer installer gets an "
              "Update button; a held app shows nothing; no install details",
              a1.get("update_auto") is True and a1.get("update") is False and a1.get("update_when") == when
              and a1.get("available_version") == "1.2" and a2.get("update") is True and a2.get("available_version") == "3.2"
              and a4.get("update") is False and a4.get("update_auto") is False
              and not ({"winget_id", "rollout", "from_file", "detect"} & set(a1)), json.dumps(listed)[:400])
        w.upd["asked"] = float("-inf")
        r_chk = api.handle({"v": 1, "op": "check_updates", "data": {}}, me)
        while w.upd["running"]:
            time.sleep(0.05)
        r_chk2 = api.handle({"v": 1, "op": "check_updates", "data": {}}, me)
        check("Check now in the app: started, then 'checked a moment ago' (at most every 2 minutes); the page gets when "
              "it last checked",
              r_chk.get("ok") and r_chk.get("started") is True and r_chk2.get("started") is False
              and r_chk2.get("updates", {}).get("checked_utc") and r_chk2["updates"].get("running") is False, f"{r_chk} {r_chk2}")

        # ------------------------------------------------------------ the pages
        js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
        win = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
        pjs = panelsrc.source()      # the panel's React source (src/server/panel-src)
        check("The IO Store app: Updates for you and updates on their way (with their date), Check now asks the agent",
              all(x in js for x in ('call("check_updates")', "updates on their way", "update_auto", "autoWhen(a)",
                                    "Last checked ", "newVersion(a)")) and 'safe_ask("check_updates"' in win)
        check("The panel: Updates in the IO Store form, the version found and Give to everyone now, Settings App updates "
              "with Check all laptops now, the laptop page says when it checked",
              all(x in pjs for x in ('update_rule: s.rule || "auto"', "Give to everyone now", "/release",
                                     '{ key: "updates", label: "App updates"', "/api/admin/updates/check-now",
                                     "Checked for newer versions ", "update_found")))
        check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js, win, pjs)))
    finally:
        with db.tx() as c:
            for did in devs:
                c.execute("UPDATE requests SET status='cancelled' WHERE device_id=? AND status IN ('waiting','approved')", (did,))
                c.execute("UPDATE jobs SET status='cancelled' WHERE status IN ('queued','sent') AND device_id=?", (did,))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), did))
                c.execute("DELETE FROM app_updates WHERE device_id=?", (did,))
            for aid in made_apps:
                c.execute("UPDATE store_apps SET active=0, stage='testing' WHERE id=?", (aid,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        db.set_setting(updates.KEY, json.dumps(keep_rules, sort_keys=True), "self-test")
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6n self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import winact, wingettext
    from iostore_agent.local import AgentFiles
    from iostore_app import pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    exe = winact.find_winget()
    check("winget is on this PC", bool(exe), exe or "not found")
    if exe:
        code, out = winact._run([exe, "list", "--upgrade-available", "--source", "winget", "--accept-source-agreements",
                                 "--disable-interactivity"], 600, keep=winact.WHOLE)
        got = wingettext.parse_upgrades(out)
        rows = got["rows"]
        check("winget's real list of apps with a newer version is read (a table, or 'nothing to update')",
              got["table"] or got["none"], f"code {code}, {len(rows)} app(s)"
              + (": " + ", ".join(f"{r['id']} {r['version']} -> {r['available']}" for r in rows[:5]) if rows else "")
              + ("" if got["table"] or got["none"] else " | winget printed: " + " / ".join(out.splitlines()[:6])[:400]))
        ids = [r["id"] for r in rows if not r["cut"]][:4]
        res = winact.check_updates(ids + ["7zip.7zip"], [])
        check("The agent's check finds the same apps winget lists", res.get("ok") is True
              and all(i.lower() in res.get("found", {}) for i in ids),
              f"{len(res.get('found') or {})} found in {res.get('seconds')} s" + ("" if ids else " (nothing to update on this PC)"))
        probe = ids[0] if ids else "7zip.7zip"
        res2 = winact.check_updates([], [probe])
        check("winget show gives the newest version (used for apps only in a person's profile)",
              res2.get("ok") is True and bool(res2.get("newest", {}).get(probe.lower())),
              f"{probe}: {res2.get('newest', {}).get(probe.lower())}")

    # the agent on this PC, end to end: Check now, then the server hears what it found
    files = AgentFiles(args.agent_data)
    did = (files.config() or {}).get("device_id")
    before = time.strftime(ISO, time.gmtime())

    def ask(op, data=None, timeout=30):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
    ask("store", {"fresh": True}, 60)         # the agent gets the IO Store list with each app's update rule
    r = ask("check_updates")
    for _ in range(12):                       # the agent may still be reading the installed apps after its restart
        if not r.get("ok") or r.get("started") or (r.get("updates") or {}).get("running"):
            break
        time.sleep(15)
        r = ask("check_updates")
    st = r.get("updates") or {}
    for _ in range(120):                      # winget may need a few minutes the first time
        if r.get("ok") and not st.get("running") and st.get("checked_utc", "") >= before:
            break
        time.sleep(3)
        st = (ask("store", {"fresh": True}, 60).get("updates") or {})
    check("The agent on this PC checks for updates when asked (Check now on the Updates page)",
          r.get("ok") is True and st.get("checked_utc", "") >= before and st.get("ok") is True,
          r.get("error") or f"checked {st.get('checked_utc')}, {st.get('message') or 'fine'}")
    seen = None
    for _ in range(30):
        row = q(db, "SELECT updates_checked_utc, updates_note FROM devices WHERE id=?", did) if did else []
        if row and (row[0]["updates_checked_utc"] or "") >= before:
            seen = row[0]
            break
        time.sleep(2)
    found = q(db, "SELECT a.name, u.installed_version, u.available_version FROM app_updates u JOIN store_apps a "
                  "ON a.id=u.store_app_id WHERE u.device_id=?", did) if did else []
    check("The server got what it found with the next heartbeat", seen is not None and not seen["updates_note"],
          (", ".join(f"{f['name']} {f['installed_version']} -> {f['available_version']}" for f in found) or
           "no IO Store app has a newer version here") if seen else "not reported within a minute")
    return finish(db, "Step 6n self-test B")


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
