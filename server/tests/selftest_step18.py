"""Self-test for Step 18 (5.0.0-rc.42): known IT accounts, the logo goes home, a program ended at IT's deadline.

    python tests/selftest_step18.py fake --base <demo server> --data <demo data> --agent-src <agent> --app-src <app>
    (on the VM: --server-only, with --agent-src only)

 - Known IT accounts (Settings, Security): an IT owner lists IT's own local accounts on the laptops (Admin of
   Intune / LAPS). "Local account Admin created" and "LAPTOP\\Admin added to Administrators" are then information in
   the activity log, not red alerts; the laptop's page shows the account as IT's own and does not count it as an
   extra admin or a new local account; saving the list resolves the open alerts about those accounts. Still red:
   the same name during admin time, another computer's or a domain's account of that name, any other name, and a
   laptop that only claims it is IT's account.
 - The logo top left goes home: the panel's to the Overview, the IO Store app's to the Store.
 - At IT's deadline a program that is ended is not reported as still open while Windows lists it a moment longer
   (the Step 6z2 B check of rc.41).
The server part runs against the demo data only, with a made-up laptop and account names of its own.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, enroll, knownaccts, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def q(db, sql, *a) -> list[dict]:
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def server_part(args, tag: str) -> None:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent.client import Client
    from iostore_agent.local import AgentFiles

    db = Database(load(args.data))
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        check("The server part runs against the demo data only", False, args.data)
        return
    base = args.base.rstrip("/")
    before = db.get_setting(knownaccts.KEY)
    made_users, devs, alert_ids, sessions = [], [], [], []
    known = f"ItAdm{tag[:5]}"                      # an account name of this test only
    other = f"Other{tag[:5]}"
    pc = f"SELFTEST18-{tag}"
    try:
        name, pw = f"selftest18-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 18 owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        aname, apw = f"selftest18-appr-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, aname, "Self Test 18 approver", "approver", apw))
        appr = PanelClient(base)
        appr.login(aname, apw)

        # ---------------------------------------------------------------- the setting
        bad = []
        for v in ([f"{pc}\\{known}"], ["no/slash"], [f"N{i}" for i in range(11)], "x" * 21):
            st, _, js = owner.call("POST", "/api/admin/settings/known-accounts", {"names": v})
            bad.append((st, js.get("error", "")[:60]))
        st_a, _, _ = appr.call("POST", "/api/admin/settings/known-accounts", {"names": [known]})
        st, _, js = owner.call("POST", "/api/admin/settings/known-accounts", {"names": f"{known}\n{known.lower()}, "})
        st_g, _, s = owner.call("GET", "/api/admin/settings")
        check("Known IT accounts: only an IT owner sets them; a name with the laptop's name, odd letters, more than 10 "
              "or a name over 20 letters are refused in plain words; each name once (any case); Settings shows them",
              all(b[0] == 400 for b in bad) and "without the laptop's name" in bad[0][1] and st_a == 403
              and st == 200 and js.get("names") == [known] and st_g == 200
              and (s.get("known_accounts") or {}).get("names") == [known],
              json.dumps([bad, st_a, st, js.get("names"), s.get("known_accounts")]))

        # ---------------------------------------------------------------- a laptop and its events
        me = {"sid": f"S-1-12-1-9999-18-1-{int(tag, 16)}", "account": f"AzureAD\\SelfTest18{tag}",
              "upn": f"selftest18-{tag.lower()}@example.invalid", "display_name": f"Self Test 18 {tag}"}
        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 18", 1, 1, None, "self-test")["code"],
            "name": pc, "serial": f"ST18{tag}", "model": "Self Test", "os_version": "Windows 11 Pro 24H2",
            "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        devs.append(did)
        audit.selftest_begin(db, did, "Step 18 self-test", 30)
        cl = Client(base, did, key)
        builtin = {"name": f"{pc}\\Administrator", "sid": "S-1-5-21-18-18-18-500"}
        health = {"problems": [], "defender": {"on": True}, "admins": [builtin],
                  "local_accounts": [{"name": "Administrator", "enabled": False}]}
        cl.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": health})   # the baseline

        def send(type_, summary, details):
            uid = uuid.uuid4().hex
            cl.post("/api/agent/events", {"events": [{"uid": uid, "type": type_, "summary": summary,
                                                      "ts_utc": _utc(), "details": details}]})
            row = q(db, "SELECT severity, details FROM events WHERE device_id=? AND type=? ORDER BY seq DESC LIMIT 1",
                    did, type_)
            r = row[0] if row else {}
            return r.get("severity"), json.loads(r.get("details") or "{}")

        sid_k, sid_o = "S-1-5-21-18-18-18-1005", "S-1-5-21-18-18-18-1006"
        a1 = send("CHANGE_ACCOUNT", f"New local account \u201c{known}\u201d created", {"action": "added", "account": known})
        a2 = send("CHANGE_ADMINS", f"{pc}\\{known} added to the Administrators group",
                  {"action": "added", "member": f"{pc}\\{known}", "sid": sid_k})
        check("A known IT account created and added to Administrators is information in the activity log (marked as "
              "IT's own), not a red alert",
              a1[0] == "info" and a1[1].get("known_it_account") == known and a2[0] == "info"
              and a2[1].get("known_it_account") == known, json.dumps([a1, a2]))
        b1 = send("CHANGE_ACCOUNT", f"New local account \u201c{other}\u201d created", {"action": "added", "account": other})
        b2 = send("CHANGE_ADMINS", f"{pc}\\{other} added to the Administrators group",
                  {"action": "added", "member": f"{pc}\\{other}", "sid": sid_o})
        b3 = send("CHANGE_ADMINS", f"OTHERPC\\{known} added to the Administrators group",
                  {"action": "added", "member": f"OTHERPC\\{known}", "sid": "S-1-5-21-77-77-77-1001"})
        b4 = send("CHANGE_ADMINS", f"AzureAD\\{known} added to the Administrators group",
                  {"action": "added", "member": f"AzureAD\\{known}", "sid": "S-1-12-1-77-77-77-77"})
        b5 = send("CHANGE_ADMINS", f"{pc}\\{other} added to the Administrators group",
                  {"action": "added", "member": f"{pc}\\{other}", "sid": sid_o, "known_it_account": other})
        check("Still red alerts: any other name, an account of another computer or of a domain with the same name, and a "
              "laptop that only says it is IT's own account",
              [b[0] for b in (b1, b2, b3, b4, b5)] == ["alert"] * 5 and not b5[1].get("known_it_account"),
              json.dumps([b[0] for b in (b1, b2, b3, b4, b5)]))
        with db.tx() as c:
            sessions.append(c.execute("INSERT INTO admin_sessions(device_id, started_utc, ends_utc) VALUES(?,?,?)",
                                      (did, _utc(-5), _utc(10))).lastrowid)
        c1 = send("CHANGE_ACCOUNT", f"New local account \u201c{known}\u201d created", {"action": "added", "account": known})
        with db.tx() as c:
            c.execute("UPDATE admin_sessions SET ended_utc=?, ends_utc=?, end_reason='self-test' WHERE id=?",
                      (_utc(-20), _utc(-20), sessions[-1]))
        check("During someone's admin time the same name is a red alert (a person with admin rights could make it)",
              c1[0] == "alert" and not c1[1].get("known_it_account"), json.dumps(c1))

        # ---------------------------------------------------------------- the laptop page
        health2 = dict(health, admins=[builtin, {"name": f"{pc}\\{known}", "sid": sid_k}],
                       local_accounts=health["local_accounts"] + [{"name": known, "enabled": True}])
        cl.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": health2})
        st_d, _, d = owner.call("GET", f"/api/admin/devices/{did}")
        adm = {m.get("name"): (m.get("kind"), m.get("flag")) for m in d.get("admins") or []}
        acc = {a.get("name"): (a.get("new"), a.get("it")) for a in d.get("accounts") or []}
        check("The laptop's page shows the known account as IT's own (Administrators and Local accounts); the laptop "
              "does not count as 'extra admin' or 'new local account' for it",
              st_d == 200 and adm.get(f"{pc}\\{known}") == ("it", False) and acc.get(known) == (False, True)
              and "extra admin" not in (d.get("problems") or []) and "new local account" not in (d.get("problems") or []),
              json.dumps([st_d, adm, acc, d.get("problems")]))
        health3 = dict(health2, admins=health2["admins"] + [{"name": f"{pc}\\{other}", "sid": sid_o}])
        cl.post("/api/agent/heartbeat", {"agent_version": "test", "user": me, "health": health3})
        _, _, d3 = owner.call("GET", f"/api/admin/devices/{did}")
        check("Another account added to Administrators still makes it an 'extra admin', marked red",
              "extra admin" in (d3.get("problems") or [])
              and any(m.get("name") == f"{pc}\\{other}" and m.get("flag") for m in d3.get("admins") or []),
              json.dumps(d3.get("problems")))

        # ---------------------------------------------------------------- saving resolves the open alerts
        known2 = f"ItTwo{tag[:5]}"
        with db.tx() as c:
            for akey, kind, title in ((f"account:{known2.lower()}", "account", f"Local account {known2} created"),
                                      (f"admins:{sid_k}-x", "admins", f"{pc}\\{known2} added to Administrators"),
                                      (f"admins:{sid_o}-x", "admins", f"{pc}\\{other} added to Administrators"),
                                      (f"admins:az-{tag}", "admins", f"AzureAD\\{known2} added to Administrators")):
                alert_ids.append(c.execute(
                    "INSERT INTO alerts(akey, kind, device_id, title, status, first_seq, last_seq, first_utc, last_utc) "
                    "VALUES(?,?,?,?, 'open', 0, 0, ?, ?)", (akey, kind, did, title, _utc(), _utc())).lastrowid)
        st, _, js = owner.call("POST", "/api/admin/settings/known-accounts", {"names": [known, known2]})
        rows = {r["id"]: (r["status"], r["resolved_by"], r["resolved_how"]) for r in q(
            db, "SELECT id, status, resolved_by, resolved_how FROM alerts WHERE device_id=?", did)}
        log = q(db, "SELECT summary FROM events WHERE type='SETTINGS_CHANGED' ORDER BY seq DESC LIMIT 1")
        check("Saving the list resolves the open alerts about these accounts on the laptop itself (by the IT owner); an "
              "alert about another name or a domain account stays open; the activity log says how many",
              st == 200 and js.get("resolved") == 2 and rows.get(alert_ids[0], ("",))[0] == "resolved"
              and rows.get(alert_ids[1], ("",))[0] == "resolved" and rows.get(alert_ids[1], ("", "", ""))[2] == "it"
              and rows.get(alert_ids[2], ("",))[0] == "open" and rows.get(alert_ids[3], ("",))[0] == "open"
              and bool(log) and "2 open alert(s)" in log[0]["summary"],
              json.dumps([st, js, {str(k): v for k, v in rows.items()}, log])[:500])
    finally:
        with db.tx() as c:
            if before is None:
                c.execute("DELETE FROM settings WHERE key=?", (knownaccts.KEY,))
            else:
                c.execute("UPDATE settings SET value=? WHERE key=?", (before, knownaccts.KEY))
            for aid in alert_ids:
                c.execute("UPDATE alerts SET status='resolved', resolved_by='self-test', resolved_how='it', "
                          "resolved_utc=? WHERE id=?", (_utc(), aid))
            for d in devs:
                c.execute("UPDATE alerts SET status='resolved', resolved_by='self-test', resolved_how='it', resolved_utc=? "
                          "WHERE device_id=? AND status!='resolved'", (_utc(), d))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), d))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


def closing_part(args) -> None:
    """At IT's deadline a program that was ended is not 'still open' while Windows lists it a moment longer."""
    sys.path.insert(0, args.app_src)
    try:
        from iostore_app import closeapp
    except Exception as exc:  # noqa: BLE001
        check("The IO Store app's closing code loads", False, repr(exc))
        return
    folder = "C:\\Program Files\\Contoso"
    state = {"listed": {11: folder + "\\contoso.exe"}, "ended": False, "after_end": 0}

    def programs():
        if state["ended"]:
            state["after_end"] += 1
            if state["after_end"] > 3:                 # gone after Windows' moment
                return {}
        return dict(state["listed"])

    def end(pid):
        state["ended"] = True
        return True
    slept = []
    r = closeapp.close_programs([folder], force=True, programs=programs, windows=lambda: {11: [1]},
                                post=lambda h: None, end=end, sleep=slept.append, clock=lambda: 0.0, wait_seconds=0)
    check("At IT's deadline a program that was ended is not reported as still open while Windows lists it a moment "
          "longer (it waits up to 5 seconds for it to go)",
          r.get("ended") == ["contoso.exe"] and r.get("still_open") == [] and 0 < len(slept) <= 20, json.dumps([r, len(slept)]))
    state.update({"ended": False, "after_end": -10 ** 6})
    slept.clear()
    r2 = closeapp.close_programs([folder], force=True, programs=programs, windows=lambda: {11: [1]},
                                 post=lambda h: None, end=lambda pid: (state.update(ended=True) or True),
                                 sleep=slept.append, clock=lambda: 0.0, wait_seconds=0)
    check("A program that does not go is still reported (after 5 seconds at most, never for ever)",
          r2.get("still_open") == ["contoso.exe"] and len(slept) == 20, json.dumps([r2, len(slept)]))


def files_part(args) -> None:
    app_ui = Path(args.app_src) / "iostore_app" / "ui"
    shell = read(PANEL / "shell" / "App.tsx")
    css = read(ROOT / "iostore_server" / "web" / "assets" / "app.css")
    built = read(ROOT / "iostore_server" / "web" / "assets" / "panel.js")
    sett = read(PANEL / "pages" / "Settings.tsx")
    if shell:                                       # the panel's source (not on the VM: there its built file)
        check("The panel's logo top left goes to the Overview (a link, with its own name for screen readers)",
              '<a className="brand" href="#/overview"' in shell and "a.brand{" in css
              and '<div className="brand">' not in shell)
        check("The panel: Settings, Security has Known IT accounts on the laptops (IT owners)",
              "function KnownAccounts(" in sett and "/api/admin/settings/known-accounts" in sett
              and "{owner && s ? <KnownAccounts s={s} /> : null}" in sett)
    else:
        check("The panel's built page has the logo link to the Overview and Known IT accounts",
              "#/overview" in built and "/api/admin/settings/known-accounts" in built and "a.brand{" in css)
    if (app_ui / "index.html").is_file():
        html, js, acss = read(app_ui / "index.html"), read(app_ui / "app.js"), read(app_ui / "app.css")
        h = js.find('$("brandHome").addEventListener("click"')
        check("The IO Store app's logo top left goes to the Store (its start; the search is cleared), like the "
              "Microsoft Store",
              '<button type="button" class="brand" id="brandHome"' in html and h > 0
              and 'go("store")' in js[h:h + 300] and 'S.q = ""' in js[h:h + 300] and "button.brand{" in acss)
        ca = read(Path(args.app_src) / "iostore_app" / "closeapp.py")
        check("The changed files are plain ASCII",
              all(all(ord(ch) < 128 for ch in t) for t in (shell, css, sett, html, js, acss, ca,
                                                           read(ROOT / "iostore_server" / "knownaccts.py"))))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--app-src", default=str(ROOT.parent / "app"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    tag = secrets.token_hex(3).upper()
    if args.base and args.data:
        server_part(args, tag)
    if not args.server_only:
        closing_part(args)
    files_part(args)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
