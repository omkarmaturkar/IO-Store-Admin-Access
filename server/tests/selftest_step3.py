"""Step 3 self-test: the admin panel screens and their data.

    python tests\\selftest_step3.py --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data --real-base http://127.0.0.1:8600

It runs against the DEMO server (made-up people and laptops). Make fresh demo
data first (Run-Step3 does this): the made-up admin time runs out after about
20 minutes, and then two checks fail.

It makes temporary IT accounts (selftest-...), uses them, and removes them at
the end. It also checks that the real server answers and asks for sign-in.
"""

from __future__ import annotations

import argparse
import re
import secrets
import sys
import json
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, demo, enroll, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import ISO, SCHEMA_VERSION, Database  # noqa: E402
from selftest_step2 import RESULTS, Client, check  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8601")
    ap.add_argument("--data", required=True)
    ap.add_argument("--real-base", default="")
    args = ap.parse_args()

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("This self-test changes data, so it only runs against the demo data folder.")
        return 2
    tag = secrets.token_hex(3)
    users = {
        "owner": (f"selftest-owner-{tag}", "owner"),
        "approver": (f"selftest-approver-{tag}", "approver"),
        "viewer": (f"selftest-viewer-{tag}", "viewer"),
    }
    pw = {k: "St-" + secrets.token_urlsafe(18) for k in users}
    for k, (name, role) in users.items():
        security.create_user(db, name, f"Self Test {k}", role, pw[k])
    made_name = f"selftest-made-{tag}"

    try:
        run_checks(args, cfg, db, users, pw, made_name)
    finally:
        with db.tx() as c:
            names = [n for n, _ in users.values()] + [made_name]
            for name in names:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by IN "
                          "(SELECT id FROM it_users WHERE username=?)", (name,))
                c.execute("DELETE FROM it_users WHERE username=?", (name,))
        check("Temporary accounts removed", True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"Step 3 self-test: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test",
                 details={"passed": passed, "failed": failed})
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def get_text(base: str, path: str, cookie: str | None):
    """GET a page or file. The headers answer get() without caring about upper or lower case."""
    req = urllib.request.Request(base + path, headers={"Cookie": f"io_session={cookie}"} if cookie else {})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def run_checks(args, cfg, db, users, pw, made_name):
    base = args.base.rstrip("/")

    # ---------------------------------------------------------------- sign in as the three roles
    owner = Client(base)
    st, _, js = owner.login(users["owner"][0], pw["owner"])
    check("Owner signs in to the demo server", st == 200)
    approver = Client(base)
    approver.login(users["approver"][0], pw["approver"])
    viewer = Client(base)
    viewer.login(users["viewer"][0], pw["viewer"])

    st, _, js = owner.call("GET", "/api/auth/me")
    check("Demo server says it is the demo", st == 200 and js.get("demo") is True)

    # ---------------------------------------------------------------- pages and files
    st, hdrs, body = get_text(base, "/", owner.cookie)
    check("Panel page loads after sign-in", st == 200 and b"/assets/panel.js" in body)
    st, _, body = get_text(base, "/assets/panel.js", None)
    check("Panel script is served", st == 200 and b"IO Store + Admin Access - admin panel" in body)
    st, _, _ = get_text(base, "/assets/home.js", None)
    check("Old Step 2 check page is gone", st == 404)
    st, _, body = get_text(base, "/signin", None)
    st2, _, sjs = get_text(base, "/assets/signin.js", None)    # the React sign-in page is drawn by its script
    check("Sign-in page explains the username", st == 200 and b"/assets/signin.js" in body and st2 == 200
          and b"userHint" in sjs and b"Not your full name or email" in sjs)

    # ---------------------------------------------------------------- summary cards
    st, _, s = owner.call("GET", "/api/admin/summary")
    ok = st == 200 and s["people"] == 13 and s["laptops"] == 13
    check("Summary counts people and laptops", ok, f"{s.get('people')} people, {s.get('laptops')} laptops" if s else "")
    check("Summary counts waiting requests and admin time",
          s and s["waiting"]["count"] == 4 and s["admin_now"]["count"] == 2,
          f"{s['waiting']['count']} waiting, {s['admin_now']['count']} admin now" if s else "")
    check("Summary shows the newest open alert, and counts new and acknowledged ones",
          s and s["alerts"]["count"] == 4 and s["alerts"]["acknowledged"] == 1
          and "support1" in (s["alerts"]["last"] or {}).get("summary", ""), str(s and s["alerts"]))

    # ---------------------------------------------------------------- the alert list (one row per problem per laptop)
    st, _, al = owner.call("GET", "/api/admin/alerts")
    rows = {r["title"]: r for r in (al or {}).get("rows", [])}
    blocked = [r for r in rows.values() if r["kind"] == "blocked"]
    check("Alerts: one row per problem per laptop; open ones first, then the one being handled",
          st == 200 and al["total"] == 5 and [r["status"] for r in al["rows"]] == ["open"] * 4 + ["acknowledged"]
          and al["counts"]["open"] == 4 and al["counts"]["acknowledged"] == 1, str(al and al["counts"]))
    check("Alerts: the same problem again is counted, not listed again", blocked and blocked[0]["count"] == 3,
          str(blocked and blocked[0]["count"]))
    st, _, res = owner.call("GET", "/api/admin/alerts?view=resolved")
    auto = [r for r in (res or {}).get("rows", []) if r["resolved_how"] == "auto"]
    check("Alerts: BitLocker on again resolved its alert by itself", auto and "BitLocker" in auto[0]["title"])
    st, _, det = owner.call("GET", f"/api/admin/alerts/{blocked[0]['id'] if blocked else 0}")
    check("Alerts: the details list every event behind it", st == 200 and len(det.get("events", [])) == 3)
    st, _, k = owner.call("GET", "/api/admin/alerts?kind=health&view=all")
    check("Alerts: filter by kind and search work", st == 200 and k["total"] == 2 and all(r["kind"] == "health" for r in k["rows"])
          and owner.call("GET", "/api/admin/alerts?q=Meera")[2]["total"] == 1)
    one = rows.get("Defender is off", {}).get("id", 0)
    stv, _, _ = viewer.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "acknowledge"})
    sta, _, ja = approver.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "acknowledge", "note": "Calling him"})
    stb, _, _ = approver.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "acknowledge"})
    st1, _, j1 = owner.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "resolve", "note": "Turned on again"})
    st2, _, _ = owner.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "resolve"})
    stx, _, _ = owner.call("POST", "/api/admin/alerts/action", {"ids": [one] * 0, "action": "resolve"})
    st3, _, _ = owner.call("POST", "/api/admin/alerts/action", {"ids": [one], "action": "reopen"})
    after = owner.call("GET", f"/api/admin/alerts/{one}")[2]
    logged = [e["type"] for e in owner.call("GET", "/api/admin/events?category=it&limit=10")[2]["events"]]
    check("Alerts: a viewer only looks; acknowledge, resolve (with a note) and reopen work once each, and are logged",
          stv == 403 and sta == 200 and stb == 409 and st1 == 200 and st2 == 409 and stx == 400 and st3 == 200
          and after["status"] == "open" and after["note"] == "Turned on again"
          and {"ALERT_ACKNOWLEDGED", "ALERT_RESOLVED", "ALERT_REOPENED"} <= set(logged),
          f"{stv} {sta} {stb} {st1} {st2} {stx} {st3}")
    ids_ = [r["id"] for r in al["rows"][:2]]
    stm, _, jm = owner.call("POST", "/api/admin/alerts/action", {"ids": ids_, "action": "resolve", "note": "checked"})
    owner.call("POST", "/api/admin/alerts/action", {"ids": ids_, "action": "reopen"})
    check("Alerts: several can be resolved at once", stm == 200 and jm.get("changed") == 2)

    # ---------------------------------------------------------------- the Activity page for many laptops
    st, _, lp = owner.call("GET", "/api/admin/activity/laptops")
    check("Activity by laptop: every laptop with activity, the ones with red alerts first",
          st == 200 and lp["total"] == 13 and lp["rows"][0]["alerts"] >= 1
          and all(a["alerts"] >= b["alerts"] for a, b in zip(lp["rows"], lp["rows"][1:])), str(lp and lp["total"]))
    st, _, lq = owner.call("GET", "/api/admin/activity/laptops?q=Meera&sort=recent")
    check("Activity by laptop: search and order work", st == 200 and lq["total"] == 1 and lq["sort"] == "recent")
    st, _, p1 = owner.call("GET", "/api/admin/events?limit=5&total=1")
    st2_, _, p2 = owner.call("GET", f"/api/admin/events?limit=5&total=1&before={p1['events'][-1]['seq']}")
    st3_, _, p0 = owner.call("GET", f"/api/admin/events?limit=5&total=1&after={p2['events'][0]['seq']}")
    check("Activity events: pages of a set size with the total and counts per kind; Older and Newer work",
          st == 200 and p1["total"] >= 60 and p1["kinds"]["all"] == p1["total"] and len(p2["events"]) == 5
          and p2["events"][0]["seq"] < p1["events"][-1]["seq"] and [e["seq"] for e in p0["events"]] == [e["seq"] for e in p1["events"]],
          f"{p1.get('total')} events")
    hid = owner.call("GET", "/api/admin/events?category=changes&limit=50")[2]
    hid2 = owner.call("GET", "/api/admin/events?category=changes&limit=50&hidden=1")[2]
    check("Windows' own changes (its tips tasks) are hidden until asked for, and counted",
          hid["hidden_count"] >= 6 and not any(e["hidden"] for e in hid["events"])
          and sum(1 for e in hid2["events"] if e["hidden"]) >= 6, f"{hid['hidden_count']} hidden")

    # ---------------------------------------------------------------- people list
    st, _, d = owner.call("GET", "/api/admin/people")
    check("People list returns everyone", st == 200 and d["total"] == 13 and len(d["rows"]) == 13)
    check("People list counts each filter",
          d and d["counts"] == {"all": 13, "admin_now": 2, "waiting": 3, "alerts": 5, "offline": 3, "no_agent": 1},
          str(d and d["counts"]))
    check("People with a red alert are listed first", d and d["rows"][0]["alert"] is True, d and d["rows"][0]["name"])
    st, _, d = owner.call("GET", "/api/admin/people?filter=admin_now")
    check("Filter 'Admin time now' works",
          st == 200 and len(d["rows"]) == 2 and all(r["admin"]["state"] == "active" for r in d["rows"]))
    st, _, d = owner.call("GET", "/api/admin/people?filter=offline")
    check("Filter 'Offline' works", st == 200 and len(d["rows"]) == 3 and not any(r["online"] for r in d["rows"]))
    st, _, d = owner.call("GET", "/api/admin/people?q=vikram")
    check("Search by name works", st == 200 and len(d["rows"]) == 1 and len(d["rows"][0]["devices"]) == 2)
    st, _, d = owner.call("GET", "/api/admin/people?q=IOTPL359")
    check("Search by laptop name works", st == 200 and len(d["rows"]) == 1 and d["rows"][0]["name"] == "Karan Deshmukh")
    st, _, d = owner.call("GET", "/api/admin/people?limit=5&offset=10")
    check("Pages of the list work", st == 200 and d["total"] == 13 and len(d["rows"]) == 3)
    st, _, d = viewer.call("GET", "/api/admin/people")
    check("Viewer can see the people list", st == 200 and d["total"] == 13)

    ids = {r["name"]: r["id"] for r in owner.call("GET", "/api/admin/people")[2]["rows"]}
    rohan, aditya, vikram = ids["Rohan Mehta"], ids["Aditya Joshi"], ids["Vikram Nair"]

    # ---------------------------------------------------------------- one person
    st, _, p = owner.call("GET", f"/api/admin/people/{rohan}")
    check("Person page data loads", st == 200 and p["name"] == "Rohan Mehta" and len(p["devices"]) == 1)
    check("Running admin time is shown with time left",
          p and p["admin"]["state"] == "active" and 0 < p["admin"]["minutes_left"] <= 40, p and p["admin"].get("text"))
    check("Laptop health is shown", p and p["devices"][0]["health"].get("defender", {}).get("on") is True)
    st, _, _ = owner.call("GET", "/api/admin/people/999999")
    check("Unknown person gives 404", st == 404)

    st, _, d = owner.call("GET", f"/api/admin/people/{rohan}/events?category=apps")
    types = {e["type"] for e in d["events"]} if d else set()
    check("Log filter 'Apps' shows only app events",
          st == 200 and types and all(t.startswith(("SOFTWARE_", "STORE_")) for t in types), ", ".join(sorted(types)))
    st, _, d = owner.call("GET", f"/api/admin/people/{aditya}/events?category=alerts")
    check("Log filter 'Alerts' shows only red alerts",
          st == 200 and d["events"] and all(e["severity"] == "alert" for e in d["events"]))
    st, _, d = owner.call("GET", f"/api/admin/people/{rohan}/events?limit=3")
    st2, _, d2 = owner.call("GET", f"/api/admin/people/{rohan}/events?limit=3&before={d['events'][-1]['seq']}")
    check("'Show older activity' continues where the list stopped",
          st2 == 200 and d2["events"] and d2["events"][0]["seq"] < d["events"][-1]["seq"])
    marked = [e for e in owner.call("GET", f"/api/admin/people/{rohan}/events?category=programs")[2]["events"]]
    check("Programs opened during admin time are marked",
          marked and all(e["details"].get("admin_time") is True for e in marked))
    st, _, d = owner.call("GET", "/api/admin/events?category=alerts")
    check("Alerts page lists alerts with person and laptop",
          st == 200 and d["events"] and d["events"][0]["person_name"] == "Aditya Joshi" and d["events"][0]["device_name"])

    rohan_dev = owner.call("GET", f"/api/admin/people/{rohan}")[2]["devices"][0]["id"]
    st, _, d = owner.call("GET", f"/api/admin/devices/{rohan_dev}/apps")
    node = [r for r in (d or {}).get("rows", []) if r["name"] == "Node.js"]
    check("A laptop's installed apps show how each app got there",
          st == 200 and node and node[0]["source_text"] == "By hand, during admin time")
    st, _, d = owner.call("GET", f"/api/admin/devices/{rohan_dev}/apps?q=node")
    check("Installed apps search on a laptop works", st == 200 and d["total"] == 1)
    st, _, _ = owner.call("GET", f"/api/admin/people/{vikram}/apps")
    st2, _, _ = owner.call("GET", "/api/admin/apps")
    check("Apps are shown per laptop only (no list of all apps)", st == 404 and st2 == 404)

    # ---------------------------------------------------------------- CSV download
    audit.record(db, "SOFTWARE_INSTALLED", "=HYPERLINK(\"http://example.invalid\",\"click\")", actor="self-test",
                 person_id=rohan, details={"note": "formula test"})
    st, hdrs, body = get_text(base, f"/api/admin/people/{rohan}/events.csv", owner.cookie)
    text = body.decode("utf-8", "replace")
    check("Log downloads as CSV",
          st == 200 and "text/csv" in hdrs.get("Content-Type", "") and text.startswith("\ufeffNumber,")
          and "attachment" in hdrs.get("Content-Disposition", ""))
    check("CSV cells cannot run as Excel formulas", "'=HYPERLINK" in text and ",=HYPERLINK" not in text)
    st, _, d = owner.call("GET", "/api/admin/events?type=LOG_DOWNLOADED&limit=1")
    check("CSV download is recorded in the log", st == 200 and d["events"] and d["events"][0]["person_id"] == rohan
          and "Rohan Mehta" in d["events"][0]["summary"])
    st, _, _ = get_text(base, "/api/admin/people/999999/events.csv", owner.cookie)
    check("CSV of an unknown person gives 404", st == 404)

    # ---------------------------------------------------------------- "Can ask for admin time"
    st, _, _ = viewer.call("POST", f"/api/admin/people/{vikram}/admin-time", {"allowed": False})
    check("Viewer cannot change admin time (403)", st == 403)
    st, _, _ = owner.call("POST", f"/api/admin/people/{vikram}/admin-time", {"allowed": False}, csrf=False)
    check("Change without the page token is refused (403)", st == 403)
    st, _, _ = owner.call("POST", f"/api/admin/people/{vikram}/admin-time", {"allowed": "no"})
    check("Wrong value is refused (400)", st == 400)
    st, _, _ = approver.call("POST", f"/api/admin/people/{vikram}/admin-time", {"allowed": False})
    p = owner.call("GET", f"/api/admin/people/{vikram}")[2]
    check("Approver can turn admin time off", st == 200 and p["admin_time_allowed"] is False)
    st, _, _ = approver.call("POST", f"/api/admin/people/{vikram}/admin-time", {"allowed": True})
    p = owner.call("GET", f"/api/admin/people/{vikram}")[2]
    ev = owner.call("GET", f"/api/admin/people/{vikram}/events?limit=2")[2]["events"]
    check("Turning it back on works and is recorded",
          st == 200 and p["admin_time_allowed"] is True and ev[0]["type"] == "PERSON_CHANGED")

    # ---------------------------------------------------------------- IT accounts
    st, _, _ = viewer.call("GET", "/api/admin/it-users")
    check("Viewer cannot see IT accounts (403)", st == 403)
    st, _, _ = approver.call("POST", "/api/admin/it-users",
                             {"username": made_name, "display_name": "x", "role": "viewer", "password": "Long-Enough-Pass-1"})
    check("Approver cannot add IT accounts (403)", st == 403)
    st, _, js = owner.call("POST", "/api/admin/it-users",
                           {"username": made_name, "display_name": "Made By Test", "role": "viewer", "password": "short"})
    check("Short password is refused (400)", st == 400, (js or {}).get("error", ""))
    made_pw = "Made-" + secrets.token_urlsafe(16)
    st, _, js = owner.call("POST", "/api/admin/it-users",
                           {"username": made_name, "display_name": "Made By Test", "role": "viewer", "password": made_pw})
    check("Owner adds an IT account", st == 200 and js.get("id"))
    made_id = (js or {}).get("id")
    st, _, _ = owner.call("POST", "/api/admin/it-users",
                          {"username": made_name, "display_name": "Again", "role": "viewer", "password": made_pw})
    check("The same username twice is refused (400)", st == 400)
    made = Client(base)
    check("New account can sign in", made.login(made_name, made_pw)[0] == 200)
    st, _, js = owner.call("POST", f"/api/admin/it-users/{made_id}", {"role": "approver"})
    check("Owner changes the role", st == 200 and js["user"]["role"] == "approver")
    new_pw = "New-" + secrets.token_urlsafe(16)
    st, _, _ = owner.call("POST", f"/api/admin/it-users/{made_id}", {"password": new_pw})
    check("Owner sets a new password", st == 200 and Client(base).login(made_name, new_pw)[0] == 200)
    st, _, _ = made.call("GET", "/api/auth/me")
    check("Setting a password signs the person out everywhere", st == 401)
    st, _, js = owner.call("POST", f"/api/admin/it-users/{made_id}", {"active": False})
    st2 = Client(base).login(made_name, new_pw)[0]
    check("Turned-off account cannot sign in", st == 200 and st2 in (401, 403), f"sign-in answered {st2}")
    me_id = owner.call("GET", "/api/auth/me")[2]["user"]["id"]
    st, _, _ = owner.call("POST", f"/api/admin/it-users/{me_id}", {"active": False})
    st2, _, _ = owner.call("POST", f"/api/admin/it-users/{me_id}", {"role": "viewer"})
    check("You cannot turn off or demote your own account", st == 400 and st2 == 400)
    st, _, js = owner.call("GET", "/api/admin/it-users")
    names = [u["username"] for u in (js or {}).get("users", [])]
    check("IT account list shows the accounts", st == 200 and made_name in names and users["owner"][0] in names)

    # ---------------------------------------------------------------- laptop codes
    st, _, _ = approver.call("POST", "/api/admin/enroll-codes", {"label": "x", "uses": 1, "days": 1})
    check("Approver cannot make laptop codes (403)", st == 403)
    st, _, c = owner.call("POST", "/api/admin/enroll-codes", {"label": "Self-test code", "uses": 2, "days": 1})
    code = (c or {}).get("code", "")
    check("Owner makes a laptop code", st == 200 and re.fullmatch(r"IO(-[A-Z2-7]{4}){4}", code), code[:8] + "...")
    with db.conn() as conn:
        row = conn.execute("SELECT * FROM enroll_codes WHERE id=?", (c["id"],)).fetchone()
        plain_anywhere = any(code in str(v) for v in tuple(row))
    check("Only a fingerprint of the code is stored", row is not None and not plain_anywhere)
    with db.tx() as conn:
        used = enroll.use(conn, code.lower())
    check("A laptop can use the code (typed in any case)", used == c["id"])
    st, _, js = owner.call("POST", f"/api/admin/enroll-codes/{c['id']}/revoke")
    with db.tx() as conn:
        after = enroll.use(conn, code)
    check("A stopped code cannot be used", st == 200 and after is None)
    st, _, js = owner.call("GET", "/api/admin/enroll-codes")
    mine = [x for x in (js or {}).get("codes", []) if x["id"] == c["id"]]
    check("Code list shows the stopped code", st == 200 and mine and mine[0]["state"] != "active", mine and mine[0]["state"])
    st, _, js = owner.call("POST", "/api/admin/enroll-codes", {"label": "", "uses": 999999, "days": 999})
    check("Code limits are kept (most 5000 laptops, 365 days)", st == 200 and js["uses_left"] == 5000)
    owner.call("POST", f"/api/admin/enroll-codes/{js['id']}/revoke")

    # ---------------------------------------------------------------- Overview, Devices, Apps, Activity pages
    st, _, o = owner.call("GET", "/api/admin/overview")
    check("Overview page data loads", st == 200 and o["device_counts"]["all"] == 15 and o["recent"]
          and any(e.get("person_name") for e in o["recent"]))
    st, _, d = owner.call("GET", "/api/admin/devices")
    check("Devices list shows every laptop (agent and Intune)", st == 200 and d["total"] == 15,
          f"{d and d.get('total')} laptops")
    st, _, d = owner.call("GET", "/api/admin/devices?filter=no_agent")
    names = sorted(r["name"] for r in (d or {}).get("rows", []))
    check("Devices filter 'Agent not installed' lists the Intune-only laptops",
          st == 200 and names == ["IOTPL405PC405", "IOTPL409PC409"], ", ".join(names))
    mdm_id = d["rows"][0]["id"] if d and d["rows"] else 0
    st, _, m = owner.call("GET", f"/api/admin/mdm/{mdm_id}")
    st2, _, _ = owner.call("GET", "/api/admin/mdm/999999")
    check("An Intune-only laptop has its own page", st == 200 and m["intune"]["compliance"] and st2 == 404)
    st, _, d = owner.call("GET", "/api/admin/devices?filter=noncompliant")
    check("Devices filter 'Not compliant' uses Intune", st == 200 and d["total"] == 1
          and d["rows"][0]["name"] == "IOTPL371PC371")
    st, _, d = owner.call("GET", "/api/admin/devices?filter=problems")
    check("Devices filter 'Health problems' finds the laptop with a new local account",
          st == 200 and d["total"] == 1 and "new local account" in d["rows"][0]["problems"])
    adi_dev = d["rows"][0]["id"] if d and d["rows"] else 0
    st, _, d = viewer.call("GET", "/api/admin/devices?filter=offline")
    check("Viewer sees the offline laptops", st == 200 and d["total"] == 3)
    st, _, d = owner.call("GET", "/api/admin/devices?q=rahul")
    check("Devices search finds a laptop by its user", st == 200 and d["total"] == 1)
    st, _, dv = owner.call("GET", f"/api/admin/devices/{adi_dev}")
    kinds = {m["kind"] for m in (dv or {}).get("admins", [])}
    check("Laptop page lists the Administrators group with what each member is",
          st == 200 and {"builtin", "entra"} <= kinds, ", ".join(sorted(kinds)))
    check("Laptop page marks the new local account",
          dv and any(a["name"] == "support1" and a["new"] for a in dv.get("accounts", [])))
    st1, _, ev = owner.call("GET", f"/api/admin/devices/{adi_dev}/events?category=alerts")
    st2, _, ap = owner.call("GET", f"/api/admin/devices/{adi_dev}/apps")
    st3, _, _ = owner.call("GET", "/api/admin/devices/999999")
    check("Laptop activity and apps load; unknown laptop gives 404",
          st1 == 200 and ev["events"] and st2 == 200 and ap["total"] > 0 and st3 == 404)
    check("Laptop page shows what Intune knows about it", dv and (dv.get("intune") or {}).get("compliance") == "noncompliant")
    st, _, e = owner.call("GET", "/api/admin/events?q=support1")
    check("Activity search finds matching rows", st == 200 and e["events"]
          and all("support1" in (x["summary"] + x["actor"]).lower() or "support1" in json.dumps(x).lower()
                  for x in e["events"]))
    st, _, e = owner.call("GET", "/api/admin/events?since=2099-01-01T00:00:00Z")
    st2, _, _ = owner.call("GET", "/api/admin/events?since=yesterday")
    check("Activity date range works; a wrong date is refused", st == 200 and e["events"] == [] and st2 == 400)
    st, hdrs, body = get_text(base, "/api/admin/events.csv?category=alerts", owner.cookie)
    text = body.decode("utf-8", "replace")
    st2, _, d = owner.call("GET", "/api/admin/events?type=LOG_DOWNLOADED&limit=1")
    check("Activity downloads as CSV and the download is logged",
          st == 200 and text.startswith("\ufeffNumber,") and "support1" in text and d["events"]
          and "CSV" in d["events"][0]["summary"])

    # ---------------------------------------------------------------- automatic refresh does not keep people signed in
    th = security.token_hash(owner.cookie) if hasattr(security, "token_hash") else None
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime(ISO)
    if th:
        with db.tx() as conn:
            conn.execute("UPDATE sessions SET last_seen_utc=? WHERE token_hash=?", (old, th))
        owner.call("GET", "/api/admin/summary", headers={"X-IO-Background": "1"})
        with db.conn() as conn:
            after_bg = conn.execute("SELECT last_seen_utc FROM sessions WHERE token_hash=?", (th,)).fetchone()[0]
        owner.call("GET", "/api/admin/summary")
        with db.conn() as conn:
            after_fg = conn.execute("SELECT last_seen_utc FROM sessions WHERE token_hash=?", (th,)).fetchone()[0]
        check("Automatic refresh does not count as activity", after_bg == old and after_fg != old)
    else:
        check("Automatic refresh does not count as activity", False, "token_hash not found in security.py")

    # ---------------------------------------------------------------- safety of demo data and the log
    with tempfile.TemporaryDirectory() as tmp:
        try:
            demo.make(Path(tmp) / "data")
            refused = False
        except SystemExit:
            refused = True
    check("Demo data refuses a folder without 'demo' in its name", refused)
    check("Database is at the newest version", db.schema_version() == SCHEMA_VERSION, f"version {db.schema_version()}")
    st, _, js = owner.call("GET", "/api/admin/events/verify")
    check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")

    # ---------------------------------------------------------------- the real server
    if args.real_base:
        real = Client(args.real_base.rstrip("/"))
        st, _, js = real.call("GET", "/api/health")
        check("Real server answers on its own port", st == 200 and js and js.get("ok"), args.real_base)
        st, _, _ = real.call("GET", "/api/admin/people")
        check("Real server asks for sign-in (401)", st == 401)


if __name__ == "__main__":
    sys.exit(main())
