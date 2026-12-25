"""Self-test for Step 21 (server 5.0.0-rc.45): "Admin" is a known IT account as standard, with nothing to set.

    python tests/selftest_step21.py fake --base <demo server> --data <demo data> --agent-src <agent>
    (on the VM: --server-only)

 - Until an IT owner saves a list of their own, the known IT accounts are the standard one: Admin (Intune's local
   administrator). Settings, Security says so.
 - When the server starts with it the first time, the open alerts about Admin are resolved, once (by "IO Store (known
   IT account)"); an alert about another account stays open.
 - A laptop's "LAPTOP\\Admin added to Administrators" is then information, not a red alert; during admin time it
   is still red. A list IT saves replaces the standard one (an empty list too: then Admin is red again).
The server part uses a made-up laptop on the demo data only, and puts the settings back as they were.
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


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _put(db, key, value) -> None:
    with db.tx() as c:
        if value is None:
            c.execute("DELETE FROM settings WHERE key=?", (key,))
        else:
            c.execute("DELETE FROM settings WHERE key=?", (key,))
            c.execute("INSERT INTO settings(key, value, updated_utc, updated_by) VALUES(?,?,?,?)",
                      (key, value, _utc(), "self-test"))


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
    before = {k: db.get_setting(k) for k in (knownaccts.KEY, knownaccts.APPLIED_KEY)}
    made, devs, alert_ids, sessions = [], [], [], []
    pc = f"ST21-{tag}"
    try:
        _put(db, knownaccts.KEY, None)                              # nobody saved a list: the standard one
        _put(db, knownaccts.APPLIED_KEY, None)
        name, pw = f"st21-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made.append(security.create_user(db, name, "Self Test 21 owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        st, _, s = owner.call("GET", "/api/admin/settings")
        ka = s.get("known_accounts") or {}
        check("With no list saved, the known IT accounts are the standard one: Admin (Settings, Security says so)",
              st == 200 and ka.get("names") == ["Admin"] and ka.get("standard") is True
              and knownaccts.names(db) == ["Admin"] and knownaccts.is_standard(db), json.dumps([st, ka]))

        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 21", 1, 1, None, "self-test")["code"],
            "name": pc, "serial": f"ST21{tag}", "model": "Self Test", "os_version": "Windows 11 Pro 24H2",
            "agent_version": "test", "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        devs.append(did)
        audit.selftest_begin(db, did, "Step 21 self-test", 30)
        with db.tx() as c:
            for akey, kind, title in (("account:admin", "account", "Local account Admin created"),
                                      (f"admins:s-1-5-21-21-{tag}", "admins", f"{pc}\\Admin added to Administrators"),
                                      (f"admins:s-1-5-21-22-{tag}", "admins", f"{pc}\\Other{tag} added to Administrators")):
                alert_ids.append(c.execute(
                    "INSERT INTO alerts(akey, kind, device_id, title, status, first_seq, last_seq, first_utc, last_utc) "
                    "VALUES(?,?,?,?, 'open', 0, 0, ?, ?)", (akey, kind, did, title, _utc(), _utc())).lastrowid)
        n1 = knownaccts.apply_standard(db)
        n2 = knownaccts.apply_standard(db)
        with db.conn() as c:
            rows = {r["id"]: (r["status"], r["resolved_by"]) for r in c.execute(
                "SELECT id, status, resolved_by FROM alerts WHERE device_id=?", (did,))}
        check("At the start the open alerts about Admin are resolved once, by IO Store (known IT account); an alert "
              "about another account stays open",
              n1 >= 2 and n2 == 0 and rows.get(alert_ids[0]) == ("resolved", "IO Store (known IT account)")
              and rows.get(alert_ids[1], ("",))[0] == "resolved" and rows.get(alert_ids[2], ("",))[0] == "open"
              and db.get_setting(knownaccts.APPLIED_KEY) == "1", json.dumps([n1, n2, {str(k): v for k, v in rows.items()}]))

        cl = Client(base, did, key)
        cl.post("/api/agent/heartbeat", {"agent_version": "test", "health": {"problems": [], "admins": [],
                                                                           "local_accounts": []}})

        def send(member, sid):
            cl.post("/api/agent/events", {"events": [{"uid": uuid.uuid4().hex, "type": "CHANGE_ADMINS",
                                                      "summary": f"{member} added to the Administrators group",
                                                      "ts_utc": _utc(), "details": {"action": "added", "member": member,
                                                                                    "sid": sid}}]})
            with db.conn() as c:
                r = c.execute("SELECT severity, details FROM events WHERE device_id=? AND type='CHANGE_ADMINS' "
                              "ORDER BY seq DESC LIMIT 1", (did,)).fetchone()
            return (r["severity"], json.loads(r["details"] or "{}").get("known_it_account")) if r else (None, None)
        a = send(f"{pc}\\Admin", "S-1-5-21-21-21-21-1001")
        with db.tx() as c:
            sessions.append(c.execute("INSERT INTO admin_sessions(device_id, started_utc, ends_utc) VALUES(?,?,?)",
                                      (did, _utc(-5), _utc(10))).lastrowid)
        b = send(f"{pc}\\Admin", "S-1-5-21-21-21-21-1001")
        with db.tx() as c:
            c.execute("UPDATE admin_sessions SET ended_utc=?, ends_utc=?, end_reason='self-test' WHERE id=?",
                      (_utc(-20), _utc(-20), sessions[-1]))
        st_e, _, js = owner.call("POST", "/api/admin/settings/known-accounts", {"names": ""})
        c_ = send(f"{pc}\\Admin", "S-1-5-21-21-21-21-1001")
        check("A laptop's LAPTOP\\Admin added to Administrators is information with the standard list; during admin time "
              "it is a red alert; after IT saves an empty list it is a red alert again (IT's list replaces the standard)",
              a == ("info", "Admin") and b[0] == "alert" and st_e == 200 and js.get("names") == [] and c_[0] == "alert",
              json.dumps([a, b, st_e, js, c_]))
    finally:
        for k, v in before.items():
            _put(db, k, v)
        with db.tx() as c:
            for d in devs:
                c.execute("UPDATE alerts SET status='resolved', resolved_by='self-test', resolved_how='it', "
                          "resolved_utc=? WHERE device_id=? AND status!='resolved'", (_utc(), d))
                c.execute("UPDATE selftests SET ended_utc=? WHERE ended_utc IS NULL AND device_id=?", (_utc(), d))
                c.execute("UPDATE devices SET status='retired' WHERE id=?", (d,))
            for uid in made:
                c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


def files_part() -> None:
    app = read(ROOT / "iostore_server" / "app.py")
    k = read(ROOT / "iostore_server" / "knownaccts.py")
    sett = read(PANEL / "pages" / "Settings.tsx")
    check("The server resolves the standard account's open alerts when it starts, and logs it",
          "knownaccts.apply_standard, db" in app and 'STANDARD = ["Admin"]' in k and "(the standard;" in app)
    if sett:
        check("The panel: Known IT accounts says when the standard list (Admin) is used",
              "(the standard: Admin, Intune's local administrator)" in sett)
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (app, k, sett)))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    tag = secrets.token_hex(3).upper()
    if args.base and args.data:
        server_part(args, tag)
    files_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
