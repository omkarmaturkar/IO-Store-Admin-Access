"""Step 4 self-test: the agent API on the server, and the real agent on this PC.

Part A (fake laptop, on the DEMO server):
    python tests\\selftest_step4.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
        --agent-src C:\\IOStore\\src\\agent

Part B (this PC's test agent, on the test copy of the server data; Windows only):
    python tests\\selftest_step4.py laptop --data C:\\IOStore\\dev\\test-data --agent-data C:\\IOStore\\dev\\test-agent-data
        --agent-src C:\\IOStore\\src\\agent

Part A makes a made-up laptop (SELFTEST-...) and person in the demo data. Part B
reads what this PC's agent sent, and makes one harmless scheduled task
(\\IOStoreSelfTest-...) that it deletes again, to see that changes are found.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, enroll, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402


def finish(db: Database, label: str) -> int:
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"{label}: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test",
                 details={"passed": passed, "failed": failed})
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import changes
    from iostore_agent.client import Client, ServerError, signing_text
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    name = f"SELFTEST-{tag}"
    upn = f"selftest-{tag.lower()}@example.invalid"
    user_sid = f"S-1-12-1-1111-2222-3333-{int(tag, 16)}"
    owner_name, owner_pw = f"selftest-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
    security.create_user(db, owner_name, "Self Test owner", "owner", owner_pw)
    panel = PanelClient(base)
    panel.login(owner_name, owner_pw)

    def code(uses=1):
        return enroll.create(db, "self-test", uses, 1, None, "self-test")["code"]

    def outbox_count():
        with db.conn() as c:
            return c.execute("SELECT COUNT(*) FROM alerts_outbox").fetchone()[0]

    def events_of(device_id, type_=None):
        sql, params = "SELECT * FROM events WHERE device_id=?", [device_id]
        if type_:
            sql += " AND type=?"
            params.append(type_)
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql + " ORDER BY seq", params).fetchall()]

    key = Ed25519PrivateKey.generate()
    pub = AgentFiles.public_key_b64(key)
    plain = Client(base)

    def register(code_text, laptop=name, public=pub):
        try:
            return plain.post("/api/agent/register", {"code": code_text, "name": laptop, "serial": "ST" + tag,
                                                      "model": "Self Test Model", "os_version": "Windows 11 Pro 24H2",
                                                      "agent_version": "test", "public_key": public}, signed=False), None
        except ServerError as exc:
            return None, exc

    try:
        # ------------------------------------------------------------ registration
        _r, err = register("IO-AAAA-BBBB-CCCC-DDDD")
        check("Wrong laptop code is refused", err is not None and err.status == 403 and err.code == "bad_code")
        _r, err = register(code(), laptop="bad name!")
        check("Laptop name with odd characters is refused", err is not None and err.status == 400)
        reg, err = register(code())
        check("Laptop registers with a laptop code", reg is not None and reg.get("device_id"), err.message if err else "")
        if not reg:
            return finish(db, "Step 4 self-test A")
        did = int(reg["device_id"])
        agent = Client(base, did, key)
        c2 = code()
        _r, err = register(c2)
        with db.conn() as c:
            left = c.execute("SELECT uses_left FROM enroll_codes WHERE code_hash=?", (enroll._hash(c2),)).fetchone()[0]
        check("A laptop that is reporting cannot be registered again (409)",
              err is not None and err.status == 409 and left == 1, f"code uses left {left}")
        _r, err = register("IO-AAAA-BBBB-CCCC-DDDD")
        check("Without a valid code nothing is told about the laptop name", err is not None and err.code == "bad_code")

        # ------------------------------------------------------------ signatures
        try:
            plain.post("/api/agent/heartbeat", {}, signed=False)
            st = 200
        except ServerError as exc:
            st = exc.status
        check("Unsigned report is refused (401)", st == 401)

        health_ok = {"windows": "11 Pro 24H2", "model": "Self Test Model",
                     "defender": {"on": True, "updated": "today"}, "bitlocker": {"on": True, "status": "on"},
                     "firewall": {"on": True}, "disk_free_gb": 100, "disk_total_gb": 237,
                     "admins": [{"sid": "S-1-5-21-1-2-3-500", "name": "PC\\Administrator"},
                                {"sid": "S-1-12-1-9-9-9-9", "name": "S-1-12-1-9-9-9-9"}],
                     "local_accounts": [{"name": "Administrator", "enabled": False}], "problems": []}
        user = {"account": f"AzureAD\\SelfTest{tag}", "sid": user_sid, "upn": upn, "display_name": f"Self Test {tag}"}
        hb = agent.post("/api/agent/heartbeat", {"agent_version": "test", "user": user, "health": health_ok})
        check("Signed heartbeat is accepted", hb.get("ok") is True and hb.get("heartbeat_seconds") == 60)
        with db.conn() as c:
            person = c.execute("SELECT * FROM people WHERE upn=?", (upn,)).fetchone()
            dev = c.execute("SELECT * FROM devices WHERE id=?", (did,)).fetchone()
        check("The signed-in person is added and linked to the laptop",
              person is not None and dev["person_id"] == person["id"] and person["display_name"] == f"Self Test {tag}")
        pid = person["id"] if person else 0
        types = [e["type"] for e in events_of(did)]
        check("First report logs 'online' and a health check", "LAPTOP_ONLINE" in types and "HEALTH_OK" in types)

        body = json.dumps({"health": health_ok}).encode()
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        sig = base64.b64encode(key.sign(signing_text("POST", "/api/agent/heartbeat", ts, nonce, body))).decode()
        hdr = {"Content-Type": "application/json", "X-IO-Device": str(did), "X-IO-Time": ts, "X-IO-Nonce": nonce,
               "X-IO-Signature": sig}
        import urllib.error
        import urllib.request

        def raw_post(data: bytes, headers: dict) -> int:
            req = urllib.request.Request(base + "/api/agent/heartbeat", data=data, method="POST", headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    return r.status
            except urllib.error.HTTPError as exc:
                return exc.code

        check("A changed report is refused (signature no longer matches)",
              raw_post(json.dumps({"health": {}}).encode(), hdr) == 401)
        first = raw_post(body, hdr)
        again = raw_post(body, hdr)
        check("The same signed report cannot be sent twice", first == 200 and again == 401, f"{first} then {again}")
        check("A refused report is logged once", "LAPTOP_REFUSED" in [e["type"] for e in events_of(did)])
        other = Client(base, did, Ed25519PrivateKey.generate())
        try:
            other.post("/api/agent/heartbeat", {"health": health_ok})
            st = 200
        except ServerError as exc:
            st = exc.status
        check("A report signed with another key is refused", st == 401)
        late = Client(base, did, key)
        late.clock_offset = -1000
        late.post("/api/agent/heartbeat", {"health": health_ok, "user": user})
        check("A laptop with a wrong clock is told the server time and then accepted", abs(late.clock_offset) < 10,
              f"offset now {late.clock_offset} s")

        # ------------------------------------------------------------ installed apps
        apps = [{"key": f"m64:app{i}", "name": f"Test App {i}", "version": "1.0", "publisher": "Self Test",
                 "install_date": "2026-01-01", "scope": "machine"} for i in range(30)]
        r1 = agent.post("/api/agent/inventory", {"apps": apps})
        check("First app list is saved without one row per app", r1.get("first") is True and r1.get("count") == 30
              and "SOFTWARE_INSTALLED" not in [e["type"] for e in events_of(did)])
        apps2 = [a for a in apps if a["key"] != "m64:app0"]
        apps2[0] = dict(apps2[0], version="2.0")
        apps2.append({"key": f"u:{user_sid}:newapp".lower(), "name": "User App", "version": "3.1", "publisher": "X",
                      "install_date": "", "scope": "user"})
        r2 = agent.post("/api/agent/inventory", {"apps": apps2})
        evs = events_of(did)
        check("Changes in the app list are logged (installed, removed, updated)",
              r2.get("added") == 1 and r2.get("removed") == 1 and r2.get("updated") == 1
              and any(e["type"] == "SOFTWARE_INSTALLED" and "User App" in e["summary"] for e in evs)
              and any(e["type"] == "SOFTWARE_REMOVED" and "Test App 0" in e["summary"] for e in evs)
              and any(e["type"] == "SOFTWARE_UPDATED" for e in evs))
        st, _, js = panel.call("GET", f"/api/admin/devices/{did}/apps?q=User%20App")
        check("Panel shows how a new app got there",
              st == 200 and js["rows"] and js["rows"][0]["source_text"] == "By the user, without admin rights")
        try:
            agent.post("/api/agent/inventory", {"apps": apps * 140})
            st = 200
        except ServerError as exc:
            st = exc.status
        check("A far too long app list is refused", st == 413)

        # ------------------------------------------------------------ changes from the laptop
        before = outbox_count()
        e_acc = changes.event("CHANGE_ACCOUNT", "New local account \u201csupport9\u201d created",
                              {"action": "added", "account": "support9"})
        e_task = changes.event("CHANGE_TASK", "New scheduled task: \\SelfTest", {"action": "added", "task": "\\SelfTest"})
        e_bad = changes.event("SOMETHING_ELSE", "not allowed", {})
        r3 = agent.post("/api/agent/events", {"events": [e_acc, e_task, e_bad]})
        check("Change events are saved; unknown kinds are skipped", r3.get("saved") == 2 and r3.get("skipped") == 1)
        with db.conn() as c:
            row = c.execute("SELECT severity FROM events WHERE device_id=? AND type='CHANGE_ACCOUNT' ORDER BY seq DESC",
                            (did,)).fetchone()
        check("A new local account is a red alert and goes to Teams",
              row is not None and row["severity"] == "alert" and outbox_count() == before + 1)
        r4 = agent.post("/api/agent/events", {"events": [e_acc]})
        check("An event sent twice is saved once", r4.get("saved") == 0 and r4.get("skipped") == 1)

        # ------------------------------------------------------------ health changes
        before = outbox_count()
        off = dict(health_ok, defender={"on": False, "updated": "today"})
        agent.post("/api/agent/heartbeat", {"health": off, "user": user})
        agent.post("/api/agent/heartbeat", {"health": off, "user": user})
        probs = [e for e in events_of(did, "HEALTH_PROBLEM")]
        check("Defender turned off is one red alert (not one per report)",
              len(probs) == 1 and probs[0]["severity"] == "alert" and outbox_count() == before + 1)
        agent.post("/api/agent/heartbeat", {"health": health_ok, "user": user})
        check("Defender back on is logged", any("on again" in e["summary"] for e in events_of(did, "HEALTH_OK")))
        extra = dict(health_ok, admins=health_ok["admins"] + [{"sid": user_sid, "name": f"AzureAD\\SelfTest{tag}"}])
        agent.post("/api/agent/heartbeat", {"health": extra, "user": user})
        st, _, p = panel.call("GET", f"/api/admin/people/{pid}")
        h = (p or {}).get("devices", [{}])[0].get("health", {})
        check("Panel shows the signed-in person as an extra member of Administrators",
              st == 200 and h.get("extra_admins") == [f"AzureAD\\SelfTest{tag}"], str(h.get("extra_admins")))
        check("Panel shows who is signed in", (h.get("signed_in") or {}).get("upn") == upn)

        # ------------------------------------------------------------ remove and register again
        st, _, _ = panel.call("POST", f"/api/admin/devices/{did}/remove")
        try:
            agent.post("/api/agent/heartbeat", {"health": health_ok})
            code_seen = "accepted"
        except ServerError as exc:
            code_seen = exc.code
        check("A removed laptop's reports are refused", st == 200 and code_seen == "removed", code_seen)
        key2 = Ed25519PrivateKey.generate()
        reg2, err = register(code(), public=AgentFiles.public_key_b64(key2))
        ok2 = reg2 is not None and int(reg2["device_id"]) == did
        if ok2:
            Client(base, did, key2).post("/api/agent/heartbeat", {"health": health_ok, "user": user})
        check("A removed laptop can register again and keeps its history", ok2, err.message if err else "")

        # ------------------------------------------------------------ registration limit (last: it blocks for 10 min)
        statuses = []
        for i in range(12):
            _r, err = register("IO-ZZZZ-ZZZZ-ZZZZ-ZZZZ", laptop=f"SELFTEST-X{i}-{tag}")
            statuses.append(err.status if err else 200)
        check("Many wrong laptop codes from one address are blocked (429)", statuses[-1] == 429, str(statuses[-4:]))

        st, _, js = panel.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")
    finally:
        with db.tx() as c:
            c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by IN "
                      "(SELECT id FROM it_users WHERE username=?)", (owner_name,))
            c.execute("DELETE FROM it_users WHERE username=?", (owner_name,))
    return finish(db, "Step 4 self-test A (fake laptop)")


# =========================================================================== Part B
def laptop(args) -> int:
    import os
    sys.path.insert(0, args.agent_src)
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    files = AgentFiles(args.agent_data)
    acfg = files.config()
    check("Agent is registered", files.registered(), f"{acfg.get('name')} number {acfg.get('device_id')}")
    if not files.registered():
        return finish(db, "Step 4 self-test B (this PC)")
    did = int(acfg["device_id"])

    def device():
        with db.conn() as c:
            return dict(c.execute("SELECT * FROM devices WHERE id=?", (did,)).fetchone() or {})

    from iostore_server.db import parse_utc
    from datetime import datetime, timezone

    def age_seconds(d) -> float:
        seen = parse_utc(d.get("last_seen_utc"))
        return (datetime.now(timezone.utc) - seen).total_seconds() if seen else 1e9

    # Every wait below counts its looks (a look every few seconds) instead of reading the clock: when the laptop
    # sleeps in the middle, the clock jumps over the sleep but the count does not, so the agent still gets its
    # full time after the laptop wakes up (it reports within a minute of waking).
    started = datetime.now(timezone.utc)
    dev = device()
    for _ in range(30):                      # up to 150 seconds of the laptop being awake
        if (parse_utc(dev.get("last_seen_utc")) and parse_utc(dev["last_seen_utc"]) >= started.replace(microsecond=0)
                and dev.get("health_json")):
            break
        time.sleep(5)
        dev = device()
    check("Server has this PC", dev.get("name") == os.environ.get("COMPUTERNAME", "").upper(), dev.get("name", ""))
    check("This PC's agent is reporting now", age_seconds(dev) < 180,
          f"last report {int(age_seconds(dev))} s ago" if dev.get("last_seen_utc") else "no report")
    health = json.loads(dev.get("health_json") or "{}")
    for part in ("defender", "bitlocker", "firewall"):
        v = health.get(part)
        check(f"Health: {part} was read", isinstance(v, dict) and v.get("on") is not None,
              "on" if (v or {}).get("on") else ("OFF" if isinstance(v, dict) else "missing"))
    check("Health: Administrators members were read", isinstance(health.get("admins"), list),
          f"{len(health.get('admins') or [])} member(s)")
    signed = health.get("signed_in") or {}
    with db.conn() as c:
        person = c.execute("SELECT * FROM people WHERE id=?", (dev.get("person_id"),)).fetchone() \
            if dev.get("person_id") else None
    check("The signed-in person was found by work email", person is not None and "@" in person["upn"],
          person["upn"] if person else f"signed in: {signed.get('account')} (no work email found)")
    problems = health.get("problems") or []
    check("The agent could read every part", not problems, "; ".join(problems)[:300])

    apps = 0
    for _ in range(48):                      # up to 240 seconds of the laptop being awake
        with db.conn() as c:
            apps = c.execute("SELECT COUNT(*) FROM device_apps WHERE device_id=?", (did,)).fetchone()[0]
        if apps:
            break
        time.sleep(5)
    check("Installed apps list arrived", apps >= 5, f"{apps} apps")

    # a harmless scheduled task, made and deleted, must show up as two changes
    task = f"IOStoreSelfTest-{secrets.token_hex(3)}"
    flags = 0x08000000

    def wait_for(text: str, seconds: int = 180) -> float | None:
        """Ask the agent to check now; return after how many seconds (of the laptop being awake) the change reached
        the server."""
        files.set_flag()
        for look in range(seconds // 3):
            with db.conn() as c:
                row = c.execute("SELECT 1 FROM events WHERE device_id=? AND type='CHANGE_TASK' AND summary LIKE ?",
                                (did, f"%{text}%")).fetchone()
            if row:
                return float(look * 3)
            time.sleep(3)
        return None

    def agent_report() -> None:
        """What the agent itself says, shown when a change did not arrive."""
        st = files.state()
        print(f"      agent: last check {st.get('last_scan_utc') or 'never'}, last answer from the server "
              f"{st.get('last_ok_utc') or 'never'}, events waiting to be sent {files.outbox_count()}")
        if st.get("last_error"):
            print(f"      agent: last problem {str(st['last_error'])[:300]}")
        log_file = files.log_dir / "agent.log"
        try:
            lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            print(f"      agent log could not be read: {exc}")
            return
        keep = [x for x in lines if any(k in x for k in ("WARNING", "ERROR", "Problem", "change(s) found",
                                                         "Check requested", "took", "starting"))]
        print(f"      last lines of {log_file}:")
        for x in keep[-15:]:
            print(f"        {x[:220]}")

    made = subprocess.run(["schtasks", "/Create", "/TN", task, "/TR", "cmd.exe /c exit 0", "/SC", "ONCE",
                           "/ST", "23:59", "/F"], capture_output=True, text=True, creationflags=flags)
    check("Test scheduled task made", made.returncode == 0, (made.stdout + made.stderr).strip()[:200])
    took = wait_for(f"New scheduled task: \\{task}") if made.returncode == 0 else None
    check("The agent found the new scheduled task", took is not None,
          f"after {int(took)} s" if took is not None else "not within 3 minutes")
    if took is None:
        agent_report()
    gone = subprocess.run(["schtasks", "/Delete", "/TN", task, "/F"], capture_output=True, text=True,
                          creationflags=flags)
    check("Test scheduled task deleted", gone.returncode == 0, (gone.stdout + gone.stderr).strip()[:200])
    took = wait_for(f"removed: \\{task}") if gone.returncode == 0 else None
    check("The agent found that it was removed", took is not None,
          f"after {int(took)} s" if took is not None else "not within 3 minutes")
    if took is None:
        agent_report()
    return finish(db, "Step 4 self-test B (this PC)")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", default="http://127.0.0.1:8601")
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    b = sub.add_parser("laptop")
    b.add_argument("--data", required=True)
    b.add_argument("--agent-data", required=True)
    b.add_argument("--agent-src", required=True)
    args = ap.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
