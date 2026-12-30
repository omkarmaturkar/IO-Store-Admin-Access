"""Self-test for Step 10.5 (5.0.0-rc.52): the action is where the thing is shown.

    python tests/selftest_step27.py fake      (on the VM too: --server-only; no server needed)

 - Admin time: End now and Change time wherever running admin time is shown (the person's page, the laptop's page,
   both quick views, Users and its Admin time now view with End all, the Overview), not only on Approvals.
 - A waiting request: Decide, one click to that request, wherever "Waiting for you" is shown.
 - Install an app: IT installs an IO Store app on a laptop (its page, the quick view) or on ticked laptops, as SYSTEM,
   without the person asking; kept as an approved request and in the activity log; refused when it is already
   there or being installed, when every licence is in use, or for a one-person app with nobody signed in.
 - Alerts (N) on the laptop's page, the person's page and the quick view.
A throw-away database is used; nothing else is changed.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, approvals, audit, people, views  # noqa: E402
from iostore_server.db import ISO, Database  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def _pub() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def _app(c, name: str, scope: str = "machine", licences=None, stage: str = "live") -> int:
    now = _utc()
    cols = {r[1] for r in c.execute("PRAGMA table_info(store_apps)")}
    data = {"name": name, "publisher": "Self-test", "category": "Utilities", "description": "", "version": "1.0",
            "source": "winget", "winget_id": "SelfTest." + name.replace(" ", ""), "needs_approval": 0, "active": 1,
            "created_utc": now, "updated_utc": now, "scope": scope, "licences": licences, "stage": stage}
    data = {k: v for k, v in data.items() if k in cols}
    keys = ", ".join(data)
    return int(c.execute(f"INSERT INTO store_apps({keys}) VALUES({', '.join('?' for _ in data)})",
                         tuple(data.values())).lastrowid)


def server_part(tmp: Path) -> None:
    db = Database(tmp / "t.db")
    db.migrate()
    now = _utc()
    with db.tx() as c:
        pid = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                            ("st27@example.com", "Self Test 27", now, now)).lastrowid)
        f = {"name": "ST27-A", "serial": "SN27A", "model": "Test", "os_version": "10.0.26100", "agent_version": "5.0.0-rc.51",
             "public_key": _pub()}
        a, _, _, _ = agentapi.put_device(c, f, "127.0.0.1", now)
        f2 = dict(f, name="ST27-B", serial="SN27B", public_key=_pub())
        b, _, _, _ = agentapi.put_device(c, f2, "127.0.0.1", now)
        health = {"signed_in": {"sid": "S-1-12-1-27", "account": "AzureAD\\SelfTest27", "upn": "st27@example.com"}}
        c.execute("UPDATE devices SET person_id=?, last_seen_utc=?, health_json=? WHERE id=?", (pid, now, json.dumps(health), a))
        c.execute("UPDATE devices SET person_id=?, last_seen_utc=?, health_json='{}' WHERE id=?", (pid, now, b))
        zoom = _app(c, "Zoom Test")
        mine = _app(c, "Personal Test", scope="user")
        one = _app(c, "One Licence Test", licences=1)

    r1 = approvals.install_by_it(db, a, zoom, "Self Test IT")
    with db.conn() as c:
        req = dict(c.execute("SELECT * FROM requests WHERE id=?", (r1["request_id"],)).fetchone())
        job = dict(c.execute("SELECT * FROM jobs WHERE id=?", (r1["job_id"],)).fetchone())
        ev = c.execute("SELECT summary FROM events WHERE type='STORE_INSTALL_BY_IT' AND device_id=?", (a,)).fetchone()
    errors = []
    for args in ((a, zoom), (b, mine), (a, 99999)):
        try:
            approvals.install_by_it(db, args[0], args[1], "Self Test IT")
            errors.append("installed")
        except approvals.RequestError as exc:
            errors.append(exc.status)
    approvals.install_by_it(db, a, one, "Self Test IT")
    try:
        approvals.install_by_it(db, b, one, "Self Test IT")
        lic = "installed"
    except approvals.RequestError as exc:
        lic = exc.message[:20]
    r_user = approvals.install_by_it(db, a, mine, "Self Test IT")
    with db.conn() as c:
        sid = json.loads(c.execute("SELECT payload FROM jobs WHERE id=?", (r_user["job_id"],)).fetchone()["payload"]).get("user_sid")
    check("Install an app: IT installs an IO Store app on a laptop as SYSTEM (an install job), kept as an approved request "
          "(by IT) and in the activity log",
          job["kind"] == "install" and job["status"] == "queued" and req["status"] == "approved"
          and req["decided_by"] == "Self Test IT" and "Installed by IT" in req["reason"] and ev is not None
          and "Zoom Test" in ev["summary"], json.dumps([job["kind"], req["status"], ev["summary"] if ev else None]))
    check("... refused when it is already being installed there, for a one-person app with nobody signed in, for an app "
          "not in the IO Store, and when every licence is in use; a one-person app goes to the person signed in",
          errors == [409, 409, 404] and lic.startswith("All 1 licences") and sid == "S-1-12-1-27",
          json.dumps([errors, lic, sid]))

    with db.tx() as c:
        sess = int(c.execute("INSERT INTO admin_sessions(device_id, person_id, started_utc, ends_utc) VALUES(?,?,?,?)",
                             (a, pid, _utc(-5), _utc(25))).lastrowid)
    lst = people.people_list(db, "admin_now")
    row = next((r for r in lst["rows"] if r["id"] == pid), {})
    det = views.device_detail(db, a)
    per = people.person_detail(db, pid)
    check("Running admin time carries what End now and Change time need, on Users, the person's page and the laptop's page",
          row.get("admin", {}).get("session_id") == sess and (det.get("admin_session") or {}).get("id") == sess
          and per["admin"].get("session_id") == sess, json.dumps([row.get("admin"), det.get("admin_session")]))
    approvals.end_now(db, sess, "Self Test IT")
    with db.tx() as c:
        c.execute("UPDATE admin_sessions SET ended_utc=? WHERE id=?", (_utc(), sess))
        rid = int(c.execute("INSERT INTO requests(kind, person_id, device_id, minutes_asked, reason, status, created_utc) "
                            "VALUES('admin_time',?,?,15,'need it','waiting',?)", (pid, b, _utc())).lastrowid)
    row2 = next((r for r in people.people_list(db, "waiting")["rows"] if r["id"] == pid), {})
    audit.record(db, "HEALTH_PROBLEM", "Defender is off on ST27-A", severity="alert", device_id=a, person_id=pid,
                 details={"off": ["defender"]})
    check("A waiting request carries its number (Decide: one click); the laptop and the person pages count their open alerts",
          row2.get("admin", {}).get("request_id") == rid and views.device_detail(db, a)["open_alerts"] == 1
          and people.person_detail(db, pid)["open_alerts"] == 1, json.dumps(row2.get("admin")))


def source_part() -> None:
    app = read(ROOT / "iostore_server" / "app.py")
    check("The server: Install an app on one laptop and on ticked laptops",
          '"/api/admin/devices/{did:int}/install"' in app and 'action == "install"' in app
          and "approvals.install_by_it(db, did, app_id, actor)" in app)
    from iostore_server import app as appmod
    check("IO Store's own update file can be uploaded (a large file, like an installer: the server's limit and nginx's)",
          "/api/admin/self-update/upload" in appmod.UPLOAD_PATHS and "/api/admin/store/files" in appmod.UPLOAD_PATHS)
    tmpl = ROOT.parent.parent / "tools" / "step7" / "nginx-site.conf.tmpl"
    if tmpl.exists():
        t = read(tmpl)
        i = t.find("location = /api/admin/self-update/upload {")
        check("... nginx lets the update file through (its own size limit, passed on as it arrives)",
              i > 0 and "client_max_body_size @@UPLOAD_LIMIT_MB@@m;" in t[i:i + 400] and "proxy_request_buffering off;" in t[i:i + 400])
    panel = ROOT / "panel-src"
    if not panel.exists():
        return
    at = read(panel / "lib" / "admintime.tsx")
    pages = {n: read(panel / "pages" / f"{n}.tsx") for n in ("Users", "Person", "Device", "Devices", "Overview")}
    drawer = read(panel / "shell" / "Drawer.tsx")
    check("End now and Change time wherever running admin time is shown: Users, the person's page, the laptop's page, "
          "the quick views, the Overview; End all on Users",
          "export function AdminTimeActions(" in at and "export function EndAllAdminTime(" in at
          and all("<AdminTimeActions" in pages[n] for n in ("Users", "Person", "Device", "Overview"))
          and drawer.count("<AdminTimeActions") >= 2 and "<EndAllAdminTime" in pages["Users"])
    check("Install an app on the laptop's page, the quick view and ticked laptops; Decide next to waiting requests; "
          "Alerts (N) buttons",
          "export function useInstallApp(" in at and "installApp({ deviceIds: [d.id]" in pages["Device"]
          and "installApp({ deviceIds: [d.id]" in drawer and "installApp({ deviceIds: liveIds" in pages["Devices"]
          and '"#/approvals?r=" + r.admin.request_id' in pages["Users"] and '"#/approvals?r=" + r.id' in pages["Person"]
          and '"Alerts (" + d.open_alerts' in pages["Device"] and '"Alerts (" + p.open_alerts' in pages["Person"])


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default="")
    p.add_argument("--server-only", action="store_true")
    p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        server_part(Path(tmp))
    source_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
