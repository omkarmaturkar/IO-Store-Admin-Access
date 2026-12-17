"""Step 5 self-test: IO Store, approvals, jobs for the agent, and admin time.

Part A (a made-up laptop, on the DEMO server):
    python tests\\selftest_step5.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
        --agent-src C:\\IOStore\\src\\agent

Part B (this PC's real agent, on the REAL server; Windows only, PowerShell as administrator):
    python tests\\selftest_step5.py laptop --data C:\\IOStore\\dev\\data --agent-data C:\\IOStore\\dev\\agent-data

Part B asks this PC's agent to check in; starts harmless copies of ping.exe named anydesk.exe (a remote-support
app: the agent must leave it running) and systemreset.exe ("Reset this PC": the agent must stop it at once);
and gives admin time to the built-in Guest account, which is turned off and cannot sign in, then ends it
(Guest must be removed from Administrators again, and nobody else). These show up in the activity log as real
events: a red alert for the stopped program and for Guest in Administrators.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, approvals, audit, enroll, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, now_utc, utc_in  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402


def wait(fn, seconds: float, step: float = 2.0):
    end = time.time() + seconds
    while True:
        value = fn()
        if value or time.time() >= end:
            return value
        time.sleep(step)


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import changes
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if not (row and row["value"] == "1"):
        print("Part A changes data, so it only runs against the demo data.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users = []

    def it_user(role):
        name, pw = f"selftest-{role}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, f"Self Test {role}", role, pw))
        cl = PanelClient(base)
        cl.login(name, pw)
        return cl

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    owner, approver, viewer = it_user("owner"), it_user("approver"), it_user("viewer")
    key = Ed25519PrivateKey.generate()
    try:
        # registered directly (not over the network): the Step 4 test blocks this address for new registrations
        # for 10 minutes on purpose, when it checks that many wrong laptop codes are refused
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 5", 1, 1, None, "self-test")["code"], "name": f"SELFTEST5-{tag}",
            "serial": "ST5" + tag, "model": "Self Test", "os_version": "Windows 11 Pro 24H2", "agent_version": "test",
            "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        agent = Client(base, did, key)
        upn = f"selftest5-{tag.lower()}@example.invalid"
        user = {"account": f"AzureAD\\SelfTest5{tag}", "sid": f"S-1-12-1-5555-6666-7777-{int(tag, 16)}", "upn": upn,
                "display_name": f"Self Test 5 {tag}"}
        health = {"admins": [{"sid": "S-1-5-21-1-2-3-500", "name": "PC\\Administrator"}],
                  "local_accounts": [{"name": "Administrator", "enabled": False}], "problems": []}
        hb = agent.post("/api/agent/heartbeat", {"agent_version": "test", "user": user, "health": health})
        check("The heartbeat answer carries the program rules (remote-support apps allowed) and the jobs waiting",
              hb.get("policy", {}).get("version", 0) >= 2 and "systemreset.exe" in hb["policy"]["reset_tools"]
              and not hb["policy"].get("remote_control") and hb.get("jobs_waiting") == 0
              and hb.get("admin_session") is None)

        # ------------------------------------------------------------ the catalog
        def add(cl, **body):
            data = {"name": f"ST App {tag}", "category": "Utilities", "source": "winget", "winget_id": "7zip.7zip",
                    "needs_approval": False}
            data.update(body)
            res = cl.call("POST", "/api/admin/store/apps", data)
            if res[0] == 200:     # a new app is tested first (Step 6g); this test publishes it at once
                owner.call("POST", f"/api/admin/store/apps/{res[2]['app']['id']}/stage",
                           {"stage": "live", "untested_ok": True})
            return res

        st_a, _, _ = add(approver)
        st_v, _, _ = add(viewer)
        check("Only an IT owner changes the store (approver and viewer 403)", st_a == 403 and st_v == 403)
        bad = [add(owner, winget_id="has space")[0], add(owner, category="Games")[0],
               add(owner, source="file", file_sha256="0" * 64)[0], add(owner, needs_approval="yes")[0],
               add(owner, name="")[0]]
        check("Wrong catalog values are refused", bad == [400] * 5, bad)
        st, _, js = add(owner)
        free_app = js.get("app", {})
        check("An IT owner adds a winget app that installs without approval", st == 200 and free_app.get("needs_approval") is False)
        st, _, _ = add(owner, winget_id="Other.Id")
        check("Two apps with the same name are refused", st == 400)
        st, _, js = add(owner, name=f"ST Approve {tag}", winget_id="Bad.Package", needs_approval=True)
        paid_app = js.get("app", {})
        check("An app that needs IT approval is added", st == 200 and paid_app.get("needs_approval") is True)

        def upload(data: bytes, name: str, cl=owner):
            req = urllib.request.Request(base + "/api/admin/store/files", data=data, method="POST", headers={
                "Content-Type": "application/octet-stream", "X-File-Name": name, "X-CSRF-Token": cl.csrf or "",
                "Cookie": f"io_session={cl.cookie}"})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read() or b"{}")

        msi = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + secrets.token_bytes(40000)
        st1, up = upload(msi, f"selftest-{tag}.msi")
        st2, up2 = upload(msi, f"selftest-{tag}.msi")
        st3, _ = upload(b"not a windows program" * 10, f"selftest-{tag}.exe")
        st4, _ = upload(msi, "../../evil.bat")
        st5, _ = upload(msi, f"selftest-{tag}.msi", cl=approver)
        check("An installer upload is checked: fingerprint kept, a non-installer and odd names refused, owners only",
              st1 == 200 and len(up.get("sha256", "")) == 64 and up2.get("already_there") and st3 == 400 and st4 == 400
              and st5 == 403, f"{st1} {st3} {st4} {st5}")
        st, _, js = add(owner, name=f"ST File {tag}", source="file", file_sha256=up.get("sha256", ""), winget_id="")
        file_app = js.get("app", {})
        check("An app from an uploaded .msi is added", st == 200 and file_app.get("file_name") == f"selftest-{tag}.msi")
        st, _, js = add(owner, name=f"ST Exe {tag}", source="file",
                        file_sha256=upload(b"MZ" + secrets.token_bytes(3000), f"st-{tag}.exe")[1].get("sha256", ""),
                        winget_id="")
        check("An .exe without silent install options is refused", st == 400 and "silent" in js.get("error", ""))
        st1, _, js1 = add(owner, name=f"ST Msi2 {tag}", source="file", file_sha256=up.get("sha256", ""), winget_id="",
                          install_args="/norestart, /quite")
        st2, _, js2 = add(owner, name=f"ST Msi3 {tag}", source="file", file_sha256=up.get("sha256", ""), winget_id="",
                          install_args="ALLUSERS=1 INSTALLDIR=\"C:\\Program Files\\ST\"")
        check("For an .msi, extra switches (and commas) are refused with an explanation; properties are fine",
              st1 == 400 and "/qn /norestart" in js1.get("error", "") and st2 == 200, js1.get("error", "")[:80])

        # ------------------------------------------------------------ icons
        def icon_upload(data: bytes, cl=owner):
            req = urllib.request.Request(base + "/api/admin/store/icons", data=data, method="POST", headers={
                "Content-Type": "application/octet-stream", "X-CSRF-Token": cl.csrf or "", "Cookie": f"io_session={cl.cookie}"})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read() or b"{}")

        def png(w, h):
            import struct
            import zlib
            raw = b"".join(b"\x00" + b"\x40\x80\xc0" * w for _ in range(h))

            def chunk(t, d):
                return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
            return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

        st_ok, ic = icon_upload(png(64, 64))
        bad = [icon_upload(png(200, 60))[0], icon_upload(png(12, 12))[0], icon_upload(b"<svg onload=alert(1)>")[0],
               icon_upload(png(64, 64), cl=approver)[0]]
        check("An icon must be a square picture of a sane size (PNG, JPG, ICO, WEBP); owners only",
              st_ok == 200 and len(ic.get("sha256", "")) == 64 and bad == [400, 400, 400, 403], bad)
        st, _, js = owner.call("POST", f"/api/admin/store/apps/{free_app['id']}", {
            **{k: free_app[k] for k in ("name", "publisher", "description", "category", "source", "winget_id",
                                        "install_args", "version", "needs_approval")}, "icon_sha256": ic.get("sha256", "")})
        st2, _, _ = owner.call("POST", f"/api/admin/store/apps/{free_app['id']}", {
            **{k: free_app[k] for k in ("name", "publisher", "category", "source", "winget_id", "needs_approval")},
            "icon_sha256": "f" * 64})
        check("An app gets an icon; an icon that was not uploaded is refused",
              st == 200 and js["app"]["icon_sha256"] == ic.get("sha256") and st2 == 400)
        free_app = js.get("app", free_app)
        req = urllib.request.Request(base + "/store-icons/" + ic.get("sha256", ""),
                                     headers={"Cookie": f"io_session={viewer.cookie}"})
        with urllib.request.urlopen(req, timeout=30) as r:
            served = (r.status, r.headers.get("Content-Type"), r.headers.get("X-Content-Type-Options"), r.read())
        try:
            urllib.request.urlopen(base + "/store-icons/" + ic.get("sha256", ""), timeout=30)
            anon = 200
        except urllib.error.HTTPError as exc:
            anon = exc.code
        check("The panel shows icons to signed-in IT only, as pictures (not as pages)",
              served[0] == 200 and served[1] == "image/png" and served[2] == "nosniff" and served[3] == png(64, 64)
              and anon == 401)
        cat = agent.post("/api/agent/store", {})
        names = [a["name"] for a in cat.get("apps", [])]
        check("The laptop sees the store, without install details (no options, commands or files)",
              free_app.get("name") in names and all(not ({"install_args", "setup_commands", "cleanup_commands",
                                                           "uninstall_commands", "file_sha256"} & set(a))
                                                    for a in cat["apps"]))
        with tempfile.TemporaryDirectory() as tmp:
            try:
                agent.download("/api/agent/icon", {"sha256": ic.get("sha256", "")}, Path(tmp) / "i.png", ic.get("sha256", ""),
                               300_000)
                got = (Path(tmp) / "i.png").read_bytes() == png(64, 64)
            except ServerError as exc:
                got = exc.message
            try:
                agent.download("/api/agent/icon", {"sha256": "a" * 64}, Path(tmp) / "x", "a" * 64, 300_000)
                other = 200
            except ServerError as exc:
                other = exc.status
        check("The laptop gets the icons of store apps (for the IO Store app), and no others",
              got is True and other == 404 and any(a.get("icon_sha256") == ic.get("sha256") for a in cat["apps"]), got)

        # ------------------------------------------------------------ an app that installs at once
        def ask(body):
            try:
                return agent.post("/api/agent/requests", {"user": user, **body}), None
            except ServerError as exc:
                return None, exc

        r, err = ask({"kind": "app", "store_app_id": free_app["id"]})
        check("An app without approval is approved by the store at once",
              r and r["request"]["status"] == "approved" and r["request"]["decided_by"].startswith("IO Store"),
              err.message if err else "")
        jobs = agent.post("/api/agent/jobs", {})["jobs"]
        again = agent.post("/api/agent/jobs", {})["jobs"]
        job = jobs[0] if jobs else {}
        check("The laptop gets the install job once, with what it needs",
              len(jobs) == 1 and job["kind"] == "install" and job["payload"]["winget_id"] == "7zip.7zip" and not again)
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {"ok": True, "exit_code": 0, "message": "Installed"})
        rq = q("SELECT * FROM requests WHERE id=?", r["request"]["id"] if r else 0)
        check("The result closes the request and is logged",
              rq and rq[0]["status"] == "done" and rq[0]["ok"] == 1 and q(
                  "SELECT 1 FROM events WHERE device_id=? AND type='STORE_INSTALLED'", did))
        _r, err = ask({"kind": "app", "store_app_id": 999999})
        check("Asking for an app that is not in the store is refused", err and err.status == 404)

        # ------------------------------------------------------------ an app that needs approval
        _r, err = ask({"kind": "app", "store_app_id": paid_app["id"]})
        check("An app that needs approval needs a reason", err and err.code == "reason_needed")
        r, err = ask({"kind": "app", "store_app_id": paid_app["id"], "reason": "For the client project"})
        rid = r["request"]["id"] if r else 0
        check("It waits for IT", r and r["request"]["status"] == "waiting")
        _r, err = ask({"kind": "app", "store_app_id": paid_app["id"], "reason": "again please"})
        check("Asking twice for the same app is refused", err and err.status == 409)
        st_v, _, _ = viewer.call("POST", f"/api/admin/requests/{rid}/approve", {})
        st, _, js = approver.call("POST", f"/api/admin/requests/{rid}/approve", {"note": "ok"})
        st2, _, _ = approver.call("POST", f"/api/admin/requests/{rid}/approve", {})
        check("A viewer cannot approve; an approver can, once", st_v == 403 and st == 200 and st2 == 409)
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result",
                   {"ok": False, "exit_code": -1978335212, "message": "winget has no package with this ID."})
        rq = q("SELECT * FROM requests WHERE id=?", rid)
        check("A failed install is shown as not done, with the reason",
              rq and rq[0]["status"] == "done" and rq[0]["ok"] == 0 and "no package" in rq[0]["result"]
              and q("SELECT 1 FROM events WHERE device_id=? AND type='STORE_INSTALL_FAILED'", did))

        # ------------------------------------------------------------ saying no
        r, _ = ask({"kind": "suggestion", "app_name": f"Figma {tag}", "reason": "Design files"})
        sug = r["request"]["id"] if r else 0
        st1, _, _ = owner.call("POST", f"/api/admin/requests/{sug}/deny", {"note": ""})
        st2, _, _ = owner.call("POST", f"/api/admin/requests/{sug}/deny", {"note": "Use the web version"})
        st3, _, _ = owner.call("POST", f"/api/admin/requests/{sug}/deny", {"note": "again"})
        mine = agent.post("/api/agent/my-requests", {"user": user})["rows"]
        check("Saying no needs a reason, works once, and the person sees it",
              st1 == 400 and st2 == 200 and st3 == 409
              and any(x["id"] == sug and x["decision_note"] == "Use the web version" for x in mine))
        r, _ = ask({"kind": "suggestion", "app_name": f"Miro {tag}"})
        st, _, js = owner.call("POST", f"/api/admin/requests/{r['request']['id'] if r else 0}/approve", {})
        check("A suggestion can be marked as taken", st == 200 and js["request"]["status"] == "done")

        # ------------------------------------------------------------ an installer file
        r, _ = ask({"kind": "app", "store_app_id": file_app["id"]})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        sha = job.get("payload", {}).get("file_sha256", "")
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "inst.msi"
            try:
                size = agent.download("/api/agent/file", {"sha256": sha}, dest, sha, 10_000_000)
                same = dest.read_bytes() == msi
            except ServerError as exc:
                size, same = 0, exc.message
            try:
                agent.download("/api/agent/file", {"sha256": "a" * 64}, Path(tmp) / "x", "a" * 64, 10_000_000)
                other = 200
            except ServerError as exc:
                other = exc.status
            agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {"ok": True, "exit_code": 0, "message": "Installed"})
            try:
                agent.download("/api/agent/file", {"sha256": sha}, Path(tmp) / "y", sha, 10_000_000)
                after = 200
            except ServerError as exc:
                after = exc.status
        check("The laptop downloads the installer only while it has the job, and it is the same file",
              size == len(msi) and same is True and other == 404 and after == 404, f"{size} {other} {after}")

        # ------------------------------------------------------------ admin time
        with db.conn() as c:
            pid = c.execute("SELECT id FROM people WHERE upn=?", (upn,)).fetchone()["id"]
        owner.call("POST", f"/api/admin/people/{pid}/admin-time", {"allowed": False})
        _r, err = ask({"kind": "admin_time", "minutes": 30, "reason": "Install a driver"})
        check("Admin time turned off for a person cannot be asked for", err and err.code == "admin_time_off")
        owner.call("POST", f"/api/admin/people/{pid}/admin-time", {"allowed": True})
        _r, err1 = ask({"kind": "admin_time", "minutes": 45, "reason": "Install a driver"})
        _r, err2 = ask({"kind": "admin_time", "minutes": 30, "reason": ""})
        check("Admin time needs one of the set lengths and a reason", err1 and err2 and err1.status == 400
              and err2.code == "reason_needed")
        r, _ = ask({"kind": "admin_time", "minutes": 30, "reason": "Install the printer driver"})
        rid = r["request"]["id"] if r else 0
        st60, _, _ = approver.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 120})
        st, _, js = approver.call("POST", f"/api/admin/requests/{rid}/approve", {"minutes": 15})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        check("IT can give a different length (up to 60 minutes by standard); the job names the person's Windows account",
              st60 == 400 and st == 200 and js["request"]["minutes_given"] == 15 and job.get("kind") == "admin_on"
              and job["payload"]["sid"] == user["sid"] and job["payload"]["minutes"] == 15)
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {"ok": True, "started_utc": now_utc(),
                                                                   "message": "added", "details": {"already_admin": False}})
        st, _, run = owner.call("GET", "/api/admin/admin-time")
        mine = [x for x in run.get("rows", []) if x["device"]["id"] == did]
        hb = agent.post("/api/agent/heartbeat", {"agent_version": "test", "user": user, "health": health})
        check("Admin time is running: listed in the panel and told to the laptop",
              mine and 13 <= mine[0]["minutes_left"] <= 16 and hb.get("admin_session", {}).get("sid") == user["sid"])
        _r, err = ask({"kind": "admin_time", "minutes": 15, "reason": "more time please"})
        check("Admin time cannot be asked for while it runs", err and err.code == "admin_time_running")
        sid = mine[0]["id"] if mine else 0
        st1, _, _ = viewer.call("POST", f"/api/admin/admin-time/{sid}/end", {})
        st2, _, _ = approver.call("POST", f"/api/admin/admin-time/{sid}/end", {})
        st3, _, _ = approver.call("POST", f"/api/admin/admin-time/{sid}/end", {})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        check("IT ends admin time now (viewer cannot; asking twice is refused)",
              st1 == 403 and st2 == 200 and st3 == 409 and job.get("kind") == "admin_off")
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {
            "ok": True, "message": "ended", "details": {"removed": [user["account"], "PC\\helper"], "problems": []}})
        s = q("SELECT * FROM admin_sessions WHERE id=?", sid)
        ev = q("SELECT summary FROM events WHERE device_id=? AND type='ADMIN_TIME_ENDED' ORDER BY seq DESC LIMIT 1", did)
        check("The end and the clean-up are recorded (who was removed)",
              s and s[0]["ended_utc"] and s[0]["end_reason"] == "Ended by IT" and ev and "PC\\helper" in ev[0]["summary"])
        r, _ = ask({"kind": "admin_time", "minutes": 15, "reason": "Second driver"})
        owner.call("POST", f"/api/admin/requests/{r['request']['id'] if r else 0}/approve", {})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {"ok": True, "started_utc": now_utc(), "message": "added"})
        agent.post("/api/agent/admin-time", {"job_id": job.get("id"), "reason": "time_up",
                                             "details": {"removed": [user["account"]], "problems": []}})
        s = q("SELECT a.* FROM admin_sessions a JOIN jobs j ON j.admin_session_id=a.id WHERE j.id=?", job.get("id", 0))
        check("The laptop reports when the time was up", s and s[0]["end_reason"] == "Time was up")

        # ------------------------------------------------------------ waiting too long
        r, _ = ask({"kind": "app", "store_app_id": free_app["id"]})
        with db.tx() as c:
            c.execute("UPDATE jobs SET valid_until_utc=? WHERE request_id=?", (utc_in(minutes=-1), r["request"]["id"]))
        jobs = agent.post("/api/agent/jobs", {})["jobs"]
        rq = q("SELECT status FROM requests WHERE id=?", r["request"]["id"])
        check("A job the laptop did not pick up in time is cancelled and the request expires",
              not jobs and rq[0]["status"] == "expired")
        st, _, js = owner.call("POST", f"/api/admin/devices/{did}/check", {})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        with db.tx() as c:
            c.execute("UPDATE jobs SET sent_utc=? WHERE id=?", (utc_in(minutes=-30), job.get("id", 0)))
        approvals.expire_jobs(db)
        jb = q("SELECT status, result FROM jobs WHERE id=?", job.get("id", 0))
        check("A job with no answer from the laptop fails after a while", jb and jb[0]["status"] == "failed")
        st, _, js = owner.call("POST", f"/api/admin/devices/{did}/check", {})
        job = (agent.post("/api/agent/jobs", {})["jobs"] or [{}])[0]
        agent.post(f"/api/agent/jobs/{job.get('id', 0)}/result", {"ok": True, "message": "agent test as SYSTEM, winget v1"})
        check("The check answer is in the laptop's activity",
              q("SELECT 1 FROM events WHERE device_id=? AND type='LAPTOP_CHECKED' AND summary LIKE '%as SYSTEM%'", did))

        # ------------------------------------------------------------ red alerts from the laptop
        before = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        agent.post("/api/agent/events", {"events": [
            changes.event("PROGRAM_BLOCKED", "Stopped systemreset.exe: resetting the laptop is not allowed",
                          {"stopped": True}),
            changes.event("ADMIN_TIME_CLEANUP", "Admin time ended, but Windows did not remove everyone", {"problems": ["x"]})]})
        sev = [x["severity"] for x in q("SELECT severity FROM events WHERE device_id=? AND type IN "
                                         "('PROGRAM_BLOCKED','ADMIN_TIME_CLEANUP')", did)]
        after = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        check("A stopped program and a failed clean-up are red alerts for Teams", sev == ["alert", "alert"] and after == before + 2)
        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{js.get('checked')} events")
    except Exception as exc:  # noqa: BLE001 - an unexpected stop is a failed check, with the reason
        check("The self-test ran to the end", False, f"{type(exc).__name__}: {exc}"[:300])
    finally:
        with db.tx() as c:
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
    check("Temporary accounts removed", True)
    return finish(db, "Step 5 self-test A")


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    files = AgentFiles(args.agent_data)
    acfg = files.config()
    check("Agent is registered", files.registered(), f"{acfg.get('name')} number {acfg.get('device_id')}")
    if not files.registered():
        return finish(db, "Step 5 self-test B (this PC)")
    did = int(acfg["device_id"])
    # red alerts this test causes on purpose are marked self-test: not counted, not sent to Teams
    tid = audit.selftest_begin(db, did, "Step 5 self-test B", minutes=20)
    try:
        return _laptop_steps(args, db, files, did)
    finally:
        audit.selftest_end(db, tid)


def _laptop_steps(args, db, files, did) -> int:
    import win32net
    import win32netcon
    import win32security

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    # 1. a check job, answered by the running agent
    jid = approvals.check_device(db, did, "self-test")["job_id"]
    files.set_flag()
    job = wait(lambda: q("SELECT * FROM jobs WHERE id=? AND status IN ('done','failed')", jid), 120)
    check("The agent fetched and answered a job", job and job[0]["status"] == "done",
          job[0]["result"] if job else "no answer within 2 minutes")
    st = files.state()
    check("The agent has the program rules from the server", (st.get("policy") or {}).get("version", 0) >= 1)
    check("winget is there for installs", job and "winget not found" not in (job[0]["result"] or ""),
          (job[0]["result"] or "") if job else "")

    # 2. a remote-support app is left alone; "Reset this PC" is stopped
    folder = Path(tempfile.gettempdir()) / f"IOStoreSelfTest-{secrets.token_hex(3)}"
    folder.mkdir()
    ping = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "PING.EXE")

    refused = {}

    def start(name):
        """A copy of PING.EXE under another name. Windows (Microsoft Defender) can refuse to start a new copy of
        a Windows program for a moment while it checks it ("Access is denied"): it is tried again for 20 seconds."""
        exe = folder / name
        shutil.copy(ping, exe)
        for attempt in range(10):
            try:
                return subprocess.Popen([str(exe), "-n", "120", "127.0.0.1"], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, creationflags=0x08000000)
            except OSError as exc:
                refused[name] = f"Windows did not start the test program {name} ({exc}); tried 10 times"
                time.sleep(2)
        return None

    seq = (q("SELECT MAX(seq) AS m FROM events")[0]["m"] or 0)
    support = start("anydesk.exe")
    reset = start("systemreset.exe")
    if reset is not None:
        refused.pop("systemreset.exe", None)
    if support is not None:
        refused.pop("anydesk.exe", None)
    stopped = False
    for _ in range(15 if reset is not None else 0):
        if reset.poll() is not None:
            stopped = True
            break
        time.sleep(1)
    time.sleep(3)
    support_running = support is not None and support.poll() is None
    for p in (support, reset):
        if p is None:
            continue
        if p.poll() is None:
            p.kill()
        p.wait(10)
    check("A remote-support app (a program named anydesk.exe) is left running", support_running,
          refused.get("anydesk.exe", ""))
    check("\"Reset this PC\" (a program named systemreset.exe) is stopped within seconds", stopped,
          refused.get("systemreset.exe", ""))
    files.set_flag()
    ev = wait(lambda: q("SELECT summary, details FROM events WHERE seq>? AND device_id=? AND type='PROGRAM_BLOCKED'",
                        seq, did), 90)
    check("The stop is a red alert in the activity log, and only that one",
          ev and len(ev) == 1 and "systemreset" in ev[0]["summary"],
          "; ".join(e["summary"] for e in ev) if ev else "not arrived within 90 seconds")
    check("It is marked self-test: not counted as an alert and not sent to Teams",
          ev and json.loads(ev[0]["details"]).get("self_test") is True
          and not q("SELECT 1 FROM alerts_outbox WHERE event_seq=(SELECT seq FROM events WHERE seq>? AND device_id=? "
                    "AND type='PROGRAM_BLOCKED')", seq, did))
    shutil.rmtree(folder, ignore_errors=True)

    # 3. admin time for the turned-off Guest account, then ended by IT
    def members():
        out, resume = [], 0
        group = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid("S-1-5-32-544"))[0]
        while True:
            data, _t, resume = win32net.NetLocalGroupGetMembers(None, group, 0, resume)
            out += [win32security.ConvertSidToStringSid(m["sid"]) for m in data]
            if not resume:
                return sorted(out)

    guest = None
    resume = 0
    while guest is None:
        data, _t, resume = win32net.NetUserEnum(None, 1, win32netcon.FILTER_NORMAL_ACCOUNT, resume)
        for u in data:
            sid = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, u["name"])[0])
            if sid.endswith("-501"):
                guest = (u["name"], sid, bool(u["flags"] & win32netcon.UF_ACCOUNTDISABLE))
        if not resume:
            break
    if not guest or not guest[2]:
        print("WARN  Admin time round trip skipped: the Guest account is missing or turned on on this PC.")
        return finish(db, "Step 5 self-test B (this PC)")
    before = members()
    check("Guest is turned off and not in Administrators (safe to use for the test)", guest[1] not in before)
    with db.tx() as c:
        jid = approvals._new_job(c, did, "admin_on", {"sid": guest[1], "account": f"{guest[0]} (self-test)", "minutes": 15,
                                                      "approved_by": "self-test"}, "self-test")
    files.set_flag()
    job = wait(lambda: q("SELECT * FROM jobs WHERE id=? AND status IN ('done','failed')", jid), 120)
    during = members()
    check("Admin time started: the account was added to Administrators",
          job and job[0]["status"] == "done" and guest[1] in during, job[0]["result"] if job else "no answer")
    session = q("SELECT * FROM admin_sessions WHERE id=(SELECT admin_session_id FROM jobs WHERE id=?)", jid)
    if session:
        approvals.end_now(db, session[0]["id"], "self-test")
        files.set_flag()
        wait(lambda: q("SELECT 1 FROM admin_sessions WHERE id=? AND ended_utc IS NOT NULL", session[0]["id"]), 120)
    after = members()
    if guest[1] in after:          # never leave Guest in Administrators, whatever happened above
        subprocess.run(["net", "localgroup", win32security.LookupAccountSid(
            None, win32security.ConvertStringSidToSid("S-1-5-32-544"))[0], guest[0], "/delete"], capture_output=True)
    s = q("SELECT * FROM admin_sessions WHERE id=?", session[0]["id"]) if session else []
    check("IT ended it: the account was removed again, and nobody else", s and s[0]["ended_utc"] and after == before,
          s[0]["cleanup_json"] if s else "no admin time was started")
    return finish(db, "Step 5 self-test B (this PC)")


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
