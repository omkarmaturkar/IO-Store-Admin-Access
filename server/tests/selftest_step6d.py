"""Step 6d self-test: the VPN message, and the agent and the server repairing themselves.

    python tests\\selftest_step6d.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent
    python tests\\selftest_step6d.py laptop --base http://127.0.0.1:8600 --data C:\\IOStore\\dev\\data
           --agent-data C:\\IOStore\\dev\\agent-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A (demo server only, any computer):
    server   the "outside the office network" message (default, set in the panel, sent to laptops); the agent's
             repair events (log only, alert when a repair fails or keeps coming, closed when stable again);
             the server's own checks (disk, backups, Teams, certificate, left-over files, background jobs)
    agent    why the server can't be reached (office network / no network / server down / certificate); the
             repair of its own files (identity copy, state, outbox); the guard that starts a failed part again;
             "keeps needing repairs" and "stable again"; the unclean stop of the last run; health.json; doctor

Part B (this PC, the real agent): health.json and its parts, the identity copy, doctor, the connection state
and "Try again" over the app's pipe, the panel message reaching the agent, a clean stop, and two real repairs:
a damaged agent.json is put back, and a killed agent reports its restart. Its alerts are marked "self-test".
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, enroll, policy, sdnotify, security, selfcheck  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, now_utc  # noqa: E402
from selftest_step2 import Client as PanelClient, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _iso(dt: datetime) -> str:
    return dt.strftime(ISO)


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import changes, local, netcheck, selfcare
    from iostore_agent.appapi import AppApi
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    made_users: list[int] = []
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6d-"))
    # the parts below fail on purpose: their error reports are expected, so they are not printed
    quiet = logging.getLogger("iostore")
    quiet.addHandler(logging.NullHandler())
    quiet.propagate = False
    threading.excepthook = lambda hook_args: None

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    saved_org = {k: cfg[k] for k in ("org_name", "support_email", "support_phone", "support_url", "offline_message")}
    owner = None
    try:
        # ------------------------------------------------------------ the message outside the office network
        name, pw = f"selftest6d-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 6d owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        vname, vpw = f"selftest6d-viewer-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, vname, "Self Test 6d viewer", "viewer", vpw))
        viewer = PanelClient(base)
        viewer.login(vname, vpw)

        key = Ed25519PrivateKey.generate()
        reg = agentapi.register(db, {
            "code": enroll.create(db, "self-test 6d", 1, 1, None, "self-test")["code"], "name": f"SELFTEST6D-{tag}",
            "serial": "ST6D" + tag, "model": "Self Test", "os_version": "Windows 11 Pro 24H2", "agent_version": "test",
            "public_key": AgentFiles.public_key_b64(key)}, "127.0.0.1")
        did = int(reg["device_id"])
        client = Client(base, did, key)

        st, _, js = owner.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": ""})
        hb = client.post("/api/agent/heartbeat", {"agent_version": "test", "user": None, "health": {"problems": []}})
        notice = hb.get("notice") or {}
        check("Laptops get the message for outside the office network with every heartbeat",
              "VPN" in str(notice.get("offline_message")) and cfg["org_name"] in str(notice.get("offline_message")),
              str(notice.get("offline_message"))[:120])
        check("... with the IT support contacts", all(k in notice for k in ("support_email", "support_phone", "support_url")))
        _s, _, js = owner.call("GET", "/api/admin/settings")
        org = (js or {}).get("org", {})
        check("The settings page shows the standard message and the limit",
              org.get("offline_message_default") == policy.default_offline_message(cfg["org_name"])
              and org.get("offline_message_max") == policy.OFFLINE_MESSAGE_MAX)
        mine = f"Self-test {tag}: connect to the Sophos VPN first, then press Try again."
        st, _, _ = owner.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": "  " + mine + "  "})
        hb = client.post("/api/agent/heartbeat", {"agent_version": "test", "user": None, "health": {"problems": []}})
        check("IT can set its own message; laptops get it with the next heartbeat",
              st == 200 and (hb.get("notice") or {}).get("offline_message") == mine, f"{st}")
        st, _, _ = viewer.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": "x"})
        check("A viewer cannot change the message (403)", st == 403, f"{st}")
        st, _, js = owner.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": "x" * 301})
        check("A message over 300 characters is refused (400)", st == 400, (js or {}).get("error"))
        st, _, _ = owner.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": ""})
        hb = client.post("/api/agent/heartbeat", {"agent_version": "test", "user": None, "health": {"problems": []}})
        check("An empty message means the standard one again",
              st == 200 and (hb.get("notice") or {}).get("offline_message") == policy.default_offline_message(cfg["org_name"]))

        # ------------------------------------------------------------ the agent's repairs, as IT sees them
        def send(type_, summary, details=None):
            ev = changes.event(type_, summary, details or {})
            r = client.post("/api/agent/events", {"events": [ev]})
            row = q("SELECT seq, severity FROM events WHERE device_id=? AND type=? ORDER BY seq DESC LIMIT 1", did, type_)
            return r, (row[0] if row else {})

        def open_alerts(akey):
            return q("SELECT id, status, kind FROM alerts WHERE device_id=? AND akey=? AND status!='resolved'", did, akey)

        outbox_before = q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"]
        r, ev = send("AGENT_REPAIRED", "The agent part 'live' stopped because of an error and was started again",
                     {"repair": "part_restarted", "part": "live"})
        check("A repair is written to the activity log only (info, no alert)",
              r.get("saved") == 1 and ev.get("severity") == "info" and not q(
                  "SELECT 1 FROM alerts WHERE device_id=?", did))
        r, ev = send("AGENT_REPAIR_FAILED", "The laptop's identity files are damaged and there is no good copy.",
                     {"repair": "identity"})
        rows = open_alerts("agent:repair")
        check("A repair that failed is a red alert in the alert list", ev.get("severity") == "alert" and len(rows) == 1
              and rows[0]["kind"] == "agent", f"{ev} {rows}")
        teams = q("SELECT title, payload FROM alerts_outbox WHERE event_seq=?", ev.get("seq"))
        check("... and goes to Teams, saying the agent could not repair it",
              len(teams) == 1 and "could not repair" in teams[0]["payload"], teams[0]["title"] if teams else "none")
        r, ev = send("AGENT_UNSTABLE", "The agent needed 3 repairs in the last day", {"repairs_24h": 3})
        check("Repairs that keep coming are a red alert too", ev.get("severity") == "alert"
              and len(open_alerts("agent:unstable")) == 1)
        _s, _, js = owner.call("GET", "/api/admin/alerts?view=open&device=%d" % did)
        kinds = {a.get("kind_text") for a in (js or {}).get("rows", [])} if js else set()
        check("The alert list names them 'Agent on the laptop'", "Agent on the laptop" in kinds, str(kinds))
        r, ev = send("AGENT_STABLE", "The agent has worked without problems for a day")
        check("'Stable again' closes both alerts by itself",
              ev.get("severity") == "info" and not open_alerts("agent:repair") and not open_alerts("agent:unstable")
              and q("SELECT resolved_how FROM alerts WHERE device_id=? AND akey='agent:repair'", did)[0]["resolved_how"] == "auto")
        check("Two Teams messages were queued (failed + keeps coming), none for plain repairs",
              q("SELECT COUNT(*) AS n FROM alerts_outbox")[0]["n"] - outbox_before == 2)
        check("The words for the new events are known", all(t in audit.TYPE_TEXT for t in (
            "AGENT_REPAIRED", "AGENT_REPAIR_FAILED", "AGENT_UNSTABLE", "AGENT_STABLE", "SERVER_PROBLEM", "SERVER_OK",
            "SERVER_REPAIRED")))

        # ------------------------------------------------------------ the server's own checks
        sc = selfcheck.SelfCheck(db, cfg)
        check_name = f"selftest{tag.lower()}"
        selfcheck.CHECK_TEXT[check_name] = "Self-test check"
        before = q("SELECT COUNT(*) AS n FROM events WHERE type='SERVER_PROBLEM'")[0]["n"]
        sc.report(check_name, "made up for the self-test")
        sc.report(check_name, "made up for the self-test")
        rows = q("SELECT id, status FROM alerts WHERE akey=? AND device_id IS NULL", f"server:{check_name}")
        check("A server problem is one red alert, not one per check",
              q("SELECT COUNT(*) AS n FROM events WHERE type='SERVER_PROBLEM'")[0]["n"] - before == 1
              and len(rows) == 1 and rows[0]["status"] == "open")
        sc.report(check_name, None)
        rows = q("SELECT status, resolved_how FROM alerts WHERE akey=? AND device_id IS NULL", f"server:{check_name}")
        check("When the check passes again, the alert closes by itself",
              rows and rows[0]["status"] == "resolved" and rows[0]["resolved_how"] == "auto", str(rows))
        facts = sc.check_disk()
        check("Disk space is checked", isinstance(facts.get("free_gb"), float), f"{facts}")
        try:
            sc.check_backup()
            check("The backup check runs", True)
        except Exception as exc:  # noqa: BLE001
            check("The backup check runs", False, str(exc))

        part = Path(cfg.store_dir) / f"selftest-{tag}.part"
        part.write_bytes(b"x")
        old = time.time() - 2 * 86400
        os.utime(part, (old, old))
        fresh = Path(cfg.store_dir) / f"selftest-new-{tag}.part"
        fresh.write_bytes(b"x")
        removed = sc.remove_left_overs()
        check("Unfinished uploads older than a day are removed, new ones kept",
              removed >= 1 and not part.exists() and fresh.exists(), f"removed {removed}")
        fresh.unlink(missing_ok=True)

        class Job(threading.Thread):
            def __init__(self, fail):
                super().__init__(daemon=True)
                self.fail = fail

            def run(self):
                if self.fail:
                    raise RuntimeError("self-test: this background job stops at once")
                time.sleep(5)

            def stop(self):
                pass

        dead = Job(True)
        dead.name = f"selftest-job-{tag}"
        dead.start()
        dead.join(5)
        sc2 = selfcheck.SelfCheck(db, cfg, [dead], {dead.name: lambda: _named(Job(False), dead.name)})
        again = sc2.restart_stopped_workers()
        check("A background job that stopped is started again (and logged)",
              again == [dead.name] and sc2.workers[0].is_alive() and q(
                  "SELECT 1 FROM events WHERE type='SERVER_REPAIRED' AND summary LIKE ?", f"%{dead.name}%"))

        now = now_utc()
        with db.tx() as c:
            c.execute("INSERT INTO alerts_outbox(created_utc, title, payload, tries, next_try_utc, sent_utc, gave_up) "
                      "VALUES(?,?,?,?,?,?,0)", (now, f"selftest sent {tag}", "{}", 1, now, now))
            gid = c.execute("INSERT INTO alerts_outbox(created_utc, title, payload, tries, next_try_utc, gave_up) "
                            "VALUES(?,?,?,?,?,1)", (now, f"selftest given up {tag}", "{}", 6, now)).lastrowid
        sc.check_teams()
        row = q("SELECT gave_up, tries FROM alerts_outbox WHERE id=?", gid)[0]
        check("Teams messages given up during an outage are sent again once Teams works",
              row["gave_up"] == 0 and row["tries"] == 0, str(row))
        with db.tx() as c:
            c.execute("DELETE FROM alerts_outbox WHERE title LIKE ?", (f"selftest % {tag}",))

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        def make_cert(days):
            k = ec.generate_private_key(ec.SECP256R1())
            n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "selftest.invalid")])
            start = datetime.now(timezone.utc) - timedelta(days=1)
            c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(start)
                 .not_valid_after(datetime.now(timezone.utc) + timedelta(days=days)).sign(k, hashes.SHA256()))
            p = tmp / f"cert-{days}.crt"
            from cryptography.hazmat.primitives import serialization
            p.write_bytes(c.public_bytes(serialization.Encoding.PEM))
            return p

        saved_paths = selfcheck.CERT_PATHS
        try:
            selfcheck.CERT_PATHS = (make_cert(10),)
            problem = sc.check_certificate()
            check("A server certificate ending within 30 days is a problem", bool(problem) and "days" in problem, problem)
            selfcheck.CERT_PATHS = (make_cert(400),)
            check("... and fine again with a new one", sc.check_certificate() is None and sc._state("certificate") == "ok")
        finally:
            selfcheck.CERT_PATHS = saved_paths
        try:
            sc.nightly()
            check("The nightly database and activity-log check runs", sc._state("database") == "ok")
        except Exception as exc:  # noqa: BLE001
            check("The nightly database and activity-log check runs", False, str(exc))
        try:
            sc.fold_wal()
            check("The database write-ahead file can be folded back", True)
        except Exception as exc:  # noqa: BLE001
            check("The database write-ahead file can be folded back", False, str(exc))

        saved_env = {k: os.environ.pop(k, None) for k in ("NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID")}
        try:
            check("Outside systemd nothing is sent to it", not sdnotify.Notifier().enabled
                  and sdnotify.Notifier().send("READY=1") is False)
            if hasattr(socket, "AF_UNIX") and sys.platform != "win32":
                sock_path = str(tmp / "notify.sock")
                rx = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                rx.bind(sock_path)
                rx.settimeout(3)
                os.environ["NOTIFY_SOCKET"] = sock_path
                os.environ["WATCHDOG_USEC"] = "3000000"
                n = sdnotify.Notifier()
                n.send("READY=1")
                got = rx.recv(100).decode()
                check("Under systemd the server says READY=1 and knows its watchdog time",
                      got == "READY=1" and abs(n.watchdog_seconds - 3.0) < 0.01, got)
                rx.close()
        finally:
            for k, v in saved_env.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

        # ------------------------------------------------------------ agent: why the server can't be reached
        def boom(*a, **k):
            raise socket.gaierror(11001, "host not found")

        def refused(*a, **k):
            raise ConnectionRefusedError(10061, "refused")

        def silent(*a, **k):
            raise TimeoutError("timed out")

        class Ok:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def addr(*a, **k):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.30.31.69", 443))]

        url = "https://ioadminaccess.infoorigin.com"
        check("Certificate not trusted -> 'tls'", netcheck.diagnose(url, "tls") == "tls")
        check("No network at all -> 'offline'", netcheck.diagnose(url, "network", network=lambda: False) == "offline")
        check("Network, but the server's name is unknown -> 'office' (connect to the VPN)",
              netcheck.diagnose(url, "network", network=lambda: True, resolve=boom) == "office")
        check("Network, the name is known but the address does not answer -> 'office'",
              netcheck.diagnose(url, "network", network=lambda: True, resolve=addr, connect=silent) == "office")
        check("The address refuses the connection -> 'down' (server program stopped)",
              netcheck.diagnose(url, "network", network=lambda: True, resolve=addr, connect=refused) == "down")
        check("The address answers but the request failed -> 'down'",
              netcheck.diagnose(url, "network", network=lambda: True, resolve=addr, connect=lambda *a, **k: Ok()) == "down")

        class NetAgent:
            def __init__(self, state, notice=None):
                self.state = {"net": {"state": state, "since_utc": "2026-12-11T05:00:00Z"}}
                if notice:
                    self.state["notice"] = notice

            def net(self):
                return dict(self.state["net"])

        api = AppApi.__new__(AppApi)
        api.agent = NetAgent("office", {"offline_message": mine})
        ns = api.net_status()
        check("The app shows IT's message when the laptop is outside the office network",
              ns["state"] == "office" and ns["text"] == mine and ns["title"] == "Not connected to the office network")
        api.agent = NetAgent("office")
        check("... or the standard VPN message when it never heard IT's", "VPN" in str(api.net_status()["text"]))
        for state, word in (("offline", "Wi-Fi"), ("down", "not answering"), ("tls", "certificate")):
            api.agent = NetAgent(state)
            check(f"State '{state}' has its own words", word in str(api.net_status()["text"]), api.net_status()["text"])
        api.agent = NetAgent("ok")
        check("Connected: no message", api.net_status()["title"] is None)
        api.agent = NetAgent("office", {"offline_message": mine})
        err = api._server_error(ServerError(0, "network", "x"))
        check("A request that fails outside the office answers with the VPN message", err.get("error") == mine
              and err.get("code") == "offline", str(err))

        # ------------------------------------------------------------ agent: its own files
        fdir = tmp / "agent"
        files = AgentFiles(fdir).ensure()
        k2 = files.key(create=True)
        files.save_config({"server_url": url, "device_id": 42, "name": "SELFTEST"})
        first = files.check_and_repair()
        check("A healthy identity needs no repair, and its copy is made", not first and files.identity_backup_ok(),
              str(first))
        good_cfg = files.config_path.read_bytes()
        files.config_path.write_text("{damaged", encoding="utf-8")
        out = files.check_and_repair()
        check("A damaged agent.json is put back from the copy", [x[:2] for x in out] == [("repaired", "identity")]
              and files.config_path.read_bytes() == good_cfg and (fdir / "agent.json.bad").exists(), str(out))
        files.key_path.unlink()
        out = files.check_and_repair()
        check("A missing device key is put back from the copy", [x[:2] for x in out] == [("repaired", "identity")]
              and files.key().public_key().public_bytes_raw() == k2.public_key().public_bytes_raw(), str(out))
        files.config_path.write_text("{x", encoding="utf-8")
        (files.backup_dir / "agent.json").write_text("{y", encoding="utf-8")
        out = files.check_and_repair()
        check("Damaged with no good copy: reported as a failed repair", [x[:2] for x in out] == [("failed", "identity")],
              str(out))
        files.config_path.write_bytes(good_cfg)
        files.backup_identity()

        files.save_state({"snap": {"a": 1}})
        files.backup_state()
        files.state_path.write_text("{not json", encoding="utf-8")
        out = files.check_and_repair()
        check("A damaged state.json is replaced by its last good copy", [x[:2] for x in out] == [("repaired", "state")]
              and files.state().get("snap") == {"a": 1}, str(out))
        files.state_path.write_text("{not json", encoding="utf-8")
        (fdir / "state.json.bak").unlink()
        out = files.check_and_repair()
        check("... or by a fresh one when there is no copy", [x[:2] for x in out] == [("repaired", "state")]
              and not files.state_path.exists() and files.state() == {}, str(out))
        files.outbox_path.write_bytes(b"\xff\xfe\x00garbage")
        out = files.check_and_repair()
        check("A damaged list of waiting events is put aside", [x[:2] for x in out] == [("repaired", "outbox")]
              and (fdir / "outbox.jsonl.bad").exists() and files.outbox_count() == 0, str(out))
        if sys.platform == "win32":
            check("The data folder is open to SYSTEM and Administrators only", local.folder_is_private(fdir) is True)
            # someone opens the folder and the key to everyone on the laptop (the Users group): closed again
            subprocess.run(["icacls", str(fdir), "/grant", "*S-1-5-32-545:(OI)(CI)(R)"], capture_output=True, timeout=60)
            subprocess.run(["icacls", str(files.key_path), "/grant", "*S-1-5-32-545:(R)"], capture_output=True, timeout=60)
            opened = local.folder_is_private(fdir) is False and local.folder_is_private(files.key_path) is False
            out = files.check_and_repair()
            check("A data folder or key opened to others is closed again",
                  opened and [x[:2] for x in out] == [("repaired", "folder_access"), ("repaired", "file_access")]
                  and local.folder_is_private(fdir) is True and local.folder_is_private(files.key_path) is True, str(out))

        # ------------------------------------------------------------ agent: the guard and IT's view of repairs
        class CareAgent:
            def __init__(self):
                self.state = {}
                self.state_lock = threading.Lock()
                self.client = None
                self.work = None

            def _save_state(self):
                pass

            def net(self):
                return {"state": "ok"}

        cf = AgentFiles(tmp / "care").ensure()
        cf.write_run({"pid": 1, "clean": False, "started_utc": "2026-12-11T01:00:00Z", "exit_reason": ""})
        care = selfcare.Care(cf, self_restart=False)
        ca = CareAgent()
        care.attach(ca)
        care.on_start([])
        evs = cf.pending_events(100)
        check("An unclean end of the last run is reported as a repair (the restart)",
              [e["type"] for e in evs] == ["AGENT_REPAIRED"] and evs[0]["details"]["repair"] == "restarted",
              str([e["summary"] for e in evs]))
        check("... and this run is written down as not ended yet", cf.read_run().get("clean") is False
              and cf.read_run().get("pid") == os.getpid())
        care.on_clean_stop()
        check("A clean stop is written down", cf.read_run().get("clean") is True)

        saved_delay = selfcare.FIRST_RETRY_SECONDS
        selfcare.FIRST_RETRY_SECONDS = 0.2
        stop = threading.Event()
        runs = []

        def flaky(stop_ev):
            runs.append(time.monotonic())
            if len(runs) == 1:
                raise RuntimeError("self-test: the part fails once")
            stop_ev.wait()

        try:
            care.guard("selftest-part", flaky, stop)
            for _ in range(50):
                if len(runs) >= 2:
                    break
                time.sleep(0.1)
            check("A part that stops with an error is started again by the guard", len(runs) == 2
                  and care.threads["selftest-part"].is_alive())
        finally:
            stop.set()
            selfcare.FIRST_RETRY_SECONDS = saved_delay
        types = [e["type"] for e in cf.pending_events(100)]
        check("... and reported as a repair", types.count("AGENT_REPAIRED") == 2)
        care.repaired("selftest", "third repair")
        types = [e["type"] for e in cf.pending_events(100)]
        check("The third repair in a day tells IT: 'keeps needing repairs'", types.count("AGENT_UNSTABLE") == 1)
        care.repaired("selftest", "fourth repair")
        types = [e["type"] for e in cf.pending_events(100)]
        check("... only once", types.count("AGENT_UNSTABLE") == 1)
        care.check_stability()
        check("Not 'stable' while the last repair is recent", "AGENT_STABLE" not in [e["type"] for e in cf.pending_events(100)])
        ca.state["care"]["last_problem_utc"] = _iso(datetime.now(timezone.utc) - timedelta(hours=25))
        care.check_stability()
        types = [e["type"] for e in cf.pending_events(100)]
        check("A day without repairs: 'stable again'", types.count("AGENT_STABLE") == 1
              and ca.state["care"].get("unstable_sent") is False)

        cf.watchdog_path.write_text(json.dumps({"repairs": [
            {"utc": "2026-12-11T06:00:00Z", "what": "service_restarted", "text": "The service was started again", "ok": True},
            {"utc": "2026-12-11T06:01:00Z", "what": "files_restored", "text": "Files could not be put back", "ok": False}]}),
            encoding="utf-8")
        care.read_watchdog_notes()
        evs = cf.pending_events(200)
        check("Repairs made by the watchdog are reported by the agent", any(
            e["type"] == "AGENT_REPAIRED" and e["details"].get("by") == "watchdog" for e in evs) and any(
            e["type"] == "AGENT_REPAIR_FAILED" and e["details"].get("by") == "watchdog" for e in evs)
            and not cf.watchdog_path.exists())
        care.restart("a self-test reason")
        check("Outside the service the agent never ends itself (only a log line)", True)
        care.write_health()
        h = cf.read_health() or {}
        check("health.json says version, process and the parts", h.get("pid") == os.getpid()
              and "beats_seconds_ago" in h and "parts" in h and h.get("service") is False, str(sorted(h)))
        items = selfcare.doctor(cf)
        check("doctor lists its checks", any(n == "Agent running" for n, _, _ in items), str([n for n, _, _ in items]))
    finally:
        if owner is not None:
            owner.call("POST", "/api/admin/settings/org", saved_org)
        with db.tx() as c:
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6d self-test A")


def _named(worker, name):
    worker.name = name
    return worker


# =========================================================================== Part B
def laptop(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    import win32api
    import win32con
    import win32event
    from iostore_agent.local import AgentFiles
    from iostore_app import pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    files = AgentFiles(args.agent_data)
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    did = int(files.config().get("device_id") or 0)
    check("Agent is registered", files.registered() and did > 0)
    if not did:
        return finish(db, "Step 6d self-test B")

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    def ask(op, data=None, timeout=45):
        try:
            return pipeclient.ask(op, data, timeout)
        except pipeclient.AgentUnavailable as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}

    def health_fresh(seconds=90, pid=None):
        h = files.read_health() or {}
        try:
            age = (datetime.now(timezone.utc) - datetime.strptime(h.get("written_utc", ""), ISO).replace(
                tzinfo=timezone.utc)).total_seconds()
        except ValueError:
            return None
        if age > seconds or (pid is not None and h.get("pid") == pid):
            return None
        return h

    def wait_health(pid_not=None, seconds=120, proc=None):
        """The new agent's health.json; None when it does not come within the time, or its process ended."""
        end = time.time() + seconds
        while time.time() < end:
            h = health_fresh(pid=pid_not)
            if h:
                return h
            if proc is not None and proc.poll() is not None:
                time.sleep(1)
                return health_fresh(pid=pid_not)
            time.sleep(2)
        return None

    def why_not(proc):
        """Why a started agent did not come up: its exit code and the last lines of agent.log."""
        code = proc.poll() if proc is not None else None
        try:
            lines = (files.log_dir / "agent.log").read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
        except OSError:
            lines = []
        keep = [x for x in lines if " ERROR " in x or " WARNING " in x or "Traceback" in x or "Error" in x
                or "starting" in x or "stopped" in x or "Stop requested" in x][-6:]
        return (f"its process {'ended with code ' + str(code) if code is not None else 'still runs'}; agent.log: "
                + (" | ".join(x[-160:] for x in keep) if keep else "nothing new"))

    def gone(pid, seconds):
        try:
            hp = win32api.OpenProcess(win32con.SYNCHRONIZE, False, int(pid))
        except Exception:  # noqa: BLE001 - not there any more
            return True
        try:
            return win32event.WaitForSingleObject(hp, int(seconds * 1000)) == win32event.WAIT_OBJECT_0
        finally:
            win32api.CloseHandle(hp)

    def start_agent():
        """The agent in its own window, opened small (minimized) and without taking the keyboard, so a click
        meant for another window does not land in it."""
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 7                       # SW_SHOWMINNOACTIVE
        return subprocess.Popen([sys.executable, "-m", "iostore_agent", "run", "--data", args.agent_data],
                                cwd=args.agent_src, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=si)

    def stop_clean(pid):
        """Ask the agent to stop. If it does not, it is ended, so it can't keep the IO Store app's pipe while the
        next agent starts (the app would talk to an agent that no longer works)."""
        (Path(args.agent_data) / "stop-now").write_text("stop\n", encoding="utf-8")
        if gone(pid, 20):
            return True
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=30)
        gone(pid, 20)
        return False

    def event_since(type_, since, repair=None, seconds=90):
        end = time.time() + seconds
        while time.time() < end:
            for r in q("SELECT seq, summary, details FROM events WHERE device_id=? AND type=? AND ts_utc>=? "
                       "ORDER BY seq DESC", did, type_, since):
                if repair is None or json.loads(r["details"] or "{}").get("repair") == repair:
                    return r
            (Path(args.agent_data) / "scan-now").write_text("scan\n", encoding="utf-8")
            time.sleep(3)
        return None

    h = wait_health()
    check("The agent writes health.json every 30 seconds", h is not None,
          f"version {h.get('version')}, process {h.get('pid')}" if h else "no fresh health.json")
    if not h:
        return finish(db, "Step 6d self-test B")
    parts = h.get("parts") or {}
    check("All parts of the agent run under the guard", parts and all(parts.values())
          and {"live", "jobs", "programs", "app-pipe", "network-watch", "self-care"} <= set(parts), str(parts))
    check("The agent is connected to the server", h.get("net") == "ok", str(h.get("net")))
    bdir = Path(args.agent_data) / "backup"
    check("The identity has its checked copy", (bdir / "agent.json").read_bytes() == files.config_path.read_bytes()
          and (bdir / "device-key.pem").read_bytes() == files.key_path.read_bytes())
    r = subprocess.run([sys.executable, "-m", "iostore_agent", "doctor", "--data", args.agent_data],
                       cwd=args.agent_src, capture_output=True, text=True, timeout=120)
    check("doctor finds nothing wrong", r.returncode == 0, (r.stdout.strip().splitlines() or ["?"])[-1])

    st = ask("status", timeout=20)
    check("The app gets the connection state and IT's contacts", st.get("ok") and (st.get("net") or {}).get("state") == "ok"
          and isinstance(st.get("support"), dict), str(st.get("net")))
    rt = ask("retry", timeout=40)
    check("'Try again' in the app reaches the server", rt.get("ok") and (rt.get("net") or {}).get("state") == "ok",
          str(rt.get("net") or rt.get("error")))

    # the message IT sets in the panel reaches the agent with the next heartbeat
    name, pw = f"selftest6d-b-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
    uid = security.create_user(db, name, "Self Test 6d B", "owner", pw)
    saved_org = {k: cfg[k] for k in ("org_name", "support_email", "support_phone", "support_url", "offline_message")}
    owner = PanelClient(base)
    owner.login(name, pw)
    _s, _, js = owner.call("GET", "/api/admin/settings")
    saved_org = {k: ((js or {}).get("org") or {}).get(k, v) for k, v in saved_org.items()}
    mine = f"Self-test {tag}: connect to the company VPN."
    tid = audit.selftest_begin(db, did, "Step 6d self-test B", minutes=20)
    try:
        owner.call("POST", "/api/admin/settings/org", {**saved_org, "offline_message": mine})
        got = None
        for _ in range(40):
            (Path(args.agent_data) / "scan-now").write_text("scan\n", encoding="utf-8")
            time.sleep(3)
            got = (files.state().get("notice") or {}).get("offline_message")
            if got == mine:
                break
        check("IT's message reaches the agent with its next heartbeat (kept for when the server is away)", got == mine,
              str(got)[:80])

        # a clean stop is not a repair
        pid = h["pid"]
        since = now_utc()
        check("The agent stops cleanly when asked (stop-now)", stop_clean(pid))
        check("... and writes that down", (files.read_run() or {}).get("clean") is True)
        proc = start_agent()
        h2 = wait_health(pid_not=pid, proc=proc)
        check("The agent starts again", h2 is not None, f"process {h2.get('pid')}" if h2 else why_not(proc))
        time.sleep(5)
        check("A clean stop is not reported as a repair", event_since("AGENT_REPAIRED", since, seconds=15) is None)

        # a damaged agent.json is put back from the copy at the next start
        good = files.config_path.read_bytes()
        pid = (h2 or {}).get("pid")
        if pid and stop_clean(pid):
            files.config_path.write_text("{damaged by the self-test", encoding="utf-8")
            since = now_utc()
            proc = start_agent()
            h3 = wait_health(pid_not=pid, proc=proc)
            check("A damaged agent.json is put back when the agent starts", h3 is not None
                  and files.config_path.read_bytes() == good, "" if h3 else why_not(proc))
            ev = event_since("AGENT_REPAIRED", since, repair="identity")
            check("... and the server hears about the repair", ev is not None, ev["summary"][:90] if ev else "no event")
        else:
            check("A damaged agent.json is put back when the agent starts", False, "the agent did not stop")
            h3 = None

        # a killed agent reports its restart
        pid = (h3 or {}).get("pid")
        if pid:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, timeout=30)
            check("The agent was ended by force (as a crash would)", gone(pid, 20))
            since = now_utc()
            proc = start_agent()
            h4 = wait_health(pid_not=pid, proc=proc)
            ev = event_since("AGENT_REPAIRED", since, repair="restarted") if h4 else None
            check("After a crash, the restart is reported as a repair", h4 is not None and ev is not None,
                  ev["summary"][:90] if ev else ("no event" if h4 else why_not(proc)))
        # the self-test's own repairs are taken out of the agent's count, so they do not make it "unstable"
        h5 = health_fresh() or {}
        if h5.get("pid") and stop_clean(h5["pid"]):
            state = files.state()
            state.pop("care", None)
            files.save_state(state)
            proc = start_agent()
            back = wait_health(pid_not=h5["pid"], proc=proc)
            note = ""
            if back is None:
                # say why, then start it once more, so the self-tests after this one have an agent
                note = why_not(proc)
                again = wait_health(pid_not=h5["pid"], proc=start_agent())
                note += "; started once more: " + ("it runs now" if again else "it did not come up either")
            check("The agent runs again after the self-test (it read the state the self-test had just written)",
                  back is not None, note)
    finally:
        owner.call("POST", "/api/admin/settings/org", saved_org)
        audit.selftest_end(db, tid, grace_seconds=0)
        with db.tx() as c:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            c.execute("DELETE FROM it_users WHERE id=?", (uid,))
    return finish(db, "Step 6d self-test B")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", default="http://127.0.0.1:8601")
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    b = sub.add_parser("laptop")
    b.add_argument("--base", default="http://127.0.0.1:8600")
    b.add_argument("--data", required=True)
    b.add_argument("--agent-data", required=True)
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    args = ap.parse_args()
    return fake(args) if args.part == "fake" else laptop(args)


if __name__ == "__main__":
    sys.exit(main())
