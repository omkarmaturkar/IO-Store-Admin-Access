"""Self-test for Step 10.3 (5.0.0-rc.50): a laptop that loses IO Store leaves the panel's list at once.

    python tests/selftest_step25.py fake --agent-src <agent>      (on the VM too: --server-only; no server needed)

Before rc.50 the removal script deleted IO Store without telling the server, so the panel went on showing the
laptop as "Offline" with its old version. Now:
 - the removal script (Remove-IOStore.ps1) and the package's uninstall first send a goodbye, signed with the
   laptop's own key (POST /api/agent/goodbye); the agent's goodbye.py does it, and it stands alone (Python and
   cryptography only), so the script can run it with any installed IO Store version
 - the server retires the laptop: when and how are kept; its Intune record is no longer linked, so the Devices page
   shows "Agent not installed" at once; its open alerts close; its waiting jobs are cancelled
 - removed during admin time: a red alert (the admin rights may still be there)
 - a plain uninstall keeps the key: the laptop comes back by itself when IO Store is installed again; one IT removed
   (or whose key the script deleted) does not
 - "Remove this laptop" in the panel does the same (alerts, jobs, Intune link)
 - goodbye.py over real HTTPS: the certificate checked for the name, the server's address used when the name cannot
   be looked up; not reachable, an older server and no registration are told apart
A throw-away database is used; nothing else is changed.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import secrets
import ssl
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, audit, views  # noqa: E402
from iostore_server.db import ISO, Database  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402
from selftest_step24 import NAME, _certs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent.parent


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def _new_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw)).decode("ascii")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return key, pub, pem


def _laptop(db: Database, name: str, version: str = "5.0.0-rc.36"):
    """A test laptop as the agent registers it, linked to an Intune record, with an open alert and a waiting job."""
    key, pub, pem = _new_key()
    now = _utc()
    with db.tx() as c:
        pid = c.execute("SELECT id FROM people WHERE upn=?", ("st25@example.com",)).fetchone()
        pid = pid["id"] if pid else int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) "
                                                  "VALUES(?,?,?,?)", ("st25@example.com", "Self Test 25", now, now)).lastrowid)
        f = {"name": name, "serial": "SN-" + name, "model": "Test", "os_version": "10.0.26100", "agent_version": version,
             "public_key": pub}
        did, _, _, _ = agentapi.put_device(c, f, "127.0.0.1", now)
        c.execute("UPDATE devices SET person_id=?, last_seen_utc=? WHERE id=?", (pid, now, did))
        c.execute("INSERT INTO intune_devices(intune_id, name, serial, device_id, person_id, seen_utc, compliance) "
                  "VALUES(?,?,?,?,?,?,?)", ("int-" + name, name, "SN-" + name, did, pid, now, "compliant"))
        c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc) "
                  "VALUES(?,?,?,?,?,?,?)", (did, "check", "{}", "queued", now, "self-test", _utc(60)))
    audit.record(db, "HEALTH_PROBLEM", f"Defender is off on {name}", severity="alert", actor="agent", device_id=did,
                 person_id=pid, details={"off": ["defender"]})
    return did, key, pem


def _agent_dir(folder: Path, url: str, did: int, pem: bytes) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "agent.json").write_text(json.dumps({"server_url": url, "device_id": did, "name": "x"}), encoding="utf-8")
    (folder / "device-key.pem").write_bytes(pem)
    return folder


def _signed_headers(key, did: int, path: str, body: bytes) -> dict:
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    sig = key.sign(agentapi.signing_text("POST", path, ts, nonce, body))
    return {"x-io-device": str(did), "x-io-time": ts, "x-io-nonce": nonce,
            "x-io-signature": base64.b64encode(sig).decode("ascii")}


def _goodbye_server(db: Database, crt: str | None, key: str | None, old: bool = False):
    """The server's agent route in small: the signature checked (AgentAuth.verify), then agentapi.goodbye.
    old=True: a server older than rc.50 (no such route: 404)."""
    auth = agentapi.AgentAuth(db)

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if old or self.path != "/api/agent/goodbye":
                status, out = 404, {"error": "Not Found"}
            else:
                try:
                    hdr = {k.lower(): v for k, v in self.headers.items()}
                    device = auth.verify("POST", self.path, hdr, body, "127.0.0.1")
                    status, out = 200, agentapi.goodbye(db, device, json.loads(body or b"{}"), "127.0.0.1")
                except agentapi.AgentError as exc:
                    status, out = exc.status, exc.body()
            raw = json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    if crt:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def server_and_agent(args) -> None:
    sys.path.insert(0, args.agent_src)
    try:
        from iostore_agent import goodbye
    except ImportError as exc:
        check("The agent's goodbye.py is there", False, str(exc))
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        db = Database(tmp / "t.db")
        db.migrate()
        with db.conn() as c:
            cols = {r[1] for r in c.execute("PRAGMA table_info(devices)")}
        check("The database keeps when and how a laptop left the list (version 22)",
              {"removed_utc", "removed_how"} <= cols and db.schema_version() >= 22, f"version {db.schema_version()}")

        ca, crt, key = _certs(tmp, [NAME])
        pkg = tmp / "pkg"
        pkg.mkdir()
        (pkg / "ca.pem").write_bytes(Path(ca).read_bytes())
        (pkg / "package.json").write_text(json.dumps({"version": "5.0.0-rc.36", "root_ca": "ca.pem"}), encoding="utf-8")
        srv, port = _goodbye_server(db, crt, key)
        url = f"https://{NAME}:{port}"
        try:
            # ------------------------------------------------------------ the removal script's goodbye
            a, akey, apem = _laptop(db, "ST25-A")
            ad = _agent_dir(tmp / "a", url, a, apem)
            r1 = goodbye.run("script", ad, pkg, fallback=["127.0.0.1"], tries=1, pause=0)
            with db.conn() as c:
                d = dict(c.execute("SELECT * FROM devices WHERE id=?", (a,)).fetchone())
                link = c.execute("SELECT device_id FROM intune_devices WHERE intune_id='int-ST25-A'").fetchone()[0]
                alert = dict(c.execute("SELECT status, note FROM alerts WHERE device_id=? ORDER BY id DESC", (a,)).fetchone())
                job = dict(c.execute("SELECT status, result FROM jobs WHERE device_id=?", (a,)).fetchone())
                ev = c.execute("SELECT severity, summary FROM events WHERE type='LAPTOP_AGENT_REMOVED' AND device_id=?",
                               (a,)).fetchone()
            check("goodbye.py tells the server over real HTTPS, signed with the laptop's key; the server's name could "
                  "not be looked up, so its address was used (the certificate still checked for the name)",
                  r1.get("result") == "told" and "127.0.0.1" in r1.get("message", ""), json.dumps(r1))
            check("The laptop leaves the list at once: retired, with when and how (the removal script)",
                  d["status"] == "retired" and d["removed_how"] == "script" and bool(d["removed_utc"]), json.dumps(
                      {k: d[k] for k in ("status", "removed_how", "removed_utc")}))
            check("... its Intune record is no longer linked, its open alerts are closed, its waiting job is cancelled, "
                  "and the log says which IO Store version was removed and how",
                  link is None and alert["status"] == "resolved" and "removed" in (alert["note"] or "")
                  and job["status"] == "cancelled" and ev is not None and ev["severity"] == "warn"
                  and "5.0.0-rc.36" in ev["summary"] and "removal script" in ev["summary"],
                  json.dumps([link, alert, job, dict(ev) if ev else None]))
            lst = views.devices_list(db, "all", q="ST25-A")
            rem = views.devices_list(db, "removed", q="ST25-A")
            row = next(iter(lst["rows"]), {})
            gone = next(iter(rem["rows"]), {})
            check("Devices page: the laptop shows as 'Agent not installed' (its Intune record) at once; under Removed "
                  "it says 'IO Store removed from the laptop'",
                  lst["total"] == 1 and row.get("kind") == "intune" and row.get("status") == "no_agent"
                  and rem["total"] == 1 and gone.get("removed_text") == "IO Store removed from the laptop"
                  and gone.get("removed_utc") and gone.get("online") is False,
                  json.dumps([lst["total"], row.get("kind"), rem["total"], gone.get("removed_text")]))
            r2 = goodbye.run("script", ad, pkg, fallback=["127.0.0.1"], tries=1, pause=0)
            check("The script run again (Intune tries again): 'already removed', which is fine",
                  r2.get("result") == "already" and goodbye.EXIT["already"] == 0, json.dumps(r2))
            import re
            import subprocess
            (tmp / "copy").mkdir()
            gb_file = tmp / "copy" / "iostore-goodbye-test.py"
            gb_file.write_bytes((Path(args.agent_src) / "iostore_agent" / "goodbye.py").read_bytes())
            p = subprocess.run([sys.executable, "-I", "-B", str(gb_file), "--how", "script", "--data", str(ad),
                                "--package", str(pkg), "--fallback", "127.0.0.1", "--version", "5.0.0-rc.36"],
                               capture_output=True, text=True, timeout=120)
            m = re.search(r'(\{.*"result".*\})', p.stdout)
            got = json.loads(m.group(1)) if m else {}
            check("goodbye.py run as the removal script runs it (python -I -B, a copy of the file): one JSON line with "
                  "the result first, and the exit code the script reads (0 here)",
                  p.returncode == 0 and p.stdout.startswith('{"result": "already"') and got.get("result") == "already",
                  (p.stdout + p.stderr)[:300])

            # ------------------------------------------------------------ the package's uninstall: comes back by itself
            b, bkey, bpem = _laptop(db, "ST25-B", "5.0.0-rc.50")
            bd = _agent_dir(tmp / "b", url, b, bpem)
            r3 = goodbye.run("uninstall", bd, pkg, fallback=["127.0.0.1"], version="5.0.0-rc.50", tries=1, pause=0)
            with db.conn() as c:
                st_b = c.execute("SELECT status, removed_how FROM devices WHERE id=?", (b,)).fetchone()
            auth = agentapi.AgentAuth(db)
            body = b'{"agent_version":"5.0.0-rc.50"}'
            dev = auth.verify("POST", "/api/agent/heartbeat", _signed_headers(bkey, b, "/api/agent/heartbeat", body),
                              body, "127.0.0.1")
            with db.conn() as c:
                back = dict(c.execute("SELECT status, removed_utc, removed_how FROM devices WHERE id=?", (b,)).fetchone())
                ev_b = c.execute("SELECT COUNT(*) FROM events WHERE type='LAPTOP_AGENT_BACK' AND device_id=?",
                                 (b,)).fetchone()[0]
            check("The package's uninstall says goodbye too (how: uninstall); when IO Store is installed again with "
                  "the kept key, the laptop comes back by itself (logged)",
                  r3.get("result") == "told" and st_b["status"] == "retired" and st_b["removed_how"] == "uninstall"
                  and dev["status"] == "active" and back == {"status": "active", "removed_utc": None, "removed_how": None}
                  and ev_b == 1, json.dumps([r3.get("result"), dict(st_b), back, ev_b]))

            # ------------------------------------------------------------ removed by the script or by IT: no coming back
            body = b"{}"
            try:
                auth.verify("POST", "/api/agent/heartbeat", _signed_headers(akey, a, "/api/agent/heartbeat", body),
                            body, "127.0.0.1")
                refused = "accepted"
            except agentapi.AgentError as exc:
                refused = exc.code
            c_id, ckey, _ = _laptop(db, "ST25-C")
            ok_rm = agentapi.remove_device(db, c_id, "self-test 25")
            with db.conn() as c:
                d_c = dict(c.execute("SELECT status, removed_how FROM devices WHERE id=?", (c_id,)).fetchone())
                link_c = c.execute("SELECT device_id FROM intune_devices WHERE intune_id='int-ST25-C'").fetchone()[0]
                al_c = c.execute("SELECT status FROM alerts WHERE device_id=? ORDER BY id DESC", (c_id,)).fetchone()[0]
                job_c = c.execute("SELECT status FROM jobs WHERE device_id=?", (c_id,)).fetchone()[0]
            try:
                auth.verify("POST", "/api/agent/heartbeat", _signed_headers(ckey, c_id, "/api/agent/heartbeat", body),
                            body, "127.0.0.1")
                refused_c = "accepted"
            except agentapi.AgentError as exc:
                refused_c = exc.code
            rows_c = views.devices_list(db, "all", q="ST25-C")["rows"]
            check("A laptop the script removed stays removed (its key is deleted anyway); 'Remove this laptop' in the "
                  "panel now also unlinks Intune ('Agent not installed' at once), closes the alerts and cancels jobs",
                  refused == "removed" and ok_rm and d_c == {"status": "retired", "removed_how": "it"} and link_c is None
                  and al_c == "resolved" and job_c == "cancelled" and refused_c == "removed"
                  and [r.get("kind") for r in rows_c] == ["intune"],
                  json.dumps([refused, ok_rm, d_c, link_c, al_c, job_c, refused_c, [r.get("kind") for r in rows_c]]))

            # ------------------------------------------------------------ removed during admin time
            d_id, dkey, dpem = _laptop(db, "ST25-D")
            with db.tx() as c:
                c.execute("INSERT INTO admin_sessions(device_id, started_utc, ends_utc) VALUES(?,?,?)",
                          (d_id, _utc(-5), _utc(25)))
            dd = _agent_dir(tmp / "d", url, d_id, dpem)
            r4 = goodbye.run("script", dd, pkg, fallback=["127.0.0.1"], tries=1, pause=0)
            with db.conn() as c:
                al_d = c.execute("SELECT akey, kind, status FROM alerts WHERE device_id=? AND status='open'",
                                 (d_id,)).fetchall()
            check("IO Store removed while admin time runs: a red alert stays open for that laptop (the admin rights may "
                  "still be there)", r4.get("result") == "told" and [(x["akey"], x["kind"]) for x in al_d]
                  == [("admin_end:removed", "admin_end")], json.dumps([r4.get("result"), [dict(x) for x in al_d]]))

            # ------------------------------------------------------------ installed again after the script: joins back
            _, pub2, _ = _new_key()
            with db.tx() as c:
                did2, _, how2, _ = agentapi.put_device(c, {"name": "ST25-A", "serial": "SN-ST25-A", "model": "Test",
                                                           "os_version": "10.0.26100", "agent_version": "5.0.0-rc.50",
                                                           "public_key": pub2}, "127.0.0.1", _utc())
                again = dict(c.execute("SELECT status, removed_utc, removed_how FROM devices WHERE id=?", (did2,)).fetchone())
            check("IO Store installed again after the script: the laptop joins back under its old row (history kept), "
                  "with no 'removed' left on it",
                  did2 == a and how2 == "back" and again == {"status": "active", "removed_utc": None, "removed_how": None},
                  json.dumps([did2, a, how2, again]))

            # ------------------------------------------------------------ the other answers
            empty = goodbye.run("script", tmp / "none", pkg, tries=1, pause=0)
            unreach = goodbye.run("script", ad, pkg, fallback=[], tries=1, pause=0)
        finally:
            srv.shutdown()
        old, oport = _goodbye_server(db, None, None, old=True)
        try:
            e_id, _, epem = _laptop(db, "ST25-E")
            ed = _agent_dir(tmp / "e", f"http://127.0.0.1:{oport}", e_id, epem)
            older = goodbye.run("script", ed, pkg, tries=1, pause=0)
        finally:
            old.shutdown()
        check("goodbye.py tells apart: no registration (nothing to tell), not reachable (the name not found and no "
              "address: exit 3, the script waits), a server older than rc.50 (exit 4, the script goes on)",
              empty.get("result") == "not_registered" and unreach.get("result") == "unreachable"
              and older.get("result") == "old_server" and goodbye.EXIT["unreachable"] == 3
              and goodbye.EXIT["old_server"] == 4,
              json.dumps([empty.get("result"), unreach.get("result"), older.get("result")]))

    gb = read(Path(args.agent_src) / "iostore_agent" / "goodbye.py")
    imports = [ln.split()[1].split(".")[0] for ln in gb.splitlines() if ln.startswith(("import ", "from "))]
    local = [ln for ln in gb.splitlines() if ln.strip().startswith(("from cryptography", "from .", "import iostore"))]
    check("goodbye.py stands alone (plain ASCII; the standard library and cryptography only), so the removal script "
          "can run it with any installed IO Store version",
          gb and all(ord(ch) < 128 for ch in gb) and "." not in "".join(i for i in imports if i.startswith("."))
          and not any(x.strip().startswith(("from .", "import iostore")) for x in local)
          and "from cryptography.hazmat.primitives import serialization" in gb,
          ", ".join(sorted(set(imports))))
    cli = read(Path(args.agent_src) / "iostore_agent" / "cli.py")
    check("The agent has a goodbye command (uninstall.ps1 runs it)",
          'add("goodbye", cmd_goodbye' in cli and "goodbye.run(" in cli)


def source_part() -> None:
    app = read(ROOT / "iostore_server" / "app.py")
    check("The server has the goodbye route for the laptops (signed like every agent report)",
          'Route("/api/agent/goodbye", api_agent_goodbye' in app and "agentapi.goodbye(db" in app)
    un = read(REPO / "src" / "package" / "uninstall.ps1")
    if un:
        g, p = un.find("'goodbye'"), un.find("Step ('Program removed")
        check("The laptop package's uninstall tells the server before the program goes (never a reason to fail)",
              0 < g < p and "uninstall_data" in un, f"{g} {p}")
    dv = read(ROOT / "panel-src" / "pages" / "Devices.tsx")
    if dv:
        check("Devices page: a removed laptop says how and when it left; no version is shown for it",
              "r.removed_text" in dv and 'r.status !== "active")) return <span className="muted">-</span>' in dv)
    tool = REPO / "tools" / "make_remove.py"
    out = REPO / "out" / "remove" / "Remove-IOStore.ps1"
    if tool.exists() and out.exists():
        sys.path.insert(0, str(tool.parent))
        import make_remove
        text = make_remove.build("172.30.31.69")
        made = out.read_bytes()
        check("Remove-IOStore.ps1 is made from its template with the agent's goodbye.py in it (the same code), tells "
              "the server first and waits when it cannot (exit 3, at most 2 runs)",
              made == b"\xef\xbb\xbf" + text.replace("\n", "\r\n").encode("utf-8")
              and text.find("$told = Tell-Server") < text.find("# ------------------------------------------------------------------ 1. scheduled tasks")
              and "$MaxWaits = 2" in text and "exit 3" in text and "--how', 'script'" in text,
              f"{len(made)} bytes")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    if Path(args.agent_src, "iostore_agent", "goodbye.py").exists():
        server_and_agent(args)
    else:
        check("The agent's goodbye.py is there", False, args.agent_src)
    source_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
