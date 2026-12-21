"""Step 6e self-test: the laptop package (Windows service, watchdog, Intune check, the app kept running).

    python tests\\selftest_step6e.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app --package-src C:\\IOStore\\src\\package
    python tests\\selftest_step6e.py package --base http://127.0.0.1:8600 --data C:\\IOStore\\dev\\data
           --agent-data C:\\IOStore\\dev\\agent-data --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app
           --package C:\\IOStore\\build\\IOStore-<version> --dev-python C:\\IOStore\\dev\\venv\\Scripts\\python.exe

Part A (demo server only, any computer):
    the agent trusts only the root certificate the package brings (pinning); package.json; the app keeper's
    decisions (when it starts the app for a person, when that is a repair, when it gives up and tells IT); the
    app's questions count as "the app is running"; registration with the code install.ps1 leaves (bad code,
    no network, then the right code; the code is never logged); the package files agree with each other
    (service name, its command, the watchdog task, the app at sign-in, the data folder, the time limits).

Part B (this PC, as administrator; 15 to 25 minutes):
    the dev agent and app stop; this PC's registration is copied to the package's protected folder; install.ps1
    runs as SYSTEM (as Intune runs it); then: the service, its settings and permissions, the program and its
    protected copy, the registry, the watchdog task (people may start it), Intune's check, the agent answering
    and reporting, the app started for you by the service. Then real breakdowns, each repaired: the agent ended
    by force, the service stopped, the service deleted, a program file added and one changed, the app ended,
    the agent frozen, the package marked broken, the package copy damaged (Intune installs again). Finally
    uninstall.ps1 (as SYSTEM) removes everything. Its alerts are marked self-test (not sent to Teams).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, enroll  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, now_utc  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
SERVICE = "IOStoreAgent"
TASK = r"\IO Store\IO Store Watchdog"


# =========================================================================== helpers for part A
def make_certs(folder: Path) -> dict:
    """Two root certificates, and a server certificate for 127.0.0.1 signed by the first."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import ipaddress

    now = datetime.now(timezone.utc)

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    def root(label):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(name(label)).issuer_name(name(label))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=2))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(key, hashes.SHA256()))
        return key, cert

    k1, c1 = root("IO Store self-test root 1")
    _k2, c2 = root("IO Store self-test root 2")
    sk = ec.generate_private_key(ec.SECP256R1())
    sc = (x509.CertificateBuilder().subject_name(name("127.0.0.1")).issuer_name(c1.subject)
          .public_key(sk.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                                      x509.DNSName("localhost")]), critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k1.public_key()), critical=False)
          .sign(k1, hashes.SHA256()))
    out = {}
    for label, cert in (("root1", c1), ("root2", c2), ("server", sc)):
        p = folder / f"{label}.crt"
        p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        out[label] = str(p)
    p = folder / "server.key"
    p.write_bytes(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    out["key"] = str(p)
    return out


class _Health(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b'{"ok": true, "selftest": "6e"}'
        self.send_response(200 if self.path == "/api/health" else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def https_server(certs: dict):
    srv = HTTPServer(("127.0.0.1", 0), _Health)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certs["server"], certs["key"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@contextlib.contextmanager
def made_up_laptop(name: str):
    """registration reads this laptop's name, serial and model: a made-up laptop instead (and no COM)."""
    import importlib
    import iostore_agent
    try:
        ws = importlib.import_module("iostore_agent.winsys")
    except Exception:  # noqa: BLE001 - not Windows: a stand-in module
        ws = types.ModuleType("iostore_agent.winsys")
        sys.modules["iostore_agent.winsys"] = ws
        iostore_agent.winsys = ws
    saved = {k: getattr(ws, k, None) for k in ("device_info", "com")}
    ws.device_info = lambda: {"name": name, "serial": "ST6E-" + secrets.token_hex(4).upper(),
                              "model": "Self-test laptop", "os_version": "Windows 11 (self-test)"}
    ws.com = contextlib.nullcontext
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                with contextlib.suppress(AttributeError):
                    delattr(ws, k)
            else:
                setattr(ws, k, v)


class _Catch(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())


# =========================================================================== Part A
def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    from iostore_agent import appkeeper, cli, local, registration, selfcare, service
    from iostore_agent.appapi import AppApi, OPS, WAIT_SECONDS
    from iostore_agent.client import Client, ServerError
    from iostore_agent.local import AgentFiles

    cfg = load(args.data)
    db = Database(cfg)
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        print("Part A changes data, so it only runs against the demo data folder.")
        return 2
    base = args.base.rstrip("/")
    tag = secrets.token_hex(3).upper()
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st6e-"))
    quiet = logging.getLogger("iostore")
    quiet.addHandler(logging.NullHandler())
    quiet.propagate = False
    pkg = Path(args.package_src)

    # ---------------------------------------------------------------- the root certificate the package brings
    certs = make_certs(tmp)
    srv = https_server(certs)
    url = f"https://127.0.0.1:{srv.server_address[1]}"
    try:
        try:
            got = Client(url, ca_file=certs["root1"]).ping(timeout=5)
            check("The agent reaches a server whose certificate comes from the package's root", got.get("ok") is True)
        except ServerError as exc:
            check("The agent reaches a server whose certificate comes from the package's root", False, exc.message)
        for label, ca in (("another root certificate", certs["root2"]), ("only the computer's own roots", None)):
            try:
                Client(url, ca_file=ca).ping(timeout=5)
                check(f"With {label} the server is refused", False, "it was accepted")
            except ServerError as exc:
                check(f"With {label} the server is refused (code tls, shown in the app)", exc.code == "tls", exc.code)
    finally:
        srv.shutdown()

    saved_root = local.PACKAGE_ROOT
    try:
        check("While building (no package.json) the agent uses the computer's certificate store",
              local.package_info() == {} and local.trusted_root() is None)
        local.PACKAGE_ROOT = tmp / "pkg"
        (tmp / "pkg" / "trust").mkdir(parents=True)
        (tmp / "pkg" / "package.json").write_text(json.dumps({"version": "x", "server_url": base,
                                                              "root_ca": "trust/iostore-root-ca.crt"}))
        check("A package without its root certificate file pins nothing", local.trusted_root() is None)
        shutil.copy(certs["root1"], tmp / "pkg" / "trust" / "iostore-root-ca.crt")
        check("The package's root certificate is the one the agent trusts",
              local.trusted_root() == str(tmp / "pkg" / "trust" / "iostore-root-ca.crt"))
        (tmp / "pkg" / "package.json").write_text("{damaged")
        check("A damaged package.json is read as empty", local.package_info() == {} and local.trusted_root() is None)
    finally:
        local.PACKAGE_ROOT = saved_root

    # ---------------------------------------------------------------- the app keeper
    a, b, c = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1003"
    due = appkeeper.due
    check("Keeper: a person whose app has not asked for 100 seconds gets it started",
          due([(1, a)], {a: 0.0}, {}, 1000.0, 0.0, {1: 0.0}) == [(1, a)])
    check("Keeper: an app that asked 5 seconds ago is left alone", due([(1, a)], {a: 995.0}, {}, 1000.0, 0.0, {1: 0.0}) == [])
    check("Keeper: just after the agent starts, running apps get time to call in",
          due([(1, a)], {}, {}, 100.0, 50.0, {1: 0.0}) == [])
    check("Keeper: just after someone signs in, Windows gets 3 minutes to start the app itself",
          due([(1, a)], {}, {}, 1000.0, 0.0, {1: 900.0}) == [] and due([(1, a)], {}, {}, 1100.0, 0.0, {1: 900.0}) == [(1, a)])
    check("Keeper: not started again within 2 minutes (an app that keeps crashing is not started over and over)",
          due([(1, a)], {}, {1: [1000.0]}, 1100.0, 0.0, {1: 0.0}) == []
          and due([(1, a)], {}, {1: [1000.0]}, 1121.0, 0.0, {1: 0.0}) == [(1, a)])

    class FakeCare:
        def __init__(self):
            self.repairs, self.fails = [], []

        def repaired(self, what, text, detail=None):
            self.repairs.append((what, detail))

        def failed(self, what, text, detail=None):
            self.fails.append((what, detail))

    class Tok:
        closed = 0

        def Close(self):  # noqa: N802
            Tok.closed += 1

    care = FakeCare()
    keeper = appkeeper.AppKeeper(care, Path("IOStore.pyw"), Path("pythonw.exe"))
    clock = [1000.0]
    keeper.clock = lambda: clock[0]
    keeper.started = 0.0
    sessions: list = []
    launched: list = []
    fail_launch = [False]

    def fake_launch(token, pythonw, launcher):
        if fail_launch[0]:
            raise OSError("cannot start")
        launched.append(token.sid)
        return 4000 + len(launched)

    def at(t):
        clock[0] = t
        keeper.round()

    saved = (appkeeper.active_sessions, appkeeper.launch)
    appkeeper.active_sessions = lambda: [(s, sid, type("T", (Tok,), {"sid": sid})()) for s, sid in sessions]
    appkeeper.launch = fake_launch
    try:
        sessions[:] = [(1, a)]
        at(1000.0)                              # session 1 seen for the first time
        clock[0] = 1050.0
        keeper.contact(a)                       # its app asks the agent
        at(1100.0)
        check("Keeper: nothing is started while the app keeps asking", launched == [] and care.repairs == [])
        at(1250.0)                              # 200 seconds without a question: the app stopped
        check("Keeper: the app of a person that stopped asking is started again (counted, not sent to IT as a repair)",
              launched == [a] and keeper.starts == 1 and keeper.restarts == 1 and care.repairs == [],
              f"{launched} {keeper.starts}/{keeper.restarts} {care.repairs}")
        at(1300.0)
        check("Keeper: ... once, not every round", launched == [a])
        sessions[:] = [(1, a), (2, b)]
        keeper.contact(a)
        at(1300.0)                              # session 2 seen for the first time
        clock[0] = 1490.0
        keeper.contact(a)                       # a's app runs again
        at(1500.0)
        check("Keeper: a person whose app never asked gets it started (not counted as 'started again')",
              launched == [a, b] and keeper.starts == 2 and keeper.restarts == 1 and care.repairs == [],
              f"{launched} {keeper.starts}/{keeper.restarts} {care.repairs}")
        clock[0] = 1510.0
        keeper.contact(b)                       # b's app is running now
        sessions[:] = [(2, b)]
        clock[0] = 1590.0
        keeper.contact(b)
        at(1600.0)                              # person a signs out
        clock[0] = 1690.0
        keeper.contact(b)
        sessions[:] = [(2, b), (5, a)]
        at(1700.0)                              # ... and signs in again (a new session), its app not running yet
        clock[0] = 1890.0
        keeper.contact(b)
        at(1900.0)
        check("Keeper: after signing out and in again the app is started for the new session, not as 'started again'",
              launched == [a, b, a] and keeper.restarts == 1 and care.repairs == [],
              f"{launched} {keeper.restarts} {care.repairs}")
        sessions[:] = [(3, c)]
        at(2000.0)
        for i in range(4):
            at(2200.0 + i * 301)
        at(2200.0 + 4 * 301)
        at(2200.0 + 4 * 301)
        check("Keeper: an app that does not come up after 4 starts in an hour is reported once as a failed repair",
              launched.count(c) == 4 and [f[0] for f in care.fails] == ["app_wont_start"], f"{launched} {care.fails}")
        keeper.contact(c)
        check("Keeper: when that app asks again, a later failure would be reported again", c not in keeper.failed_told)
        sessions[:] = [(4, "S-1-5-21-1-2-3-1004")]
        fail_launch[0] = True
        at(9000.0)
        before = (keeper.starts, keeper.restarts, len(care.repairs))
        at(9300.0)
        check("Keeper: a start that does not work is not counted as a start",
              (keeper.starts, keeper.restarts, len(care.repairs)) == before)
        check("Keeper: the people's sign-in tokens are closed after each round", Tok.closed >= 15, str(Tok.closed))
    finally:
        appkeeper.active_sessions, appkeeper.launch = saved

    # sleep: the stuck-check and the keeper use a clock that stops while the laptop sleeps
    t1 = selfcare.awake_seconds()
    time.sleep(0.05)
    check("Sleep: the agent's stuck-check and the app keeper use a clock that does not count sleep",
          selfcare.awake_seconds() > t1 and appkeeper.AppKeeper(None, Path("x"), Path("y")).clock is selfcare.awake_seconds)
    # a stop by Windows (also at shut-down) is clean even when Windows ends the process before the agent finishes
    cfiles = AgentFiles(tmp / "agent-stop").ensure()
    first = selfcare.Care(cfiles, self_restart=True)
    first.on_start([])
    first.mark_stopping("Windows shut down")
    events_before = len(cfiles.pending_events())
    selfcare.Care(cfiles, self_restart=True).on_start([])
    check("Shut-down: a stop by Windows is not reported as a crash, even when the agent had no time to finish",
          (cfiles.read_run() or {}).get("clean") is False and len(cfiles.pending_events()) == events_before)
    crash = selfcare.Care(cfiles, self_restart=True)
    crash.on_start([])
    restarted = [e for e in cfiles.pending_events() if (e.get("details") or {}).get("repair") == "restarted"]
    check("... while a real crash still is", len(restarted) == 1)

    agent_stub = types.SimpleNamespace(files=types.SimpleNamespace(dir=tmp), keeper=appkeeper.AppKeeper(
        FakeCare(), Path("x"), Path("y")), state={})
    api = AppApi(agent_stub, None)
    OPS["selftest_6e"] = lambda self, data, caller: {}
    try:
        r = api.handle({"op": "selftest_6e"}, {"sid": a})
        r2 = api.handle({"op": "selftest_6e"}, {"sid": "S-1-5-18"})
        check("The app's questions tell the keeper this person's app is running",
              r.get("ok") and a in agent_stub.keeper.seen and "S-1-5-18" not in agent_stub.keeper.seen
              and not r2.get("ok"))
    finally:
        OPS.pop("selftest_6e", None)
    check("Keeper: the quiet time (90 s) is well above how often the app asks (every 25 s or sooner)",
          appkeeper.QUIET_SECONDS >= 3 * WAIT_SECONDS, f"{appkeeper.QUIET_SECONDS} / {WAIT_SECONDS}")

    # ---------------------------------------------------------------- registration with the code install.ps1 left
    catch = _Catch()
    logging.getLogger("iostore.register").addHandler(catch)
    files = AgentFiles(tmp / "agent-enroll").ensure()
    code = enroll.create(db, "self-test 6e", 1, 1, None, "self-test")["code"]
    with made_up_laptop(f"SELFTEST6E-{tag}"):
        check("No enroll.json: nothing to register with", files.read_enroll() is None)
        files.enroll_path.write_text(json.dumps({"server": base, "code": "WRONG-" + tag}), encoding="utf-8")
        e = registration.Enroller(files)
        ok = e.step()
        wait = e.next_try - time.monotonic()
        check("A wrong code: not registered, tried again in an hour, the file is kept",
              not ok and not files.registered() and 3000 < wait <= 3600 and files.read_enroll() is not None,
              f"wait {wait:.0f} s")
        files.enroll_path.write_text(json.dumps({"server": f"http://127.0.0.1:{free_port()}", "code": code}),
                                     encoding="utf-8")
        e.wake()
        ok = e.step()
        wait = e.next_try - time.monotonic()
        check("No connection to the server (outside the office): tried again in about a minute or two",
              not ok and not files.registered() and 30 < wait <= 900, f"wait {wait:.0f} s")
        files.enroll_path.write_text(json.dumps({"server": base, "code": code}), encoding="utf-8")
        e.wake()
        ok = e.step()
        cfg_saved = files.config()
        check("With the server reachable the agent registers with the code by itself",
              ok and files.registered() and cfg_saved.get("server_url") == base,
              "" if ok else (catch.lines[-1] if catch.lines else "no answer"))
        check("... and deletes the code at once", not files.enroll_path.exists())
        check("... and keeps the checked copy of its identity", (files.backup_dir / "agent.json").exists()
              and (files.backup_dir / "device-key.pem").exists())
        with db.conn() as c:
            rows = c.execute("SELECT name FROM devices WHERE id=?", (cfg_saved.get("device_id"),)).fetchall()
        check("The server lists the new laptop", rows and rows[0][0] == f"SELFTEST6E-{tag}")
        check("The laptop code never appears in the agent's log",
              all(code not in line for line in catch.lines) and catch.lines, f"{len(catch.lines)} log lines")
    # the register command uses the same code path
    files2 = AgentFiles(tmp / "agent-cli").ensure()
    code2 = enroll.create(db, "self-test 6e cli", 1, 1, None, "self-test")["code"]
    os.environ["IOSTORE_CODE"] = code2
    try:
        with open(os.devnull, "w") as devnull, made_up_laptop(f"SELFTEST6E-{tag}-2"), \
                contextlib.redirect_stdout(devnull):
            rc = cli.main(["register", "--server", base, "--data", str(files2.dir)])
    finally:
        os.environ.pop("IOSTORE_CODE", None)
    check("'register' by hand still works (same code path)", rc == 0 and files2.registered())
    logging.getLogger("iostore.register").removeHandler(catch)

    # ---------------------------------------------------------------- admin time and the Windows prompt
    sys.path.insert(0, args.app_src)
    from iostore_app import notices
    t0 = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
    on = {"admin": {"running": True, "started_utc": t0.strftime(ISO), "ends_utc": (t0 + timedelta(minutes=30)).strftime(ISO)}}
    _n, mem = notices.compare({}, {"admin": None}, [], t0)
    started, _m = notices.compare(mem, on, None, t0)
    text = started[0]["text"] if started else ""
    check("When admin time starts, one short line says to answer Windows' admin box with your own work account",
          text == "When Windows asks for an admin password, sign in with your own work account."
          and started[0]["page"] == "admin", text)
    app_js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    tip = app_js[app_js.find("function signInTip"):app_js.find("function tick")]
    check("While admin time runs, the app shows one short sign-in tip; rare cases are folded under 'Not working?'",
          all(x in tip for x in ("When Windows asks for an admin password", "own work account", "More choices",
                                 '"Not working?"', "u.upn", "Access is denied", "Run as administrator", "Contact IT"))
          and ("signInTip()," in app_js or "signInTip())," in app_js) and "adminSteps" not in app_js and "adminHowCard" not in app_js)
    check("Before asking, 'During admin time' says what to expect in one line",
          "When Windows asks for an admin password, sign in with your own work account." in app_js)

    # ---------------------------------------------------------------- the package files agree with each other
    def text(name):
        return (pkg / name).read_text(encoding="utf-8")

    wd, inst, unin, det = text("IOStore-Watchdog.ps1"), text("install.ps1"), text("uninstall.ps1"), text("detect.ps1")
    ascii_ok = all(all(ord(ch) < 128 for ch in t) for t in (wd, inst, unin, det))
    check("The package scripts are plain ASCII (Windows PowerShell 5.1 reads them right)", ascii_ok)
    check("The watchdog, install and uninstall never use WMI (a frozen program can hold WMI up for minutes)",
          not any(x in t for t in (wd, inst, unin) for x in ("Get-CimInstance", "Get-WmiObject", "Win32_Service",
                                                              "Win32_Process")))
    window_py = (Path(args.app_src) / "iostore_app" / "window.py").read_text(encoding="utf-8")
    install_py = (Path(args.app_src) / "iostore_app" / "install.py").read_text(encoding="utf-8")
    cli_py = (Path(args.agent_src) / "iostore_agent" / "cli.py").read_text(encoding="utf-8")
    repair_task = re.search(r'REPAIR_TASK = r"([^"]+)"', window_py)
    check("Service name: the agent, the watchdog and Intune's check use the same one",
          service.SERVICE_NAME == SERVICE and f"Service     = '{SERVICE}'" in wd and f"'{SERVICE}'" in det)
    check("Service display name is the same everywhere", f"Display     = '{service.DISPLAY_NAME}'" in wd)
    check("The service command is one the agent knows ('service')",
          "'\"{0}\" -B -m iostore_agent service'" in wd and 'add("service", cmd_service' in cli_py)
    check("The Repair button starts the watchdog task the package makes",
          repair_task and repair_task.group(1) == TASK and "TaskPath    = '\\IO Store\\'" in wd
          and "TaskName    = 'IO Store Watchdog'" in wd and "-TaskPath '\\IO Store\\' -TaskName 'IO Store Watchdog'" in det)
    check("The app at sign-in: the watchdog checks the value the app sets",
          'RUN_VALUE = "IOStore"' in install_py and "-Name 'IOStore'" in wd and "IO Store.lnk" in install_py
          and "Start Menu\\Programs\\IO Store.lnk" in wd)
    check("The agent's folder is the same for the agent and the package",
          local.DEFAULT_DATA == r"C:\ProgramData\IOStore\Agent" and "DataDir     = Join-Path $env:ProgramData 'IOStore\\Agent'" in wd)
    check("install.ps1 hands the server over the way the agent reads it (enroll.json: server; no code any more, rc.36)",
          "'enroll.json'" in inst and "@{ server = $Server }" in inst and "$Code" not in inst
          and files.enroll_path.name == "enroll.json")
    check("The watchdog waits for 6 missed health.json writes before restarting the agent",
          "HealthLimit = 180" in wd and selfcare.MONITOR_SECONDS * 6 <= 180)
    check("Intune's check is made for the version being built", "$want = '__VERSION__'" in det)
    sys.path.insert(0, str(pkg))
    import build_package
    pth = build_package.pth_text().splitlines()
    check("The packaged Python's search path: its own library, the agent, the app, and site for pywin32",
          pth == ["Lib", "DLLs", r"Lib\site-packages", r"..\agent", r"..\app", "import site"], str(pth))
    names = {d.metadata["Name"].lower().replace("_", "-") for d in build_package.closure(["cryptography"])}
    check("The package builder finds what cryptography needs", "cryptography" in names, ", ".join(sorted(names)))
    if sys.platform == "win32":
        names = {d.metadata["Name"].lower().replace("_", "-") for d in build_package.closure(build_package.ROOTS)}
        need = {"cryptography", "pywin32", "pywebview", "pythonnet", "clr-loader", "cffi"}
        check("The package builder finds everything the agent and the app need", need <= names,
              ", ".join(sorted(need - names)) or ", ".join(sorted(names)))
    shutil.rmtree(tmp, ignore_errors=True)
    return finish(db, "Step 6e self-test A")


# =========================================================================== Part B
def package(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    import ctypes
    import winreg

    import pywintypes
    import win32api
    import win32com.client
    import win32con
    import win32event
    import win32security
    import win32service
    from iostore_agent import winact
    from iostore_agent.local import AgentFiles, folder_is_private, make_private
    from iostore_app import pipeclient

    cfg = load(args.data)
    db = Database(cfg)
    pkg = Path(args.package)
    dev = AgentFiles(args.agent_data)
    did = int(dev.config().get("device_id") or 0)
    pd = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "IOStore"
    data = pd / "Agent"
    pfiles = Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles", r"C:\Program Files")) / "IO Store"
    files = AgentFiles(data)
    stage = pd.with_name("IOStoreSelfTest")        # like Intune's own cache: SYSTEM and Administrators only
    spkg, runs = stage / "package", stage / "runs"
    zips = sorted(pkg.glob("IOStore-*.zip"))
    version = zips[0].name[len("IOStore-"):-len(".zip")] if len(zips) == 1 else "?"
    me = os.environ.get("USERNAME", "").lower()

    check("PowerShell runs as administrator", bool(ctypes.windll.shell32.IsUserAnAdmin()))
    need = ["install.ps1", "uninstall.ps1", "detect.ps1", "IOStore-Watchdog.ps1"]
    check("The package was built", len(zips) == 1 and all((pkg / n).exists() for n in need), str(pkg))
    check("This PC is registered (its registration is used by the package)", did > 0)
    if not (did and len(zips) == 1 and ctypes.windll.shell32.IsUserAnAdmin()):
        return finish(db, "Step 6e self-test B")

    # the test ends and starts processes of SYSTEM (the service): it needs the debug right admins have
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                         win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY)
    win32security.AdjustTokenPrivileges(tok, False, [(win32security.LookupPrivilegeValue(
        None, win32security.SE_DEBUG_NAME), win32security.SE_PRIVILEGE_ENABLED)])

    # ------------------------------------------------------------ helpers
    def run(cmd, timeout=600):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return r.returncode, (r.stdout or "") + (r.stderr or "")

    def ps_file(script, *a, timeout=900):
        return run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *a], timeout)

    def ps_json(command):
        code, out = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                         command + " | ConvertTo-Json -Compress -Depth 4"], 120)
        try:
            got = json.loads(out.strip() or "[]")
        except ValueError:
            return []
        return got if isinstance(got, list) else [got]

    def show(out, last=12):
        for line in [x for x in out.splitlines() if x.strip()][-last:]:
            print("      " + line.rstrip())

    def as_system(script, *a, timeout=600):
        """Run a package script as SYSTEM, as Intune does (a one-time scheduled task). All it prints is kept; when
        it does not finish, the task's own result is shown and the files are left for a look."""
        stamp = time.strftime("%H%M%S")
        out_file, done_file = runs / f"system-{stamp}.txt", runs / f"system-{stamp}.done"
        wrapper = runs / f"system-{stamp}.ps1"

        def q(x):
            return str(x).replace("'", "''")
        wrapper.write_text("\r\n".join([
            "$ErrorActionPreference = 'Continue'",
            f"$out = '{q(out_file)}'",
            "('started as {0} at {1}; 64-bit {2}; PowerShell {3}' -f [Security.Principal.WindowsIdentity]::GetCurrent().Name,"
            " (Get-Date -Format s), [Environment]::Is64BitProcess, $PSVersionTable.PSVersion) |"
            " Out-File -LiteralPath $out -Encoding utf8",
            "$rc = $null",
            "try {",
            f"    & '{q(script)}' {' '.join(a)} *>&1 | ForEach-Object {{ \"$_\" }} | Out-File -LiteralPath $out -Append -Encoding utf8",
            "    $rc = $LASTEXITCODE",
            "} catch {",
            "    ('ERROR: {0} (line {1})' -f $_.Exception.Message, $_.InvocationInfo.ScriptLineNumber) |"
            " Out-File -LiteralPath $out -Append -Encoding utf8",
            "    $rc = 99",
            "}",
            "if ($null -eq $rc) {",
            "    ('ERROR: the script ended without an exit code: {0}' -f ($Error | Select-Object -First 1)) |"
            " Out-File -LiteralPath $out -Append -Encoding utf8",
            "    $rc = 98",
            "}",
            f"[System.IO.File]::WriteAllText('{q(done_file)}', [string]$rc)",
            ""]), encoding="ascii")
        # the task is made like the package's watchdog task: it also starts on battery (a schtasks task with
        # the standard settings waits for AC power: "Queued")
        name = "IOStoreSelfTest6e"
        maker = runs / f"system-{stamp}-task.ps1"
        maker.write_text("\r\n".join([
            "$ErrorActionPreference = 'Stop'",
            "$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "
            f"'-NoProfile -ExecutionPolicy Bypass -File \"{q(wrapper)}\"'",
            "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew",
            "$p = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest",
            f"Register-ScheduledTask -TaskName '{name}' -Action $a -Settings $s -Principal $p -Force | Out-Null",
            f"Start-ScheduledTask -TaskName '{name}'",
            "'started'", ""]), encoding="ascii")
        c1, o1 = ps_file(maker, timeout=120)
        with contextlib.suppress(OSError):
            maker.unlink()
        if c1 != 0 or "started" not in o1:
            run(["schtasks.exe", "/delete", "/tn", name, "/f"], 60)
            return -2, f"The SYSTEM task could not be made or started: {o1.strip()}"
        begun = time.time()
        while time.time() - begun < timeout and not done_file.exists():
            if time.time() - begun > 90 and not out_file.exists():
                break                          # the task did not even start the script
            time.sleep(2)
        task_says = ""
        if not done_file.exists():
            _c, info = run(["schtasks.exe", "/query", "/tn", name, "/v", "/fo", "LIST"], 60)
            task_says = "\n".join(x.strip() for x in info.splitlines() if x.split(":")[0].strip() in (
                "Status", "Last Run Time", "Last Result", "Run As User", "Task To Run", "Logon Mode"))
        run(["schtasks.exe", "/delete", "/tn", name, "/f"], 60)
        out = out_file.read_text(encoding="utf-8-sig", errors="replace") if out_file.exists() else ""
        try:
            code = int(done_file.read_text(encoding="utf-8-sig").strip())
        except (OSError, ValueError):
            code = -1
        if code == -1:
            out += ("\nThe SYSTEM task did not start the script within 90 seconds." if not out_file.exists()
                    else f"\nThe script did not finish within {timeout // 60} minutes.")
            out += "\nTask Scheduler says:\n" + (task_says or "(nothing)")
        if code != 0:
            out += f"\nKept for a look: {runs}"
        else:
            for f in (out_file, done_file, wrapper):
                with contextlib.suppress(OSError):
                    f.unlink()
        return code, out

    def watchdog(full=False):
        for _ in range(6):
            code, out = ps_file(pd / "Package" / "IOStore-Watchdog.ps1", "-Echo", *(["-Full"] if full else []),
                                timeout=900)
            if "this round is skipped" not in out:
                break
            time.sleep(15)                     # the 5-minute round is running: wait for it
        return code, out

    def detect():
        return ps_file(pkg / "detect.ps1", timeout=120)[1].strip()

    def svc():
        try:
            scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        except pywintypes.error:
            return None
        try:
            try:
                h = win32service.OpenService(scm, SERVICE, win32service.SERVICE_QUERY_CONFIG
                                             | win32service.SERVICE_QUERY_STATUS | win32con.READ_CONTROL)
            except pywintypes.error:
                return None
            try:
                st = win32service.QueryServiceStatusEx(h)
                qc = win32service.QueryServiceConfig(h)
                fa = win32service.QueryServiceConfig2(h, win32service.SERVICE_CONFIG_FAILURE_ACTIONS)
                try:
                    flag = win32service.QueryServiceConfig2(h, getattr(win32service, "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG", 4))
                except pywintypes.error:
                    flag = None
                sd = win32service.QueryServiceObjectSecurity(h, win32security.DACL_SECURITY_INFORMATION)
                sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                    sd, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION)
                return {"state": st["CurrentState"], "pid": int(st["ProcessId"] or 0), "start": qc[1], "bin": qc[3],
                        "account": qc[7], "display": qc[8], "failure": fa, "flag": flag, "sddl": sddl}
            finally:
                win32service.CloseServiceHandle(h)
        finally:
            win32service.CloseServiceHandle(scm)

    def svc_running(seconds=90):
        end = time.time() + seconds
        while time.time() < end:
            s = svc()
            if s and s["state"] == win32service.SERVICE_RUNNING and s["pid"]:
                return s
            time.sleep(2)
        return None

    def health(pid_not=None, seconds=120):
        """Fresh health.json from the running service process (not from pid_not)."""
        end = time.time() + seconds
        while time.time() < end:
            s = svc()
            h = files.read_health() or {}
            try:
                age = (datetime.now(timezone.utc) - datetime.strptime(h.get("written_utc", ""), ISO).replace(
                    tzinfo=timezone.utc)).total_seconds()
            except ValueError:
                age = 9999
            if s and s["pid"] and h.get("pid") == s["pid"] and h.get("pid") != pid_not and age <= 90:
                return h
            time.sleep(2)
        return None

    class Held:
        """A handle on this very process, taken before it is ended. Once a process ends, Windows soon gives its
        number to another program, so 'is number N still running' can say yes about a different program; while
        this handle is open, the number stays with this process."""
        def __init__(self, h, pid):
            self.h, self.pid = h, int(pid)

    def hold(pid):
        for rights in (win32con.SYNCHRONIZE | win32con.PROCESS_TERMINATE | 0x0800 | 0x1000,  # + SUSPEND_RESUME,
                       win32con.SYNCHRONIZE):                                              # QUERY_LIMITED_INFO
            try:
                return Held(win32api.OpenProcess(rights, False, int(pid)), pid)
            except pywintypes.error as exc:
                if exc.winerror == 87:         # ERROR_INVALID_PARAMETER: no such process, it has ended
                    return None
        return None

    def ended(held, seconds=0):
        if held is None:
            return True
        return win32event.WaitForSingleObject(held.h, int(seconds * 1000)) == win32event.WAIT_OBJECT_0

    def end_held(held):
        """End the held process if it still runs (never a program that only got its number later)."""
        if held is None or ended(held, 0):
            return
        try:
            win32api.TerminateProcess(held.h, 1)
        except pywintypes.error:
            run(["taskkill", "/F", "/PID", str(held.pid)], 30)   # safe: the number is still this process's
        ended(held, 10)

    def log_tail(path, last=25, pick=None):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return [f"({path}: {exc.strerror or exc})"]
        if pick:
            lines = [x for x in lines if re.search(pick, x)]
        return lines[-last:] or [f"({path}: nothing to show)"]

    def show_logs(why):
        """Before uninstall removes them: the lines that say what happened (only when something failed)."""
        print(f"INFO  {why}. What the logs say:", flush=True)
        for x in log_tail(files.log_dir / "agent.log", 30,
                          r"appkeeper|app had stopped|app started|IO Store app|WARNING|ERROR|CRITICAL|repair"):
            print("      agent  | " + x[:220])
        for x in log_tail(pd / "Watchdog" / "watchdog.log", 25):
            print("      watchdog | " + x[:220])
        local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "IOStore" / "logs"
        for x in log_tail(local / "tray.log", 15):
            print("      app    | " + x[:220])
        print(flush=True)

    def keeper_counts():
        h = files.read_health() or {}
        k = h.get("app_keeper") if isinstance(h.get("app_keeper"), dict) else {}
        return h.get("pid"), int(k.get("starts") or 0), int(k.get("restarts") or 0)

    def event_since(type_, since, repair=None, seconds=120):
        end = time.time() + seconds
        while time.time() < end:
            for r in q("SELECT seq, summary, details FROM events WHERE device_id=? AND type=? AND ts_utc>=? "
                       "ORDER BY seq DESC", did, type_, since):
                if repair is None or json.loads(r["details"] or "{}").get("repair") == repair:
                    return r
            with contextlib.suppress(OSError):
                files.flag_path.write_text("scan\n", encoding="utf-8")
            time.sleep(3)
        return None

    def q(sql, *a):
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, a).fetchall()]

    def program_procs():
        return ps_json("Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like '"
                       + str(pfiles) + "\\*' } | ForEach-Object { $o = Invoke-CimMethod -InputObject $_ "
                       "-MethodName GetOwner; [pscustomobject]@{ pid = [int]$_.ProcessId; exe = $_.ExecutablePath; "
                       "cmd = $_.CommandLine; user = [string]$o.User; session = [int]$_.SessionId } }")

    def my_tray(seconds=0):
        end = time.time() + seconds
        while True:
            for p in program_procs():
                if (p.get("exe") or "").lower().endswith("pythonw.exe") and "--tray" in (p.get("cmd") or "") \
                        and (p.get("user") or "").lower() == me:
                    return p
            if time.time() >= end:
                return None
            time.sleep(3)

    def reg_values():
        out = {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\IOStore") as k:
                i = 0
                while True:
                    try:
                        n, v, _t = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out[n] = v
                    i += 1
        except OSError:
            return None
        return out

    def task():
        try:
            sched = win32com.client.Dispatch("Schedule.Service")
            sched.Connect()
            return sched.GetFolder("\\IO Store").GetTask("IO Store Watchdog")
        except pywintypes.com_error:
            return None

    def no_write_for_people(path):
        got = winact.file_aces(str(path))
        if not got or got[1] is None:
            return False
        people = {"S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-4"}
        write = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
        return not any(t not in winact.DENY_TYPES and sid in people and mask & write for t, _f, mask, sid in got[1])

    def rights(text):
        """SDDL rights: two-letter codes, or a hex mask turned into the codes that matter here ("?" = unknown)."""
        if text.lower().startswith("0x"):
            mask = int(text, 16)
            out = [code for bit, code in ((0x10000000, "GA"), (0x40000000, "GW"), (0x40000, "WD"), (0x80000, "WO"),
                                          (0x10000, "SD"), (0x2, "FW"), (0x10, "WP")) if mask & bit]
            return out
        return [text[i:i + 2] for i in range(0, len(text), 2)] if len(text) % 2 == 0 else ["?"]

    def sha(path):
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def dev_agent_pids():
        return [int(p["pid"]) for p in ps_json(
            "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -match "
            "'iostore_agent' -and $_.CommandLine -match '\\srun(\\s|$)' } | ForEach-Object { [pscustomobject]@{ pid = "
            "[int]$_.ProcessId } }")]

    suspended = []

    def suspend(held):
        if held is None:
            return False
        return ctypes.windll.ntdll.NtSuspendProcess(ctypes.c_void_p(int(held.h))) == 0

    # ------------------------------------------------------------ leftovers of an earlier run
    moved_aside = None
    if svc() is not None or reg_values() is not None:
        print("INFO  An earlier IO Store package is installed here (an earlier test run): removing it first")
        code, out = ps_file(pkg / "uninstall.ps1", "-RemoveData")
        show(out, 6)
    if pd.exists():
        left = sorted(x.name for x in pd.iterdir())
        key_copy = pd / "Agent" / "device-key.pem"
        if set(left) <= {"Agent", "Watchdog"} and key_copy.exists() and sha(key_copy) == sha(dev.key_path):
            shutil.rmtree(pd)
            print(f"INFO  Removed {pd}: the copy of this PC's registration an earlier test run left")
        else:
            moved_aside = pd.with_name(f"IOStore-before-6e-{time.strftime('%Y%m%d-%H%M%S')}")
            pd.rename(moved_aside)
            print(f"INFO  {pd} was there already; it was moved to {moved_aside}")
    if stage.exists():
        shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    make_private(stage)
    shutil.copytree(pkg, spkg)
    runs.mkdir()

    tid = audit.selftest_begin(db, did, "Step 6e self-test B", minutes=60)
    t_start = now_utc()
    try:
        # ======================================================== 1. the PC goes from the dev agent to the package
        pids = dev_agent_pids()
        if pids:
            held = [hold(p) for p in pids]
            dev.stop_path.write_text("stop\n", encoding="utf-8")
            stopped = all(ended(hp, 20) for hp in held)
            for hp in held:
                end_held(hp)
            check("The dev agent stops (the package's service takes over)", stopped)
            with contextlib.suppress(OSError):
                dev.stop_path.unlink()
        dev_py = Path(args.dev_python)
        run([str(dev_py), str(Path(args.app_src) / "IOStore.pyw"), "--quit"], 60)
        time.sleep(3)
        for p in ps_json("Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^pythonw?\\.exe$' -and "
                         "$_.CommandLine -match 'IOStore\\.pyw' } | ForEach-Object { [pscustomobject]@{ pid = "
                         "[int]$_.ProcessId } }"):
            run(["taskkill", "/F", "/PID", str(p["pid"])], 30)

        pd.mkdir(parents=True, exist_ok=True)
        make_private(pd)
        data.mkdir(exist_ok=True)
        for name in ("agent.json", "device-key.pem", "state.json"):
            if (dev.dir / name).exists():
                shutil.copy2(dev.dir / name, data / name)
        if dev.backup_dir.exists():
            shutil.copytree(dev.backup_dir, data / "backup", dirs_exist_ok=True)
        make_private(data)
        # the agent's own repair count starts empty, so this test's repairs make "keeps needing repairs"
        state = files.state()
        state.pop("care", None)
        files.save_state(state)
        check("This PC's registration is copied to the package's folder (SYSTEM and Administrators only)",
              files.registered() and sha(files.key_path) == sha(dev.key_path) and folder_is_private(data) is True)

        # ======================================================== 2. install, as Intune does (SYSTEM)
        print("INFO  install.ps1 runs as SYSTEM, as Intune runs it (1 to 3 minutes)...", flush=True)
        t_install = now_utc()
        code, out = as_system(spkg / "install.ps1", timeout=600)
        show(out, 14 if code == 0 else 40)
        check("install.ps1 installs the package (as SYSTEM)", code == 0, f"exit code {code}")
        s = svc_running(60)
        check("The 'IO Store Agent' service runs", s is not None)
        if not s:
            return finish(db, "Step 6e self-test B")
        want_bin = f'"{pfiles}\\python\\python.exe" -B -m iostore_agent service'
        check("... as SYSTEM, starting with Windows, with the packaged Python",
              s["account"] == "LocalSystem" and s["start"] == win32service.SERVICE_AUTO_START and s["bin"] == want_bin,
              f"{s['account']} / start {s['start']} / {s['bin']}")
        acts = [tuple(x) for x in (s["failure"] or {}).get("Actions") or ()]
        check("... and Windows starts it again after 5 s, 30 s, 60 s when it fails",
              acts == [(1, 5000), (1, 30000), (1, 60000)] and (s["failure"] or {}).get("ResetPeriod") == 86400
              and s["flag"] in (True, 1), f"{acts} flag {s['flag']}")
        aces = re.findall(r"\(A;[^;]*;([^;]*);;;([A-Z]{2}|S-[0-9-]+)\)", s["sddl"])
        people = [rights(r) for r, who in aces if who in ("IU", "AU", "BU", "WD", "SU")]
        check("People signed in cannot stop, change or delete the service",
              people and not any(set(r) & {"RP", "WP", "DC", "SD", "WD", "WO", "GA", "GW", "?"} for r in people),
              s["sddl"])
        h = health(seconds=120)
        check("The agent answers as the service (health.json from the service's process)",
              h is not None and h.get("service") is True and h.get("version") == version,
              f"version {h.get('version')}, process {h.get('pid')}" if h else "no health.json")
        for _ in range(45):                    # the first health.json is written before the first report
            if not h or (h.get("registered") is True and h.get("net") == "ok"):
                break
            time.sleep(2)
            h = files.read_health() or h
        check("... registered and connected to the server", h and h.get("registered") is True and h.get("net") == "ok",
              f"{(h or {}).get('registered')} / {(h or {}).get('net')}")
        for _ in range(30):                    # the parts start after the first health.json; it is written every 30 s
            if h and "app-keeper" in (h.get("parts") or {}):
                break
            time.sleep(2)
            h = files.read_health() or h
        check("... with all its parts running, the app keeper among them",
              h and all((h.get("parts") or {}).values()) and "app-keeper" in (h.get("parts") or {}),
              str((h or {}).get("parts")))
        procs = {int(p["pid"]): p for p in program_procs()}
        sp = procs.get(s["pid"]) or {}
        check("The service's process is the packaged Python",
              (sp.get("exe") or "").lower() == str(pfiles / "python" / "python.exe").lower(), sp.get("exe") or "?")
        seen = None
        for _ in range(40):
            dev_row = q("SELECT last_seen_utc, agent_version FROM devices WHERE id=?", did)
            if dev_row and (dev_row[0]["last_seen_utc"] or "") >= t_install:
                seen = dev_row[0]
                break
            files.flag_path.write_text("scan\n", encoding="utf-8")
            time.sleep(3)
        check("The server hears from the packaged agent (same laptop, same number)", seen is not None
              and seen["agent_version"] == version, str(seen))
        regv = reg_values() or {}
        zip_copy = pd / "Package" / f"IOStore-{version}.zip"
        check("Registry HKLM\\SOFTWARE\\IOStore: version, not broken, the package copy's fingerprint",
              regv.get("Version") == version and regv.get("Broken") == 0 and zip_copy.exists()
              and regv.get("PackageSha256") == sha(zip_copy), f"{regv.get('Version')} / Broken {regv.get('Broken')}")
        check("The program folder: people may run it, not change it",
              no_write_for_people(pfiles) and no_write_for_people(pfiles / "python" / "python.exe")
              and no_write_for_people(pfiles / "agent" / "iostore_agent" / "agent.py"))
        check("The package copy, the watchdog and the agent's folder: SYSTEM and Administrators only",
              folder_is_private(pd / "Package") is True and folder_is_private(pd / "Package" / "IOStore-Watchdog.ps1")
              is True and folder_is_private(data) is True and folder_is_private(files.key_path) is True)
        t = task()
        if t is not None:
            definition = t.Definition
            trig = [definition.Triggers.Item(i + 1) for i in range(definition.Triggers.Count)]
            kinds = sorted(x.Type for x in trig)
            rep = [x.Repetition.Interval for x in trig if x.Type == 1]
            user = str(definition.Principal.UserId or "").upper()
            check("Watchdog task: as SYSTEM, at start-up and every 5 minutes",
                  user in ("S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM") and kinds == [1, 8] and rep == ["PT5M"],
                  f"{user} {kinds} {rep}")
            st = definition.Settings
            check("... also on battery: it starts on battery and keeps running when the power cable is pulled",
                  not st.DisallowStartIfOnBatteries and not st.StopIfGoingOnBatteries and not st.RunOnlyIfIdle,
                  f"start on battery {not st.DisallowStartIfOnBatteries}, stop on battery {st.StopIfGoingOnBatteries}")
            tsd = t.GetSecurityDescriptor(4)
            au = [rights(r) for r in re.findall(r"\(A;[^;]*;([^;]*);;;AU\)", tsd)]
            check("Everyone signed in may start it (Repair), nobody but IT may change it",
                  au and not any(set(r) & {"GW", "GA", "FA", "FW", "WD", "WO", "SD", "?"} for r in au), tsd)
        else:
            check("Watchdog task: as SYSTEM, at start-up and every 5 minutes", False, "task not found")
        check("Intune's check says installed", detect() == f"IO Store {version} is installed", detect())
        code, out = run([str(pfiles / "python" / "python.exe"), "-B", "-c",
                         "import sys, webview.platforms.winforms, iostore_app.window; print(sys.prefix)"], 120)
        check("The packaged app window's parts load (pywebview with WebView2)", code == 0 and str(pfiles).lower()
              in out.lower(), out.strip().splitlines()[-1] if out.strip() else "")
        st = {}
        with contextlib.suppress(Exception):
            st = pipeclient.ask("status", None, 20)
        check("The IO Store app's connection to the packaged agent works", st.get("ok") and
              (st.get("net") or {}).get("state") == "ok", str(st.get("net") or st.get("error")))
        tray = my_tray(360)
        check("The service starts the IO Store app for you (as you, without admin rights)", tray is not None,
              f"process {tray['pid']}" if tray else "not started within 6 minutes")
        run_value = ""
        with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                                          r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") as k:
            run_value = winreg.QueryValueEx(k, "IOStore")[0]
        check("At sign-in, the packaged app starts", str(pfiles / "python" / "pythonw.exe").lower() in run_value.lower())

        # ======================================================== 3. a round with nothing to repair; the task runs
        code, out = watchdog(full=True)
        check("Watchdog, full round: everything as installed, nothing repaired",
              code == 0 and "Full check: all" in out and "put right" not in out and not files.watchdog_path.exists(),
              ([x for x in out.splitlines() if x.strip()] or ["no output"])[-1].strip())
        if t is not None:
            for _ in range(60):
                if task().State != 4:          # not running right now (a 5-minute round)
                    break
                time.sleep(2)
            t = task()
            before = t.LastRunTime
            run(["schtasks.exe", "/run", "/tn", TASK], 60)
            ok = False
            for _ in range(60):
                time.sleep(2)
                t = task()
                if t is not None and t.LastRunTime != before and t.State != 4:
                    ok = t.LastTaskResult == 0
                    break
            check("The watchdog task runs when started (as the Repair button does) and finishes well", ok,
                  f"result {t.LastTaskResult if t is not None else '?'}")

        # ======================================================== 4. breakdowns, each repaired
        # f) your IO Store app ends: the service starts it again, as you (do not ask the agent meanwhile: the
        #    keeper takes any question from you as "the app is running")
        name1 = "Breakdown 1: your IO Store app ended; the service started it again (as you)"
        tray = my_tray(300)
        if tray:
            time.sleep(30)                     # it has asked the agent: the agent knows it ran
            _p, starts0, restarts0 = keeper_counts()
            hp = hold(tray["pid"])
            run(["taskkill", "/F", "/PID", str(tray["pid"])], 30)
            killed = ended(hp, 20)
            print("INFO  Your IO Store app was ended; the service should start it again within 2 to 4 minutes...",
                  flush=True)
            new = None
            end = time.time() + 480
            while time.time() < end and new is None:
                cand = my_tray(0)
                new = cand if cand and cand["pid"] != tray["pid"] else None
                if new is None:
                    time.sleep(5)
            counted = False
            for _ in range(24):                # health.json is written every 30 seconds
                _p, starts1, restarts1 = keeper_counts()
                if starts1 > starts0:
                    counted = True
                    break
                time.sleep(5)
            again = counted and restarts1 > restarts0
            check(name1, killed and new is not None and counted,
                  f"ended: {'yes' if killed else 'NO'}; app running again: "
                  f"{'yes, process ' + str(new['pid']) if new else 'NO (8 minutes)'}; "
                  f"started by the service: {'yes' if counted else 'NO'}"
                  f"{' (as started again)' if again else ''}")
            if not (killed and new is not None and counted):
                show_logs("Breakdown 1 failed")
        else:
            check(name1, False, "the app was not running (5 minutes after install)")
            show_logs("Your IO Store app did not start after install")

        # a) the agent ends (crash): Windows starts it again
        s = svc()
        since = now_utc()
        hp = hold(s["pid"])
        run(["taskkill", "/F", "/PID", str(s["pid"])], 30)
        check("Breakdown 2: the agent was ended by force", ended(hp, 20))
        h = health(pid_not=s["pid"], seconds=120)
        ev = event_since("AGENT_REPAIRED", since, "restarted")
        check("... Windows started it again within seconds, and IT sees the repair", h is not None and ev is not None,
              ev["summary"][:80] if ev else "no event")

        # b) someone stops the service: the watchdog starts it
        s = svc()
        since = now_utc()
        hp = hold(s["pid"])
        run(["sc.exe", "stop", SERVICE], 60)
        ended(hp, 45)
        code, out = watchdog()
        h = health(pid_not=s["pid"], seconds=120)
        ev = event_since("AGENT_REPAIRED", since, "service_started")
        check("Breakdown 3: the service was stopped; the watchdog started it again", h is not None and ev is not None,
              ev["summary"][:80] if ev else "no event")

        # c) someone deletes the service: the watchdog sets it up again
        s = svc()
        since = now_utc()
        hp = hold(s["pid"])
        run(["sc.exe", "stop", SERVICE], 60)
        ended(hp, 45)
        run(["sc.exe", "delete", SERVICE], 60)
        for _ in range(20):
            if svc() is None:
                break
            time.sleep(1)
        deleted = svc() is None
        code, out = watchdog()
        s2 = svc_running(90)
        h = health(pid_not=s["pid"], seconds=120)
        ev = event_since("AGENT_REPAIRED", since, "service_recreated")
        acts = [tuple(x) for x in ((s2 or {}).get("failure") or {}).get("Actions") or ()]
        check("Breakdown 4: the service was deleted; the watchdog set it up again, the same way, and started it",
              deleted and s2 is not None and s2["bin"] == want_bin and s2["account"] == "LocalSystem"
              and acts == [(1, 5000), (1, 30000), (1, 60000)] and h is not None and ev is not None,
              ev["summary"][:80] if ev else ("not deleted" if not deleted else "no event"))

        # d) a file is added to the program: found by the full check, removed
        extra = pfiles / "python" / "Lib" / "site-packages" / "zz-selftest-6e.pth"
        extra.write_text("# added by the Step 6e self-test: the watchdog must remove this file\n", encoding="ascii")
        since = now_utc()
        code, out = watchdog(full=True)
        h = health(seconds=120)
        ev = event_since("AGENT_REPAIRED", since, "files_restored")
        check("Breakdown 5: a file was added to the program; the watchdog removed it", not extra.exists()
              and h is not None and ev is not None, ev["summary"][:90] if ev else "no event")

        # e) a program file is changed: found by the 5-minute check, put back
        target = pfiles / "agent" / "iostore_agent" / "netcheck.py"
        good = sha(target)
        with open(target, "a", encoding="ascii") as f:
            f.write("\n# changed by the Step 6e self-test\n")
        since = now_utc()
        code, out = watchdog()
        h = health(seconds=120)
        ev = event_since("AGENT_REPAIRED", since, "files_restored")
        check("Breakdown 6: a program file was changed; the watchdog put it back", sha(target) == good
              and h is not None and ev is not None, ev["summary"][:90] if ev else "no event")

        # g) the agent freezes: health.json gets old; the watchdog restarts the service. Judged by what happened:
        #    the frozen process ended, a new agent answers, IT sees the repair (each shown on its own).
        s = svc()
        since = now_utc()
        hp = hold(s["pid"])
        frozen = suspend(hp)
        if frozen:
            suspended.append(hp)
        print("INFO  The agent is frozen on purpose; the watchdog should notice within about 4 to 7 minutes...",
              flush=True)
        repaired_h = None
        old_ended = False
        end = time.time() + 900
        last_run = 0.0
        while frozen and time.time() < end:
            old_ended = ended(hp, 0)
            cur = svc()
            hh = files.read_health() or {}
            if old_ended and cur and cur["pid"] != s["pid"] and hh.get("pid") == cur["pid"]:
                repaired_h = health(pid_not=s["pid"], seconds=90)
                if repaired_h is not None:
                    break
            try:
                age = (datetime.now(timezone.utc) - datetime.strptime(hh.get("written_utc", ""), ISO).replace(
                    tzinfo=timezone.utc)).total_seconds()
            except ValueError:
                age = 0
            if not old_ended and age > 190 and time.time() - last_run > 60:
                watchdog()                     # (when a scheduled round holds the lock, it skips; tried again)
                last_run = time.time()
                continue
            time.sleep(5)
        if frozen and repaired_h is None:      # a watchdog round may have ended after the time was up
            old_ended = ended(hp, 60)
            repaired_h = health(pid_not=s["pid"], seconds=120) if old_ended else None
        ev = event_since("AGENT_REPAIRED", since, "agent_not_answering", seconds=120) if frozen else None
        ok7 = frozen and old_ended and repaired_h is not None and ev is not None
        check("Breakdown 7: the agent froze; the watchdog noticed and restarted it", ok7,
              f"frozen: {'yes' if frozen else 'NO'}; frozen agent ended: {'yes' if old_ended else 'NO'}; "
              f"new agent answers: {'yes, process ' + str(repaired_h['pid']) if repaired_h else 'NO'}; "
              f"IT told: {'yes' if ev else 'NO'}")
        if not ok7:
            show_logs("Breakdown 7 failed")
        if frozen and ended(hp, 0):
            suspended.remove(hp)

        # h) marked broken: Intune's check fails; the watchdog takes the mark away when all is right
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\IOStore", 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "Broken", 0, winreg.REG_DWORD, 1)
        not_found = detect() == ""
        watchdog()
        check("Marked broken: Intune's check says 'not installed'; the watchdog takes the mark away when all is right",
              not_found and (reg_values() or {}).get("Broken") == 0 and detect().startswith("IO Store"))

        # i) the protected package copy is damaged: Intune's check fails, Intune installs again (by hand here)
        with open(zip_copy, "ab") as f:
            f.write(b"damaged by the Step 6e self-test")
        not_found = detect() == ""
        s = svc()
        print("INFO  The package copy was damaged on purpose; installing again, as Intune would (1 to 3 minutes)...",
              flush=True)
        code, out = ps_file(spkg / "install.ps1", timeout=900)
        show(out, 6)
        h = health(pid_not=s["pid"], seconds=120)
        check("Package copy damaged: Intune's check says 'not installed'; installing again (as administrator) "
              "repairs it and keeps the registration",
              not_found and code == 0 and detect().startswith("IO Store") and h is not None
              and int(files.config().get("device_id") or 0) == did, f"exit code {code}")

        # the self-test's repairs: IT would have been told "keeps needing repairs" (marked self-test here)
        ev = event_since("AGENT_UNSTABLE", t_start, seconds=60)
        teams = q("SELECT 1 FROM alerts_outbox WHERE event_seq=?", ev["seq"]) if ev else []
        marked = bool(ev) and json.loads(q("SELECT details FROM events WHERE seq=?", ev["seq"])[0]["details"]
                                         or "{}").get("self_test") is True
        check("All these repairs in one day: 'keeps needing repairs' is reported, marked self-test, not sent to Teams",
              ev is not None and marked and not teams, ev["summary"][:70] if ev else "no event")
    finally:
        for hp in suspended:
            end_held(hp)                       # the frozen agent, if the watchdog did not end it
        # ======================================================== 5. uninstall, as Intune does (SYSTEM)
        if svc() is not None or reg_values() is not None or pfiles.exists():
            print("INFO  uninstall.ps1 runs as SYSTEM, as Intune runs it...", flush=True)
            code, out = as_system(spkg / "uninstall.ps1", "-RemoveData", timeout=600)
            show(out, 10)
            run_value = ""
            with contextlib.suppress(OSError), winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") as k:
                run_value = winreg.QueryValueEx(k, "IOStore")[0]
            check("uninstall.ps1 removes everything: service, task, program, package copy, registry, the app at sign-in",
                  code == 0 and svc() is None and task() is None and not pfiles.exists() and reg_values() is None
                  and not pd.exists() and str(pfiles).lower() not in run_value.lower(), f"exit code {code}")
            check("Intune's check says 'not installed' after uninstall", detect() == "")
        if pd.exists() and svc() is None and reg_values() is None:
            shutil.rmtree(pd, ignore_errors=True)      # the copy of this PC's registration made for the test
        if not [r for r in RESULTS if not r[1]]:
            shutil.rmtree(stage, ignore_errors=True)
        else:
            print(f"INFO  For a look: {stage}")
        if moved_aside is not None and not pd.exists():
            moved_aside.rename(pd)
            print(f"INFO  {pd} was put back")
        audit.selftest_end(db, tid, grace_seconds=120)
    return finish(db, "Step 6e self-test B")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", default="http://127.0.0.1:8601")
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    a.add_argument("--package-src", required=True)
    b = sub.add_parser("package")
    b.add_argument("--base", default="http://127.0.0.1:8600")
    b.add_argument("--data", required=True)
    b.add_argument("--agent-data", required=True)
    b.add_argument("--agent-src", required=True)
    b.add_argument("--app-src", required=True)
    b.add_argument("--package", required=True)
    b.add_argument("--dev-python", required=True)
    args = ap.parse_args()
    return fake(args) if args.part == "fake" else package(args)


if __name__ == "__main__":
    sys.exit(main())
