"""Self-test for Step 12 (5.0.0-rc.36): laptops join without a code.

    python tests/selftest_step12.py fake --data <demo data folder> [--agent-src <agent folder>]

Everything runs in a throw-away data folder of its own, with a pretend Microsoft on this computer (nothing is sent)
and pretend Windows device certificates made here:

 - A laptop proves it belongs to the company with its Windows device certificate (issued by MS-Organization-Access,
   named by its Entra device ID): it signs the server's one-time challenge. The server checks the signature, and
   asks Microsoft (Device.Read.All) that the device is enabled, managed by Intune and has this very certificate.
   Then it joins at once.
 - Anything else (no certificate, another issuer, a wrong signature, an old challenge, a device Microsoft does not
   know or that is turned off or not in Intune, Microsoft 365 not connected or Device.Read.All not granted) makes
   it wait in the panel: IT allows it (it joins at its next ask) or refuses it (it can be allowed later).
 - The same laptop reinstalled joins again; another laptop with the same name is not taken over.
 - Laptop codes: refused by the real server and its command line; the demo and test copies keep them (self-tests).
 - The agent: it asks for a challenge, signs it with the device certificate, waits politely, and joins; the IO Store
   app says the laptop waits for IT. The package has no code any more; the panel has no Laptop codes.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from iostore_server import agentapi, audit, graph, joining  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import SCHEMA_VERSION, Database, now_utc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
SECRET = "pretend-secret-value-for-the-self-test~"
ROOT = Path(__file__).resolve().parent.parent
# Windows' modules, pretended on Linux (the VM, the sandbox) so the agent's plain logic can run
WIN_MODULES = ("pywintypes", "win32api", "win32con", "win32net", "win32process", "win32security", "pythoncom",
               "win32com", "win32com.client", "win32netcon", "win32service", "win32ts", "winreg", "win32event",
               "win32file", "win32pipe", "win32job", "win32profile", "win32gui", "win32evtlog")


# --------------------------------------------------------------------------- pretend Windows device certificates
def _name(*parts) -> x509.Name:
    return x509.Name([x509.NameAttribute(oid, value) for oid, value in parts])


class Certs:
    def __init__(self):
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca_name = _name((NameOID.DOMAIN_COMPONENT, "net"), (NameOID.DOMAIN_COMPONENT, "windows"),
                             (NameOID.COMMON_NAME, "MS-Organization-Access"),
                             (NameOID.ORGANIZATIONAL_UNIT_NAME, "82dbaca4-3e81-46ca-9c73-0950c1eaca97"))

    def device(self, guid: str, issuer: str = "MS-Organization-Access") -> tuple[rsa.RSAPrivateKey, bytes]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        iss = self.ca_name if issuer == "MS-Organization-Access" else _name((NameOID.COMMON_NAME, issuer))
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(_name((NameOID.COMMON_NAME, guid))).issuer_name(iss)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3650))
                .sign(self.ca_key, hashes.SHA256()))
        return key, cert.public_bytes(serialization.Encoding.DER)


def alt_id(der: bytes) -> dict:
    """An alternativeSecurityIds entry as Microsoft Entra ID keeps it for a device's certificate."""
    cert = x509.load_der_x509_certificate(der)
    pub = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    text = "X509:<SHA1-TP-PUBKEY>" + hashlib.sha1(der).hexdigest().upper() + \
        base64.b64encode(hashlib.sha256(pub).digest()).decode()          # noqa: S324
    return {"type": 2, "identityProvider": None, "key": base64.b64encode(text.encode("utf-16-le")).decode()}


def proof(key, der: bytes, nonce: str, public_key: str, text: bytes | None = None) -> dict:
    data = text if text is not None else joining.signed_text(nonce, public_key)
    return {"cert": base64.b64encode(der).decode(), "sig": base64.b64encode(
        key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()}


def laptop(name: str, serial: str) -> dict:
    k = Ed25519PrivateKey.generate()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw,
                                                       serialization.PublicFormat.Raw)).decode()
    return {"name": name, "serial": serial, "model": "Lenovo ThinkBook 14", "os_version": "Windows 11 Pro 24H2",
            "agent_version": "5.0.0-rc.36", "public_key": pub, "person": "someone@example.invalid"}


# --------------------------------------------------------------------------- a pretend Microsoft
class Fake:
    devices: dict[str, dict] = {}
    deny_devices = False
    asked: list[str] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        return self._send(200, {"access_token": "pretend-token", "expires_in": 3600, "token_type": "Bearer"})

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer pretend-token":
            return self._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query)
        if url.path == "/v1.0/devices":
            if Fake.deny_devices:
                return self._send(403, {"error": {"code": "Authorization_RequestDenied"}})
            f = (q.get("$filter") or [""])[0]
            Fake.asked.append(f)
            guid = f.split("'")[1] if "'" in f else ""
            return self._send(200, {"value": [Fake.devices[guid]] if guid in Fake.devices else []})
        if url.path in ("/v1.0/deviceManagement/managedDevices", "/v1.0/users"):
            return self._send(200, {"value": []})
        return self._send(404, {"error": {"code": "NotFound"}})


def entra_device(guid: str, der: bytes, enabled=True, managed=True) -> dict:
    return {"id": str(uuid.uuid4()), "deviceId": guid, "displayName": "IOTPL900PC900", "accountEnabled": enabled,
            "trustType": "AzureAd", "isManaged": managed, "isCompliant": True, "alternativeSecurityIds": [alt_id(der)]}


def stub_windows() -> None:
    try:
        import win32api  # noqa: F401
        return
    except ImportError:
        pass
    for name in WIN_MODULES + ("winerror", "webview"):
        sys.modules.setdefault(name, mock.MagicMock(name=name))
    import ctypes
    if not hasattr(ctypes, "windll"):
        ctypes.windll = mock.MagicMock(name="windll")
        ctypes.WinDLL = mock.MagicMock(name="WinDLL")


# =========================================================================== part A
def fake(args) -> int:
    demo_cfg = load(args.data)
    demo_db = Database(demo_cfg)
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st12-"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        cfg = load(tmp / "data")
        db = Database(cfg)
        db.migrate()
        with db.tx() as c:
            c.execute("INSERT INTO meta(key, value) VALUES('demo', '1')")     # only so the pretend Microsoft may be used
        certs = Certs()
        address = "10.20.30.40"

        def join(data: dict) -> tuple[int, dict]:
            return joining.join(db, cfg, data, address)

        def challenge() -> str:
            return joining.CHALLENGES.issue()

        def events(kind: str, name: str) -> list[dict]:
            with db.conn() as c:
                return [dict(r) for r in c.execute("SELECT * FROM events WHERE type=? AND summary LIKE ?",
                                                    (kind, f"%{name}%"))]

        def request_row(pub: str) -> dict:
            with db.conn() as c:
                r = c.execute("SELECT * FROM join_requests WHERE public_key=?", (pub,)).fetchone()
            return dict(r) if r else {}

        check("Database version 21: the laptops waiting to join have their own table",
              db.schema_version() == SCHEMA_VERSION >= 21 and request_row("x") == {})

        # ---------------------------------------------------------------- the device certificate
        g1 = str(uuid.uuid4())
        k1, der1 = certs.device(g1)
        a = laptop("IOTPL901PC901", "PF1ST12A")
        n = challenge()
        did, thumb, _der = joining.check_proof(proof(k1, der1, n, a["public_key"]), n, a["public_key"])
        check("The Windows device certificate is read: its Entra device ID (its name) and thumbprint, and the signature "
              "of the server's challenge and the agent's own key is checked",
              did == g1 and thumb == hashlib.sha1(der1).hexdigest().upper())          # noqa: S324
        bad = {}
        for label, pf, nn, pub in (
                ("another text", proof(k1, der1, n, a["public_key"], b"something else"), n, a["public_key"]),
                ("another agent key", proof(k1, der1, n, a["public_key"]), n, laptop("X", "")["public_key"]),
                ("another issuer", proof(*certs.device(g1, issuer="Contoso Device CA"), n, a["public_key"]), n,
                 a["public_key"]),
                ("no certificate", {"cert": "", "sig": "AAAA"}, n, a["public_key"])):
            try:
                joining.check_proof(pf, nn, pub)
                bad[label] = "taken"
            except ValueError as exc:
                bad[label] = str(exc)
        check("A signature of another text or for another agent key, a certificate of another issuer, and no certificate "
              "are refused", all(v != "taken" for v in bad.values()), json.dumps(bad)[:300])

        # ---------------------------------------------------------------- no proof: waits for IT
        w = laptop("IOTPL902PC902", "PF2ST12B")
        st1, ans1 = join(dict(w, no_proof="this laptop has no Windows device certificate (it is not joined to "
                                          "Microsoft Entra ID)"))
        st2, ans2 = join(dict(w, no_proof="the same again"))
        row = request_row(w["public_key"])
        check("A laptop with no Windows device certificate waits for IT (202), once in the list and once in the log "
              "(it asks again every 5 minutes)",
              st1 == st2 == 202 and ans1.get("waiting") and row.get("status") == "waiting" and row.get("tries") == 2
              and len(events("LAPTOP_WAITING", w["name"])) == 1 and joining.waiting_count(db) == 1,
              f"{st1} {st2} {row.get('tries')}")

        # ---------------------------------------------------------------- Microsoft 365 not connected yet
        b = laptop("IOTPL903PC903", "PF3ST12C")
        n = challenge()
        st, ans = join(dict(b, nonce=n, entra=proof(k1, der1, n, b["public_key"])))
        check("A right proof while Microsoft 365 is not connected: the laptop waits, and says why",
              st == 202 and "not connected" in ans.get("why", ""), ans.get("why", ""))

        # ---------------------------------------------------------------- connected: joins at once
        graph.save_settings(db, cfg, TENANT, CLIENT, SECRET, "self-test")
        db.set_setting("graph_login_base", base, "self-test")
        db.set_setting("graph_api_base", base, "self-test")
        Fake.devices[g1] = entra_device(g1, der1)
        n = challenge()
        st, ans = join(dict(a, nonce=n, entra=proof(k1, der1, n, a["public_key"])))
        with db.conn() as c:
            dev = c.execute("SELECT * FROM devices WHERE name=?", (a["name"],)).fetchone()
        reg = events("LAPTOP_REGISTERED", a["name"])
        det = json.loads(reg[-1]["details"]) if reg else {}
        check("With Microsoft 365 connected, a laptop whose certificate Entra ID knows, enabled and managed by Intune, "
              "joins at once (no code, nobody has to do anything); the log says how",
              st == 200 and ans.get("device_id") == (dev["id"] if dev else -1) and dev and dev["status"] == "active"
              and "Windows device proof" in str(det.get("joined_by")) and det.get("entra_device_id") == g1,
              f"{st} {ans.get('error') or ''} {det.get('joined_by')}")
        check("Microsoft is asked for exactly that device (deviceId), with its certificates",
              any(g1 in x for x in Fake.asked), Fake.asked[-1] if Fake.asked else "")
        c2 = laptop("IOTPL904PC904", "PF4ST12D")
        st_again, ans_again = join(dict(c2, nonce=n, entra=proof(k1, der1, n, c2["public_key"])))
        st_same, ans_same = join(dict(a, no_proof="asked again"))
        check("A challenge works once (an old or used one makes the laptop wait, never join); a laptop that joined "
              "already gets its registration back when it asks again (an answer that got lost)",
              st_again == 202 and "used already" in ans_again.get("why", "") and st_same == 200
              and ans_same.get("device_id") == ans.get("device_id"), ans_again.get("why", ""))

        # ---------------------------------------------------------------- what Microsoft says can stop it
        whys = {}
        for label, setup in (
                ("unknown", lambda g, d: None),
                ("other certificate", lambda g, d: Fake.devices.__setitem__(g, entra_device(g, certs.device(g)[1]))),
                ("turned off", lambda g, d: Fake.devices.__setitem__(g, entra_device(g, d, enabled=False))),
                ("not in Intune", lambda g, d: Fake.devices.__setitem__(g, entra_device(g, d, managed=False)))):
            g = str(uuid.uuid4())
            kk, dd = certs.device(g)
            setup(g, dd)
            lp = laptop(f"IOTPL9{len(whys)}0PC9{len(whys)}0", f"PFW{len(whys)}")
            nn = challenge()
            s, ansx = join(dict(lp, nonce=nn, entra=proof(kk, dd, nn, lp["public_key"])))
            whys[label] = (s, ansx.get("why", ""))
        Fake.deny_devices = True
        g = str(uuid.uuid4())
        kk, dd = certs.device(g)
        Fake.devices[g] = entra_device(g, dd)
        lp = laptop("IOTPL950PC950", "PFW9")
        nn = challenge()
        s, ansx = join(dict(lp, nonce=nn, entra=proof(kk, dd, nn, lp["public_key"])))
        whys["no permission"] = (s, ansx.get("why", ""))
        test_msg = graph.test(db, cfg).get("message", "")
        Fake.deny_devices = False
        check("A device Entra ID does not know, another certificate than Entra ID has, a device turned off or not in "
              "Intune, or Device.Read.All not granted: the laptop waits, with the reason",
              all(v[0] == 202 for v in whys.values()) and "does not know" in whys["unknown"][1]
              and "not the one" in whys["other certificate"][1] and "turned off" in whys["turned off"][1]
              and "not managed by Intune" in whys["not in Intune"][1] and "Device.Read.All" in whys["no permission"][1],
              json.dumps(whys)[:400])
        check("Settings, Microsoft 365, Test connection says when Device.Read.All is missing (laptops then wait for IT)",
              "Device.Read.All" in test_msg, test_msg[:160])

        # ---------------------------------------------------------------- the waiting laptop proves itself later
        before = joining.waiting_count(db)
        gw = str(uuid.uuid4())
        kw, dw = certs.device(gw)
        Fake.devices[gw] = entra_device(gw, dw)
        n = challenge()
        st, ans = join(dict(w, nonce=n, entra=proof(kw, dw, n, w["public_key"])))
        check("A laptop that waited joins by itself as soon as it can prove it (joined to Entra ID later, or "
              "Device.Read.All granted); it leaves the waiting list",
              st == 200 and request_row(w["public_key"]).get("status") == "joined" and joining.waiting_count(db) == before - 1,
              f"{st} {request_row(w['public_key']).get('status')} {before} {joining.waiting_count(db)}")

        # ---------------------------------------------------------------- IT allows or refuses
        lst = joining.waiting_list(db)
        check("The panel's list: the laptops waiting first, with the reason, the person signed in, the serial; and "
              "the count for the Overview",
              lst["waiting"] == joining.waiting_count(db) > 0 and lst["rows"][0]["status"] == "waiting" and lst["rows"][0]["why"]
              and lst["rows"][0]["person"] and lst["rows"][0]["status_text"] == "Waiting for IT")
        al = laptop("IOTPL960PC960", "PF6ST12F")
        join(dict(al, no_proof="not joined to Entra ID"))
        rid = request_row(al["public_key"])["id"]
        got = joining.decide(db, rid, True, "Self Test owner")
        st, ans = join(dict(al, no_proof="not joined to Entra ID"))
        check("IT allows a waiting laptop: it is added at once, and its agent gets its registration at its next ask "
              "(within 5 minutes); the log says who allowed it",
              got["status"] == "joined" and st == 200 and ans.get("device_id") == got["device_id"]
              and "IT allowed it" in str(json.loads(events("LAPTOP_REGISTERED", al["name"])[-1]["details"]).get("joined_by")),
              f"{got} {st}")
        rf = laptop("IOTPL970PC970", "PF7ST12G")
        join(dict(rf, no_proof="not joined to Entra ID"))
        rid = request_row(rf["public_key"])["id"]
        joining.decide(db, rid, False, "Self Test owner")
        st, ans = join(dict(rf, no_proof="not joined to Entra ID"))
        twice = None
        try:
            joining.decide(db, rid, False, "Self Test owner")
        except agentapi.AgentError as exc:
            twice = exc.status
        later = joining.decide(db, rid, True, "Self Test owner")
        check("IT refuses a laptop: its agent hears it (403, asked again only every 6 hours); refusing twice is refused; "
              "a refused laptop can still be allowed later",
              st == 403 and ans.get("code") == "refused" and twice == 409 and later["status"] == "joined"
              and len(events("LAPTOP_JOIN_REFUSED", rf["name"])) == 1, f"{st} {twice} {later}")

        # ---------------------------------------------------------------- reinstall, and another laptop with the name
        a2 = dict(laptop(a["name"], a["serial"]))
        n = challenge()
        st, ans = join(dict(a2, nonce=n, entra=proof(k1, der1, n, a2["public_key"])))
        other = laptop(a["name"], "ANOTHERSERIAL")
        go = str(uuid.uuid4())
        ko, do = certs.device(go)
        Fake.devices[go] = entra_device(go, do)
        with db.tx() as c:
            c.execute("UPDATE devices SET last_seen_utc=? WHERE name=?", (now_utc(), a["name"]))
        n = challenge()
        blocked = None
        try:
            join(dict(other, nonce=n, entra=proof(ko, do, n, other["public_key"])))
        except agentapi.AgentError as exc:
            blocked = exc.status
        check("The same laptop reinstalled (same serial, new agent key) joins again; another laptop with the same name "
              "is not taken over while the first one reports (409)",
              st == 200 and ans.get("device_id") == dev["id"] and blocked == 409, f"{st} {blocked}")

        # ---------------------------------------------------------------- old waiting laptops are forgotten
        old = laptop("IOTPL980PC980", "PF8")
        join(dict(old, no_proof="x"))
        with db.tx() as c:
            c.execute("UPDATE join_requests SET seen_utc='2000-01-01T00:00:00Z' WHERE public_key=?", (old["public_key"],))
        gone = joining.forget_old(db)
        check("A laptop that waits but has not asked for 30 days leaves the list", gone >= 1 and not request_row(old["public_key"]))

        # ---------------------------------------------------------------- laptop codes
        from iostore_server.app import real_server
        from iostore_server import cli
        rcfg = load(tmp / "real")
        rdb = Database(rcfg)
        rdb.migrate()
        real = real_server(rdb, rcfg)
        refused = None
        try:
            agentapi.register(rdb, dict(laptop("IOTPL990PC990", ""), code="IO-ABCD-EFGH"), address, codes=False)
        except agentapi.AgentError as exc:
            refused = exc.code
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()) as said:     # its FAIL line is the answer looked for here
            out_rc = cli.cmd_make_code(types.SimpleNamespace(data=str(tmp / "real"), label="x", uses=1, days=1))
        (tmp / "real" / "TEST-COPY.txt").write_text("test copy", encoding="utf-8")
        copy_ok = not real_server(rdb, rcfg)
        check("Laptop codes: the real server takes none (registering with one, or making one on its command line, is "
              "refused); the demo and test copies still do (the self-tests, the PC where IO Store is built)",
              real and refused == "codes_off" and out_rc == 2 and "not used any more" in said.getvalue() and copy_ok
              and not real_server(db, cfg))

        # ---------------------------------------------------------------- the agent
        stub_windows()
        if args.agent_src:
            sys.path.insert(0, args.agent_src)
        from iostore_agent import local as alocal, registration, winsys
        files = alocal.AgentFiles(tmp / "agent")
        files.dir.mkdir(parents=True, exist_ok=True)
        (files.dir / "enroll.json").write_text(json.dumps({"server": "https://ioadminaccess.example.invalid"}))
        check("The agent reads the package's enroll.json with only the server (no code)",
              (files.read_enroll() or {}).get("server") == "https://ioadminaccess.example.invalid")
        sent: list = []
        answers = {"join": {"ok": False, "waiting": True, "why": "not joined to Entra ID",
                            "error": "This laptop waits for IT"}}

        class FakeClient:
            def __init__(self, base, ca_file=None, **kwargs):
                self.base = base

            def post(self, path, data, signed=True, timeout=None):
                sent.append((path, dict(data), signed))
                if path.endswith("/challenge"):
                    return {"ok": True, "nonce": "NONCE123"}
                return answers["join"]
        signed_texts: list = []

        def fake_proof(text):
            signed_texts.append(text)
            return {"cert": "Q0VSVA==", "sig": "U0lH"}, ""
        with mock.patch.object(registration, "Client", FakeClient), \
                mock.patch.object(winsys, "entra_proof", fake_proof), \
                mock.patch.object(winsys, "device_info", lambda: {"name": "IOTPL999PC999", "serial": "PF9", "model": "M",
                                                                  "os_version": "Windows 11"}), \
                mock.patch.object(winsys, "signed_in_user", lambda: {"upn": "omkar@example.invalid"}), \
                mock.patch.object(registration, "trusted_root", lambda: None):
            en = registration.Enroller(files)
            r1 = en.step()
            wait1 = en.next_try
            joined_state = files.read_join() or {}
            answers["join"] = {"ok": True, "device_id": 77, "name": "IOTPL999PC999"}
            en.next_try = 0.0
            r2 = en.step()
        pub = alocal.AgentFiles.public_key_b64(files.key())
        body = sent[1][1] if len(sent) > 1 else {}
        check("The agent asks for a challenge, signs \"iostore-join|challenge|its own key\" with the device certificate, and "
              "sends it unsigned (it has no registration yet) with the laptop and the person signed in",
              [p for p, _d, _s in sent[:2]] == ["/api/agent/join/challenge", "/api/agent/join"] and not sent[1][2]
              and signed_texts[:1] == [f"iostore-join|NONCE123|{pub}".encode()] and body.get("entra", {}).get("sig") == "U0lH"
              and body.get("nonce") == "NONCE123" and body.get("person") == "omkar@example.invalid", json.dumps(body)[:200])
        check("Waiting for IT: the agent writes it down for the IO Store app and asks again in 5 minutes; once allowed it "
              "keeps its registration, and the package's file and the waiting note are gone",
              r1 is False and joined_state.get("state") == "waiting" and 290 <= wait1 - __import__("time").monotonic() <= 301
              and r2 is True and files.config().get("device_id") == 77 and files.read_join() is None
              and not (files.dir / "enroll.json").exists(), f"{r1} {joined_state} {r2}")
        from iostore_agent import appapi
        fake_api = appapi.AppApi.__new__(appapi.AppApi)
        fake_api.agent = types.SimpleNamespace(files=types.SimpleNamespace(read_join=lambda: {"state": "waiting"}))
        t_wait = fake_api._not_joined_text()
        fake_api.agent = types.SimpleNamespace(files=types.SimpleNamespace(read_join=lambda: {"state": "refused"}))
        t_ref = fake_api._not_joined_text()
        check("The IO Store app says the laptop waits for IT (nothing to do), or that IT has not allowed it",
              "waiting for IT" in t_wait and "not allowed" in t_ref, f"{t_wait} | {t_ref}")
        ps = winsys.ENTRA_PROOF_SCRIPT
        check("The agent signs with the laptop's own Windows device certificate (LocalMachine, MS-Organization-Access, "
              "its private key, SHA-256), passed in by the environment, never on a command line",
              "MS-Organization-Access" in ps and "'LocalMachine'" in ps and "GetRSAPrivateKey" in ps and "Pkcs1" in ps
              and "$env:IOS_JOIN_DATA" in ps)

        # ---------------------------------------------------------------- package and panel
        pkg = ROOT.parent / "package"
        inst = (pkg / "install.ps1").read_text(encoding="utf-8") if (pkg / "install.ps1").exists() else ""
        readme = (pkg / "README.txt").read_text(encoding="utf-8") if (pkg / "README.txt").exists() else ""
        check("The laptop package has no code: install.ps1 takes none and hands only the server to the agent; Intune's "
              "install command is the same for every laptop, for ever",
              not inst or ("$Code" not in inst and "-Code" not in inst and "@{ server = $Server }" in inst
                           and "-Code" not in readme and "install.ps1\n" in readme.replace("\r", "")))
        panel = ROOT / "panel-src" / "pages"
        if panel.exists():
            settings = (panel / "Settings.tsx").read_text(encoding="utf-8")
            devices = (panel / "Devices.tsx").read_text(encoding="utf-8")
            overview = (panel / "Overview.tsx").read_text(encoding="utf-8")
            check("The panel: no Laptop codes in Settings; Devices has Waiting to join with Allow and Refuse; the Overview "
                  "counts laptops waiting; Microsoft 365's steps name Device.Read.All",
                  "Laptop codes" not in settings and "enroll-codes" not in settings and "Device.Read.All" in settings
                  and "Waiting to join" in devices and "/api/admin/joins/" in devices and "wait to join" in overview)
    finally:
        server.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(demo_db, "Step 12 self-test part A")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", required=True)
    p.add_argument("--agent-src", default="")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
