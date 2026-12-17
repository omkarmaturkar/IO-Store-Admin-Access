"""Self-test: email alerts next to the Teams alerts, through an SMTP server or Microsoft 365 (Microsoft Graph).

    python tests\\selftest_mail.py --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data

Runs against the DEMO server only. It starts pretend mail servers on this computer (STARTTLS, SSL/TLS and a plain
relay, with a certificate authority of its own that only the demo data trusts) and a pretend Microsoft sign-in and
Graph (port 8698), and checks: only an IT owner sets email alerts, wrong settings are refused, the SMTP password is
kept secret, the test email, a red alert and a request to IT arrive (every text from the log shown as text, not
HTML), the mail server's and Microsoft's refusals are explained, and turning email alerts off stops the emails still
waiting. Nothing is sent to a real mail server or to Microsoft.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import re
import secrets
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, mailer, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client, check  # noqa: E402
import panelsrc  # noqa: E402

PORT = 8698
SECRET = "Ml8~" + secrets.token_urlsafe(30)
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"


# =========================================================================== a pretend mail server
class Smtp:
    mails: list = []          # what the pretend mail servers took
    users: dict = {}          # username -> password
    lock = threading.Lock()


class SmtpHandler(socketserver.StreamRequestHandler):
    """Just enough ESMTP: EHLO, STARTTLS, AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, RSET, NOOP, QUIT."""

    def handle(self):
        srv = self.server
        sock = self.request
        tls = False
        if srv.mode == "ssl":
            sock = srv.ctx.wrap_socket(sock, server_side=True)
            tls = True
        f = sock.makefile("rwb")
        user, mailfrom, rcpts = None, None, []

        def say(text):
            f.write((text + "\r\n").encode())
            f.flush()

        def b64line():
            return base64.b64decode(f.readline().strip() or b"").decode("utf-8", "replace")

        say("220 selftest ESMTP ready")
        while True:
            raw = f.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line.split(" ", 1)[0].upper()
            arg = line[len(verb):].strip()
            if verb in ("EHLO", "HELO"):
                ext = ["selftest", "SIZE 10485760", "8BITMIME"]
                if srv.mode == "starttls" and not tls:
                    ext.append("STARTTLS")
                if tls:
                    ext.append("AUTH PLAIN LOGIN")
                for x in ext[:-1]:
                    say("250-" + x)
                say("250 " + ext[-1])
            elif verb == "STARTTLS" and srv.mode == "starttls" and not tls:
                say("220 2.0.0 go ahead")
                sock = srv.ctx.wrap_socket(sock, server_side=True)
                f = sock.makefile("rwb")
                tls, user, mailfrom, rcpts = True, None, None, []
            elif verb == "AUTH" and tls:
                parts = arg.split()
                if parts and parts[0].upper() == "PLAIN":
                    if len(parts) > 1:
                        blob = base64.b64decode(parts[1]).decode("utf-8", "replace")
                    else:
                        say("334 ")
                        blob = b64line()
                    _authz, name, pw = (blob.split("\0") + ["", "", ""])[:3]
                elif parts and parts[0].upper() == "LOGIN":
                    say("334 VXNlcm5hbWU6")
                    name = b64line()
                    say("334 UGFzc3dvcmQ6")
                    pw = b64line()
                else:
                    say("504 5.5.4 mechanism not known")
                    continue
                if Smtp.users.get(name) == pw:
                    user = name
                    say("235 2.7.0 Authentication successful")
                else:
                    say("535 5.7.3 Authentication unsuccessful")
            elif verb == "MAIL":
                m = re.search(r"<([^>]*)>", arg)
                addr = m.group(1) if m else ""
                if srv.needs_auth and not user:
                    say("530 5.7.57 Client not authenticated to send mail")
                elif user and addr.lower() != user.lower():
                    say("550 5.7.60 SMTP; Client does not have permissions to send as this sender")
                else:
                    mailfrom, rcpts = addr, []
                    say("250 2.1.0 Sender OK")
            elif verb == "RCPT":
                m = re.search(r"<([^>]*)>", arg)
                addr = m.group(1) if m else ""
                if "refuse" in addr:
                    say("550 5.1.10 Recipient not found")
                else:
                    rcpts.append(addr)
                    say("250 2.1.5 Recipient OK")
            elif verb == "DATA":
                say("354 Start mail input; end with <CRLF>.<CRLF>")
                data = []
                while True:
                    d = f.readline()
                    if not d or d in (b".\r\n", b".\n"):
                        break
                    data.append(d[1:] if d.startswith(b"..") else d)
                with Smtp.lock:
                    Smtp.mails.append({"server": srv.mode, "tls": tls, "user": user, "from": mailfrom,
                                       "rcpts": list(rcpts), "data": b"".join(data)})
                say("250 2.6.0 Queued")
            elif verb == "RSET":
                mailfrom, rcpts = None, []
                say("250 2.0.0 OK")
            elif verb == "NOOP":
                say("250 2.0.0 OK")
            elif verb == "QUIT":
                say("221 2.0.0 Bye")
                return
            else:
                say("502 5.5.2 Command not known")


class SmtpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass                # a client that hangs up (or speaks TLS to the plain port) is expected in these checks

    def __init__(self, mode: str, ctx, needs_auth: bool):
        self.mode, self.ctx, self.needs_auth = mode, ctx, needs_auth
        super().__init__(("127.0.0.1", 0), SmtpHandler)


def make_certificates(folder: Path) -> tuple[Path, Path, Path]:
    """A certificate authority of this test, and a certificate for localhost from it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "IO Store mail self-test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
          .not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_file, cert_file, key_file = folder / "ca.pem", folder / "server.pem", folder / "server.key"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return ca_file, cert_file, key_file


# =========================================================================== a pretend Microsoft (Graph sendMail)
class Fake:
    mails: list = []                      # (sender, message) Microsoft accepted
    refuse: dict = {}                     # sender -> (status, code)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, data: dict | None) -> None:
        body = json.dumps(data).encode() if data is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == f"/{TENANT}/oauth2/v2.0/token":
            form = urllib.parse.parse_qs(raw.decode())
            if form.get("client_secret", [""])[0] != SECRET:
                return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret."})
            return self._send(200, {"access_token": "pretend-mail-token", "expires_in": 3600})
        if self.headers.get("Authorization") != "Bearer pretend-mail-token":
            return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "no"}})
        parts = self.path.split("/")
        if len(parts) == 5 and parts[1] == "v1.0" and parts[2] == "users" and parts[4] == "sendMail":
            sender = urllib.parse.unquote(parts[3])
            if sender in Fake.refuse:
                code, err = Fake.refuse[sender]
                return self._send(code, {"error": {"code": err, "message": "Refused by the pretend Microsoft."}})
            Fake.mails.append((sender, json.loads(raw)))
            return self._send(202, None)
        return self._send(404, {"error": {"code": "ResourceNotFound", "message": "Not here."}})


def wait_for(box: list, n: int, seconds: float = 25.0) -> bool:
    """The demo server's email sender looks every 10 seconds."""
    end = time.time() + seconds
    while time.time() < end:
        if len(box) >= n:
            return True
        time.sleep(0.3)
    return len(box) >= n


def parsed(mail: dict):
    return message_from_bytes(mail["data"], policy=policy.default)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--base", required=True)
    p.add_argument("--data", required=True)
    args = p.parse_args()
    cfg = load(args.data)
    db = Database(cfg)
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if not (row and row["value"] == "1"):
        print("This self-test only runs against the demo data.")
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="iostore-mailtest-"))
    ca_file, cert_file, key_file = make_certificates(tmp)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(cert_file), str(key_file))
    smtp_start = SmtpServer("starttls", sctx, needs_auth=True)
    smtp_ssl = SmtpServer("ssl", sctx, needs_auth=True)
    smtp_plain = SmtpServer("plain", None, needs_auth=False)
    for srv in (smtp_start, smtp_ssl, smtp_plain):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    graph_server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=graph_server.serve_forever, daemon=True).start()
    db.set_setting("graph_login_base", f"http://127.0.0.1:{PORT}", "self-test")
    db.set_setting("graph_api_base", f"http://127.0.0.1:{PORT}", "self-test")
    db.set_setting(mailer.TEST_CAFILE, str(ca_file), "self-test")
    with db.conn() as c:
        first_outbox = c.execute("SELECT COALESCE(MAX(id), 0) FROM alerts_outbox").fetchone()[0]
        first_event = c.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
    mail_before = db.get_setting(mailer.SETTING)
    pw_before = cfg.secret(mailer.PASSWORD_SECRET)

    tag = secrets.token_hex(3)
    owner_name, owner_pw = f"selftest-owner-{tag}", "St-" + secrets.token_urlsafe(18)
    viewer_name, viewer_pw = f"selftest-viewer-{tag}", "St-" + secrets.token_urlsafe(18)
    security.create_user(db, owner_name, "Self Test owner", "owner", owner_pw)
    security.create_user(db, viewer_name, "Self Test viewer", "viewer", viewer_pw)
    base = args.base.rstrip("/")
    owner, viewer = Client(base), Client(base)
    owner.login(owner_name, owner_pw)
    viewer.login(viewer_name, viewer_pw)

    smtp_user = f"it-alerts-{tag}@example.invalid"
    smtp_pw = "Smtp-" + secrets.token_urlsafe(20)
    Smtp.users = {smtp_user: smtp_pw}
    to = [f"it.team-{tag}@example.invalid", f"omkar-{tag}@example.invalid"]
    good = {"on": True, "method": "smtp", "sender": smtp_user, "from_name": "IO Store alerts",
            "to": "\n".join(to) + "\n" + to[0].upper(), "alerts": True, "requests": False,
            "smtp_host": "localhost", "smtp_port": smtp_start.server_address[1], "smtp_security": "starttls",
            "smtp_username": smtp_user, "smtp_password": smtp_pw}
    plain_relay = {**good, "smtp_port": smtp_plain.server_address[1], "smtp_security": "none", "smtp_username": "",
                   "smtp_password": ""}

    def save(body):
        return owner.call("POST", "/api/admin/settings/mail", body)

    def saved_pw() -> str:                 # read again: the server writes secrets.json
        return load(args.data).secret(mailer.PASSWORD_SECRET)

    def test_mail():
        return owner.call("POST", "/api/admin/settings/mail/test")

    try:
        # ------------------------------------------------------------ who may set it, and what is refused
        st, _, _ = viewer.call("POST", "/api/admin/settings/mail", good)
        check("An IT viewer cannot set email alerts (403)", st == 403, str(st))
        bad = [({**good, "sender": "not an address"}, "the emails come from is not an email address"),
               ({**good, "to": "it.team@example.invalid\nbroken@"}, "Not an email address: broken@"),
               ({**good, "to": ""}, "at least one address"),
               ({**good, "alerts": False, "requests": False}, "Choose what is sent"),
               ({**good, "to": "\n".join(f"p{i}@example.invalid" for i in range(25))}, "At most 20"),
               ({**good, "smtp_host": ""}, "Type the SMTP server"),
               ({**good, "smtp_host": "https://smtp.example.invalid"}, "without http://"),
               ({**good, "smtp_port": 70000}, "1 to 65535"),
               ({**good, "smtp_security": "none"}, "never sent without encryption"),
               ({**good, "smtp_password": ""}, f"Type the password of {smtp_user}"),
               ({**good, "from_name": "IO <Store>"}, "without < > or quotes"),
               ({**good, "method": "fax"}, "Choose how the emails are sent")]
        answers = [save(b) for b, _w in bad]
        check("Wrong settings are refused with a plain reason (addresses, the SMTP server, port, encryption, the "
              "password, the name, the way to send)",
              all(a[0] == 400 and w.lower() in (a[2] or {}).get("error", "").lower() for a, (_b, w) in zip(answers, bad)),
              json.dumps([(a[0], (a[2] or {}).get("error")) for a in answers])[:600])
        check("Nothing was saved by the refused ones (no password kept)", saved_pw() == pw_before)

        # ------------------------------------------------------------ an SMTP server with STARTTLS and a password
        st, _, js = save(good)
        st2, _, s2 = owner.call("GET", "/api/admin/settings")
        mail = (s2 or {}).get("mail") or {}
        text = json.dumps(s2 or {})
        check("An IT owner turns email alerts on with an SMTP server; each address once; the settings say so",
              st == 200 and mail.get("on") is True and mail.get("method") == "smtp" and mail.get("smtp_host") == "localhost"
              and mail.get("smtp_security") == "starttls" and mail.get("smtp_username") == smtp_user
              and mail.get("to") == to and mail.get("password_set") is True, json.dumps(mail)[:300])
        with db.conn() as c:
            in_db = c.execute("SELECT COUNT(*) FROM settings WHERE value LIKE ?", (f"%{smtp_pw}%",)).fetchone()[0]
        check("The SMTP password is kept with the server's secrets only: never sent back to a browser, never in the "
              "database", smtp_pw not in text and smtp_pw not in json.dumps(js or {}) and in_db == 0
              and saved_pw() == smtp_pw)

        n = len(Smtp.mails)
        st, _, js = test_mail()
        got = Smtp.mails[-1] if len(Smtp.mails) > n else {}
        msg = parsed(got) if got else None
        check("Send a test email: STARTTLS, signed in, from the address to every address",
              st == 200 and js.get("ok") is True and got.get("tls") is True and got.get("user") == smtp_user
              and got.get("from") == smtp_user and got.get("rcpts") == to, json.dumps({k: v for k, v in got.items() if k != "data"}))
        html_part = msg.get_body(("html",)) if msg else None
        text_part = msg.get_body(("plain",)) if msg else None
        check("The email: From with the name, To, Subject, a plain-text and an HTML part, marked as automatic (no "
              "out-of-office answers)",
              msg is not None and msg["From"] == f"IO Store alerts <{smtp_user}>" and msg["Subject"] == "IO Store test: Test email"
              and msg["To"] == ", ".join(to) and msg["Auto-Submitted"] == "auto-generated" and msg["Message-ID"]
              and html_part is not None and text_part is not None and "Test email" in text_part.get_content(),
              str(msg["From"]) + " | " + str(msg["Subject"]) if msg else "no mail")

        # ------------------------------------------------------------ a red alert, made with text that looks like HTML
        n = len(Smtp.mails)
        seq = audit.record(db, "SELFTEST", f"Mail self-test {tag}: <b>bold</b> & <script>alert(1)</script>", actor="self-test",
                           teams={"title": f"Mail self-test {tag} <b>red</b>", "text": "Check <i>this</i>",
                                  "facts": [("Laptop", "<script>x</script>"), ("Empty", "")], "org": "Info Origin"})
        arrived = wait_for(Smtp.mails, n + 1)
        m = parsed(Smtp.mails[-1]) if arrived else None
        html = m.get_body(("html",)).get_content() if m else ""
        with db.conn() as c:
            rows = [dict(r) for r in c.execute("SELECT channel FROM alerts_outbox WHERE event_seq=?", (seq,))]
        check("A red alert goes to Teams and by email; the email arrives by itself (the server's sender)",
              arrived and sorted(r["channel"] for r in rows) == ["mail", "teams"]
              and m["Subject"] == f"IO Store alert: Mail self-test {tag} <b>red</b>", json.dumps(rows))
        check("In the email every text from the log is text, never HTML; empty facts are left out; it links to the panel",
              "&lt;b&gt;red&lt;/b&gt;" in html and "&lt;script&gt;x&lt;/script&gt;" in html and "<script" not in html
              and "Check &lt;i&gt;this&lt;/i&gt;" in html and ">Empty<" not in html and "#/alerts" in html
              and "Open in the admin panel" in html, html[:300])

        # ------------------------------------------------------------ the password stays when it is not typed again
        st, _, _ = save({**good, "smtp_password": "", "from_name": "IO Store"})
        n = len(Smtp.mails)
        st2, _, js = test_mail()
        check("Saving again without typing the password keeps the saved one", st == 200 and st2 == 200 and len(Smtp.mails) == n + 1
              and saved_pw() == smtp_pw, str((st, st2, js)))

        # ------------------------------------------------------------ the mail server's refusals, explained
        texts = {}
        save({**good, "smtp_password": "wrong-" + smtp_pw})
        texts["password"] = test_mail()
        save({**good, "sender": f"someone-else-{tag}@example.invalid"})
        texts["send as"] = test_mail()
        save({**good, "to": f"refuse-{tag}@example.invalid"})
        texts["no address"] = test_mail()
        save({**good, "to": f"refuse-{tag}@example.invalid\n{to[0]}"})
        texts["one address"] = test_mail()
        db.set_setting(mailer.TEST_CAFILE, "", "self-test")
        save(good)
        texts["certificate"] = test_mail()
        db.set_setting(mailer.TEST_CAFILE, str(ca_file), "self-test")
        closed = SmtpServer("plain", None, needs_auth=False)
        closed_port = closed.server_address[1]
        closed.server_close()
        save({**good, "smtp_port": closed_port})
        texts["closed port"] = test_mail()
        save({**good, "smtp_security": "ssl"})                 # SSL/TLS on a STARTTLS port
        texts["wrong encryption"] = test_mail()
        words = {k: (v[0], (v[2] or {}).get("error") or (v[2] or {}).get("message") or "") for k, v in texts.items()}
        check("The mail server's refusals are explained: a wrong password, sending as another address, no address "
              "taken, a certificate not trusted, a closed port, the wrong encryption for the port; one address not "
              "taken is said, the others still get it",
              words["password"][0] == 502 and "refused the username or password" in words["password"][1]
              and words["send as"][0] == 502 and "does not let" in words["send as"][1]
              and words["no address"][0] == 502 and "took none of the addresses" in words["no address"][1]
              and words["one address"][0] == 200 and "did not take" in words["one address"][1]
              and words["certificate"][0] == 502 and "is not trusted" in words["certificate"][1]
              and words["closed port"][0] == 502 and "refuses connections" in words["closed port"][1]
              and words["wrong encryption"][0] == 502
              and ("SSL/TLS" in words["wrong encryption"][1] or "STARTTLS" in words["wrong encryption"][1]),
              json.dumps(words)[:900])

        # ------------------------------------------------------------ SSL/TLS (port 465 style) and a plain relay
        n = len(Smtp.mails)
        st, _, _ = save({**good, "smtp_port": smtp_ssl.server_address[1], "smtp_security": "ssl"})
        st2, _, js = test_mail()
        check("SSL/TLS (as on port 465) works", st == 200 and st2 == 200 and len(Smtp.mails) == n + 1
              and Smtp.mails[-1]["server"] == "ssl" and Smtp.mails[-1]["user"] == smtp_user, str((st, st2, js)))
        n = len(Smtp.mails)
        st, _, js_relay = save(plain_relay)
        st2, _, js = test_mail()
        check("A mail relay inside the network (no encryption, no sign-in) works; without a username no password is kept",
              st == 200 and st2 == 200 and len(Smtp.mails) == n + 1 and Smtp.mails[-1]["user"] is None
              and js_relay["mail"]["password_set"] is False and saved_pw() == "",
              str((st, st2, js)))

        # ------------------------------------------------------------ requests to IT: by email only when chosen
        save({**good})
        with db.tx() as c:
            off_now = mailer.wanted(c, "request")
        seq2 = audit.record(db, "SELFTEST", f"Mail self-test {tag}: a request", actor="self-test",
                            teams={"title": f"Request {tag}", "kind": "request", "to_teams": False})
        save({**good, "smtp_password": "", "requests": True})
        n = len(Smtp.mails)
        seq3 = audit.record(db, "SELFTEST", f"Mail self-test {tag}: another request", actor="self-test",
                            teams={"title": f"Request {tag} two", "kind": "request", "to_teams": False})
        arrived = wait_for(Smtp.mails, n + 1)
        with db.conn() as c:
            r2 = [r[0] for r in c.execute("SELECT channel FROM alerts_outbox WHERE event_seq=?", (seq2,))]
            r3 = [r[0] for r in c.execute("SELECT channel FROM alerts_outbox WHERE event_seq=?", (seq3,))]
        last = parsed(Smtp.mails[-1]) if arrived else None
        check("A request to IT is emailed only when When someone asks IT is ticked, and Teams is not told when its rule is off",
              off_now is False and r2 == [] and r3 == ["mail"] and last is not None
              and last["Subject"] == f"IO Store request to IT: Request {tag} two"
              and "#/approvals" in last.get_body(("html",)).get_content(), json.dumps([r2, r3]))

        # ------------------------------------------------------------ Microsoft 365 through Microsoft Graph
        st, _, _ = owner.call("POST", "/api/admin/settings/graph", {"tenant_id": TENANT, "client_id": CLIENT, "client_secret": SECRET})
        graph_good = {"on": True, "method": "graph", "sender": smtp_user, "to": "\n".join(to), "alerts": True, "requests": False}
        st2, _, _ = save(graph_good)
        st3, _, js = test_mail()
        got = Fake.mails[-1] if Fake.mails else (None, {})
        gm = got[1].get("message") or {}
        check("Microsoft 365 (Microsoft Graph): the test email goes from the mailbox to every address through sendMail",
              st == 200 and st2 == 200 and st3 == 200 and got[0] == smtp_user
              and [r["emailAddress"]["address"] for r in gm.get("toRecipients", [])] == to
              and gm.get("subject") == "IO Store test: Test email" and got[1].get("saveToSentItems") is False,
              json.dumps(got)[:300])
        Fake.refuse = {f"denied-{tag}@example.invalid": (403, "ErrorAccessDenied"),
                       f"nobody-{tag}@example.invalid": (404, "ErrorInvalidUser")}
        gtexts = []
        for who in Fake.refuse:
            save({**graph_good, "sender": who})
            st, _, js = test_mail()
            gtexts.append((st, (js or {}).get("error", "")))
        check("Microsoft 365: a mailbox the app may not send as, and one that does not exist, are explained",
              gtexts[0][0] == 502 and "Application Mail.Send" in gtexts[0][1] and "2 hours" in gtexts[0][1]
              and gtexts[1][0] == 502 and "is not a mailbox" in gtexts[1][1], json.dumps(gtexts)[:400])

        # ------------------------------------------------------------ turned off: waiting emails are not sent
        save({**good, "on": False})
        with db.tx() as c:
            wanted_off = mailer.wanted(c, "alert")
            rid = mailer.enqueue(c, mailer.build("alert", f"Waiting {tag}"))
        end = time.time() + 25
        row = None
        while time.time() < end:
            with db.conn() as c:
                row = dict(c.execute("SELECT gave_up, sent_utc, last_error FROM alerts_outbox WHERE id=?", (rid,)).fetchone())
            if row["gave_up"]:
                break
            time.sleep(0.3)
        st, _, s3 = owner.call("GET", "/api/admin/settings")
        check("Turned off: no new emails, and one still waiting is not sent (the settings say Off)",
              wanted_off is False and row and row["gave_up"] == 1 and row["sent_utc"] is None
              and row["last_error"] == mailer.OFF_TEXT and s3["mail"]["on"] is False, json.dumps(row))

        # ------------------------------------------------------------ the panel and the log
        src = panelsrc.source()          # the React source; on the VM (no source) the built panel.js the server sends
        if not src:
            with urllib.request.urlopen(base + "/assets/panel.js", timeout=30) as r:
                src = r.read().decode("utf-8", "replace")
        check("The panel: Settings, Teams and email alerts has Email alerts: send with an SMTP server (server, port, "
              "encryption, username, password, from) or Microsoft 365, what is sent, a test email",
              all(x in src for x in ("Teams and email alerts", "/api/admin/settings/mail", "/api/admin/settings/mail/test",
                                     "SMTP server", "STARTTLS", "SSL/TLS", "smtp_password", "Send a test email",
                                     "When someone asks IT", "Microsoft 365 (Microsoft Graph)", "Application Mail.Send")))
        with db.conn() as c:
            kinds = [r[0] for r in c.execute("SELECT type FROM events WHERE seq > ? AND type IN ('MAIL_TEST', 'SETTINGS_CHANGED')",
                                             (first_event,))]
            leaked = c.execute("SELECT COUNT(*) FROM events WHERE seq > ? AND details LIKE ?",
                               (first_event, f"%{smtp_pw}%")).fetchone()[0]
        check("Test emails and changes are in the activity log, never the password", "MAIL_TEST" in kinds
              and "SETTINGS_CHANGED" in kinds and leaked == 0)
        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")
    finally:
        for srv in (smtp_start, smtp_ssl, smtp_plain):
            srv.shutdown()
            srv.server_close()
        graph_server.shutdown()
        owner.call("POST", "/api/admin/settings/graph/remove")
        owner.call("POST", "/api/admin/settings/mail", {"on": False, "method": "smtp", "smtp_username": ""})  # no password kept
        for key in ("graph_login_base", "graph_api_base", mailer.TEST_CAFILE):
            db.set_setting(key, "", "self-test")
        with db.tx() as c:
            if mail_before is None:
                c.execute("DELETE FROM settings WHERE key=?", (mailer.SETTING,))
            else:
                c.execute("UPDATE settings SET value=? WHERE key=?", (mail_before, mailer.SETTING))
            c.execute("DELETE FROM alerts_outbox WHERE id > ?", (first_outbox,))
            for name in (owner_name, viewer_name):
                c.execute("DELETE FROM it_users WHERE username=?", (name,))
        if pw_before:
            load(args.data).set_secret(mailer.PASSWORD_SECRET, pw_before)
        for f in tmp.iterdir():
            f.unlink(missing_ok=True)
        tmp.rmdir()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"Email alerts self-test: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test")
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
