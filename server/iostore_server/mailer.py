"""Email alerts, next to the Teams alerts.

Two ways to send, chosen in the panel (Settings, Teams and email alerts):
  smtp   any mail server: its name, port, encryption (STARTTLS, SSL/TLS, or none for a relay inside the network),
         an optional username and password (the password is kept with the server's other secrets and is never
         sent back to a browser), and the address and name the emails come from.
  graph  Microsoft 365 through Microsoft Graph (sendMail), with the app registration of Settings, Microsoft 365,
         from one mailbox (Exchange Online's RBAC for Applications limits the app to that mailbox).
Nothing here needs a paid or third-party product.

Like a Teams message, each email is first saved in alerts_outbox (channel 'mail') in the same transaction as its
event, then MailWorker sends it and tries again later when the mail server cannot be reached. The settings are
read when the email is sent, so a change in Settings also applies to emails still waiting.
"""

from __future__ import annotations

import html
import json
import logging
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path

from . import graph
from .db import Database, now_utc, utc_in

log = logging.getLogger("iostore.mail")

SETTING = "mail_alerts"
PASSWORD_SECRET = "mail_smtp_password"       # in secrets.json, like the Teams link and the Graph secret
TEST_CAFILE = "mail_smtp_test_cafile"         # demo data only: the self-test's own certificate authority
CHANNEL = "mail"
MAX_TO = 20
MAX_TRIES = 12
TIMEOUT = 20
METHODS = ("smtp", "graph")
SECURITY = ("starttls", "ssl", "none")
PORTS = {"starttls": 587, "ssl": 465, "none": 25}
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
                     r"|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\])$")
DEFAULT = {"on": False, "method": "smtp", "sender": "", "from_name": "", "to": [], "alerts": True, "requests": False,
           "summary": False, "smtp_host": "", "smtp_port": 587, "smtp_security": "starttls", "smtp_username": ""}
KIND_PAGE = {"alert": "#/alerts", "request": "#/approvals", "summary": "#/overview"}
OFF_TEXT = "Email alerts were turned off."      # why a waiting email was not sent (it is never sent later)
SEVERITY_COLOR = {"alert": "#c62828", "warn": "#b26a00", "info": "#1f4e9c"}


class MailError(Exception):
    def __init__(self, message: str, network: bool = False):
        super().__init__(message)
        self.network = network     # the mail server could not be reached: the other emails wait for the next round


def _plain(text, limit: int) -> str:
    """One line of text: no line breaks or other control characters (they would break an email header)."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()[:limit]


# --------------------------------------------------------------------------- settings
def _clean(raw: dict | None) -> dict:
    s = dict(DEFAULT)
    if isinstance(raw, dict):
        s["on"] = bool(raw.get("on"))
        s["method"] = raw.get("method") if raw.get("method") in METHODS else "smtp"
        s["sender"] = _plain(raw.get("sender"), 254)
        s["from_name"] = _plain(raw.get("from_name"), 80)
        s["to"] = [_plain(x, 254) for x in (raw.get("to") or []) if isinstance(x, str)][:MAX_TO]
        s["alerts"] = bool(raw.get("alerts", True))
        s["requests"] = bool(raw.get("requests", False))
        s["summary"] = bool(raw.get("summary", False))
        s["smtp_host"] = _plain(raw.get("smtp_host"), 253)
        s["smtp_security"] = raw.get("smtp_security") if raw.get("smtp_security") in SECURITY else "starttls"
        try:
            s["smtp_port"] = int(raw.get("smtp_port") or PORTS[s["smtp_security"]])
        except (TypeError, ValueError):
            s["smtp_port"] = PORTS[s["smtp_security"]]
        s["smtp_username"] = _plain(raw.get("smtp_username"), 254)
    return s


def get(db: Database) -> dict:
    raw = db.get_setting(SETTING)
    try:
        return _clean(json.loads(raw) if raw else None)
    except ValueError:
        return dict(DEFAULT)


def ready(s: dict) -> bool:
    """On, and everything a sending needs is there (the password is checked when it is sent)."""
    if not (s["on"] and s["sender"] and s["to"]):
        return False
    return bool(s["smtp_host"]) if s["method"] == "smtp" else True


def addresses(text) -> list[str]:
    """The addresses typed (one per line, or separated by commas or semicolons), each once."""
    items = text if isinstance(text, list) else re.split(r"[\s,;]+", str(text or ""))
    out: list[str] = []
    for x in items:
        x = str(x).strip()
        if x and x.lower() not in (o.lower() for o in out):
            out.append(x)
    return out


def check(data: dict, password_saved: bool = False) -> tuple[dict, str | None]:
    """The settings sent by the panel, checked; and the new SMTP password ('' = remove it, None = keep the saved one).
    Raises ValueError with a plain message."""
    method = data.get("method") or "smtp"
    if method not in METHODS:
        raise ValueError("Choose how the emails are sent: an SMTP server, or Microsoft 365 (Microsoft Graph).")
    on = bool(data.get("on", True))
    sender = str(data.get("sender") or "").strip()
    from_name = str(data.get("from_name") or "").strip()
    to = addresses(data.get("to"))
    if sender and not EMAIL_RE.match(sender):
        raise ValueError("The address the emails come from is not an email address.")
    if len(from_name) > 80 or re.search(r"[\x00-\x1f\x7f<>\"]", from_name):
        raise ValueError("The name the emails come from can have at most 80 characters, without < > or quotes.")
    bad = [x for x in to if not EMAIL_RE.match(x)]
    if bad:
        raise ValueError("Not an email address: " + ", ".join(bad[:3]))
    if len(to) > MAX_TO:
        raise ValueError(f"At most {MAX_TO} addresses. Use the email address of a group for more people.")
    if on and not sender:
        raise ValueError("Type the address the emails come from." if method == "smtp" else "Type the mailbox to send from.")
    if on and not to:
        raise ValueError("Type at least one address to send to.")
    security = data.get("smtp_security") or "starttls"
    if security not in SECURITY:
        raise ValueError("Choose the encryption: STARTTLS, SSL/TLS or none.")
    host = str(data.get("smtp_host") or "").strip()
    if host and not HOST_RE.match(host):
        raise ValueError("The SMTP server is a name like smtp.office365.com or mail.infoorigin.com (or an IP address), "
                         "without http:// or a port.")
    raw_port = data.get("smtp_port")
    try:
        port = int(raw_port) if raw_port not in (None, "") else PORTS[security]
    except (TypeError, ValueError):
        raise ValueError("The port is a number from 1 to 65535 (usually 587, 465 or 25).")
    if not 1 <= port <= 65535:
        raise ValueError("The port is a number from 1 to 65535 (usually 587, 465 or 25).")
    username = str(data.get("smtp_username") or "").strip()
    if len(username) > 254 or re.search(r"[\x00-\x1f\x7f]", username):
        raise ValueError("The username can have at most 254 characters, on one line.")
    raw_pw = data.get("smtp_password")
    password: str | None = None
    if isinstance(raw_pw, str) and raw_pw:
        if len(raw_pw) > 512 or re.search(r"[\r\n\x00]", raw_pw):
            raise ValueError("The password can have at most 512 characters, on one line.")
        password = raw_pw
    if not username:
        password = ""                   # no sign-in: no password is kept
    if method == "smtp":
        if on and not host:
            raise ValueError("Type the SMTP server, for example smtp.office365.com.")
        if username and security == "none":
            raise ValueError("Choose STARTTLS or SSL/TLS: a password is never sent without encryption.")
        if on and username and not (password or password_saved):
            raise ValueError(f"Type the password of {username}.")
    s = {"on": on, "method": method, "sender": sender, "from_name": from_name, "to": to,
         "alerts": bool(data.get("alerts", True)), "requests": bool(data.get("requests", False)),
         "summary": bool(data.get("summary", False)), "smtp_host": host, "smtp_port": port, "smtp_security": security, "smtp_username": username}
    if on and not (s["alerts"] or s["requests"] or s["summary"]):
        raise ValueError("Choose what is sent: red alerts, requests to IT, the weekly summary, or more of them.")
    return s, password


def save(db: Database, cfg, s: dict, password: str | None, by: str) -> None:
    if password is not None:
        cfg.set_secret(PASSWORD_SECRET, password)
    db.set_setting(SETTING, json.dumps(s), by)


def wanted(c, kind: str) -> bool:
    """True when an email of this kind ('alert' or 'request') is to be sent. Read inside the event's transaction."""
    row = c.execute("SELECT value FROM settings WHERE key=?", (SETTING,)).fetchone()
    if not row:
        return False
    try:
        s = _clean(json.loads(row["value"]))
    except ValueError:
        return False
    if not ready(s):
        return False
    if kind == "summary":
        return s["summary"]
    return s["requests"] if kind == "request" else s["alerts"]


def describe(s: dict) -> str:
    """How the emails are sent, in a few words (the panel and the activity log)."""
    if s["method"] == "graph":
        return f"Microsoft 365 (Microsoft Graph) from {s['sender']}"
    enc = {"starttls": "STARTTLS", "ssl": "SSL/TLS", "none": "no encryption"}[s["smtp_security"]]
    who = f", signed in as {s['smtp_username']}" if s["smtp_username"] else ""
    return f"SMTP server {s['smtp_host']}:{s['smtp_port']} ({enc}{who}) from {s['sender']}"


# --------------------------------------------------------------------------- the email
def build(kind: str, title: str, text: str = "", facts=None, severity: str = "alert", link: str | None = None,
          org: str = "Info Origin") -> dict:
    """What is saved for one email: its subject and the parts of its body (the body is made when it is sent)."""
    title = _plain(title, 300)
    lead = {"request": "Request to IT", "test": "Test", "summary": "Weekly summary"}.get(
        kind, "Red alert" if severity == "alert" else "Alert")
    prefix = {"request": "IO Store request to IT", "test": "IO Store test", "summary": "IO Store"}.get(kind, "IO Store alert")
    return {"kind": kind, "subject": f"{prefix}: {title}"[:250], "title": title, "lead": lead,
            "text": (text or "")[:2000], "severity": severity, "link": link or "", "org": org or "",
            "facts": [[str(k)[:100], str(v)[:900]] for k, v in (facts or []) if v not in (None, "")][:20]}


def _link(m: dict, base_url: str) -> str:
    link = m.get("link") or KIND_PAGE.get(m.get("kind") or "", "#/overview")
    if link.startswith("#/"):                  # rc.51: one page of the panel (the request, the alert, the laptop)
        link = base_url.rstrip("/") + "/" + link
    return link if re.match(r"^https?://", link) else base_url.rstrip("/") + "/"


def body_html(m: dict, base_url: str) -> str:
    """The email as HTML. Every text from the log is escaped, so nothing in it is read as HTML."""
    e = html.escape
    color = SEVERITY_COLOR.get(m.get("severity") or "info", "#1f4e9c")
    rows = "".join(
        f'<tr><td style="padding:4px 16px 4px 0;color:#5b6472;vertical-align:top;white-space:nowrap">{e(k)}</td>'
        f'<td style="padding:4px 0;color:#111827">{e(v)}</td></tr>' for k, v in m.get("facts") or [])
    return (
        '<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:1.5;color:#111827;max-width:640px">'
        f'<div style="font-size:12px;color:#5b6472">{e(m.get("org") or "")} &middot; IO Store + Admin Access</div>'
        f'<div style="font-size:12px;font-weight:600;color:{color};margin-top:12px">{e(m.get("lead") or "")}</div>'
        f'<div style="font-size:18px;font-weight:600;margin:2px 0 10px">{e(m.get("title") or "")}</div>'
        + (f'<p style="margin:0 0 12px">{e(m["text"])}</p>' if m.get("text") else "")
        + (f'<table style="border-collapse:collapse;margin:0 0 16px">{rows}</table>' if rows else "")
        + f'<a href="{e(_link(m, base_url), quote=True)}" style="display:inline-block;background:#1f5fd6;color:#ffffff;'
          'text-decoration:none;padding:8px 16px;border-radius:6px;font-weight:600">Open in the admin panel</a>'
          '<p style="font-size:12px;color:#5b6472;margin:20px 0 0">Sent by the IO Store server. '
          'IT changes who gets these emails in the admin panel: Settings, Teams and email alerts.</p></div>')


def body_text(m: dict, base_url: str) -> str:
    """The same email as plain text (mail programs that do not show HTML)."""
    lines = [f"{m.get('org') or ''} - IO Store + Admin Access".strip(" -"), "",
             f"{m.get('lead') or ''}: {m.get('title') or ''}"]
    if m.get("text"):
        lines += ["", m["text"]]
    if m.get("facts"):
        lines += [""] + [f"{k}: {v}" for k, v in m["facts"]]
    lines += ["", "Open in the admin panel: " + _link(m, base_url), "",
              "Sent by the IO Store server. IT changes who gets these emails in the admin panel: "
              "Settings, Teams and email alerts."]
    return "\n".join(lines) + "\n"


def enqueue(c, m: dict, event_seq: int | None = None) -> int:
    """Save an email to send. Call inside an open write transaction."""
    cur = c.execute(
        "INSERT INTO alerts_outbox(created_utc, event_seq, title, payload, next_try_utc, channel) VALUES(?,?,?,?,?,?)",
        (now_utc(), event_seq, m["subject"][:300], json.dumps(m, ensure_ascii=False), now_utc(), CHANNEL))
    return int(cur.lastrowid)


def outbox_counts(db: Database) -> dict:
    with db.conn() as c:
        row = c.execute(
            "SELECT SUM(sent_utc IS NOT NULL) AS sent, SUM(sent_utc IS NULL AND gave_up=0) AS waiting, "
            "SUM(gave_up=1) AS failed FROM alerts_outbox WHERE channel=?", (CHANNEL,)).fetchone()
        last = c.execute("SELECT last_error FROM alerts_outbox WHERE channel=? AND sent_utc IS NULL AND last_error IS NOT NULL "
                         "ORDER BY id DESC LIMIT 1", (CHANNEL,)).fetchone()
    return {"sent": row["sent"] or 0, "waiting": row["waiting"] or 0, "failed": row["failed"] or 0,
            "last_error": last["last_error"] if last else None}


# --------------------------------------------------------------------------- sending through an SMTP server
def _smtp_problem(exc: BaseException, s: dict) -> MailError:
    """What went wrong, in plain words for IT (with the server's own code)."""
    host, port, user = s["smtp_host"], s["smtp_port"], s["smtp_username"]

    def said(e) -> str:
        msg = getattr(e, "smtp_error", b"")
        msg = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else str(msg)
        code = getattr(e, "smtp_code", "")
        return f"{code} {_plain(msg, 200)}".strip()

    if isinstance(exc, smtplib.SMTPAuthenticationError):
        text = said(exc)
        if "5.7.139" in text or "SmtpClientAuthentication is disabled" in text:
            return MailError("Microsoft 365 refused the sign-in: Authenticated SMTP is turned off for this mailbox or "
                             "for your organization (Microsoft 365 admin center, Users, the mailbox, Mail, Manage email "
                             f"apps, Authenticated SMTP). Or send with Microsoft 365 (Microsoft Graph). ({text})")
        if "5.7.30" in text or "Basic authentication is not supported" in text:
            return MailError("Microsoft 365 no longer takes a password for SMTP from this organization. Send with "
                             f"Microsoft 365 (Microsoft Graph) instead. ({text})")
        return MailError(f"The mail server refused the username or password of {user}. ({text})")
    if isinstance(exc, smtplib.SMTPSenderRefused) and (exc.smtp_code == 530 or "authenticat" in said(exc).lower()):
        return MailError("The mail server wants a username and password before it takes email: type them, or ask for "
                         f"this server's address to be allowed to send through it. ({said(exc)})")
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return MailError(f"The mail server does not let {user or 'this server'} send as {s['sender']}. Use the "
                         f"address of that account, or give it Send As for that address. ({said(exc)})")
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        bad = ", ".join(sorted(exc.recipients))[:300]
        return MailError(f"The mail server took none of the addresses to send to ({bad}).")
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return MailError(f"The mail server does not offer what is needed ({_plain(exc, 200)}): check the encryption, "
                         "and whether it wants a username and password.")
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return MailError(f"{host} closed the connection ({_plain(exc, 200)}). For port 465 choose SSL/TLS, for port "
                         "587 STARTTLS.", network=True)
    if isinstance(exc, smtplib.SMTPResponseException):
        return MailError(f"The mail server refused the email. ({said(exc)})")
    if isinstance(exc, ssl.SSLCertVerificationError):
        return MailError(f"The certificate of {host} is not trusted ({_plain(exc.verify_message, 120)}). Use the "
                         "server's real name (the one on its certificate), or ask who runs it.")
    if isinstance(exc, ssl.SSLError):
        return MailError(f"The encrypted connection to {host}:{port} did not work ({_plain(exc, 160)}). For port 465 "
                         "choose SSL/TLS, for port 587 STARTTLS.")
    if isinstance(exc, socket.gaierror):
        return MailError(f"The name {host} is not known on this server's network (DNS).", network=True)
    if isinstance(exc, ConnectionRefusedError):
        return MailError(f"{host} refuses connections on port {port} (no mail service there).", network=True)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return MailError(f"{host} did not answer on port {port} within {TIMEOUT} seconds: a firewall may block outgoing "
                         f"port {port}, or the encryption does not fit the port (465: SSL/TLS, 587: STARTTLS).", network=True)
    if isinstance(exc, OSError):
        return MailError(f"{host}:{port} could not be reached ({_plain(exc, 160)}).", network=True)
    return MailError(f"The email could not be sent ({type(exc).__name__}: {_plain(exc, 160)}).")


def message(s: dict, m: dict, base_url: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr((s["from_name"] or "IO Store", s["sender"]))
    msg["To"] = ", ".join(s["to"])
    msg["Subject"] = _plain(m["subject"], 250)
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=s["sender"].rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"       # no out-of-office answers to the IO Store
    msg["X-Auto-Response-Suppress"] = "All"
    msg.set_content(body_text(m, base_url))
    msg.add_alternative(body_html(m, base_url), subtype="html")
    return msg


def smtp_send(s: dict, password: str, msg: EmailMessage, cafile: str | None = None) -> list[str]:
    """Send one email; answers the addresses the server did not take (when it took at least one). Raises MailError."""
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    try:
        if s["smtp_security"] == "ssl":
            conn = smtplib.SMTP_SSL(s["smtp_host"], s["smtp_port"], timeout=TIMEOUT, context=ctx)
        else:
            conn = smtplib.SMTP(s["smtp_host"], s["smtp_port"], timeout=TIMEOUT)
        with conn:
            conn.ehlo()
            if s["smtp_security"] == "starttls":
                if not conn.has_extn("starttls"):
                    raise MailError(f"{s['smtp_host']} does not offer STARTTLS on port {s['smtp_port']}. For port 465 "
                                    "choose SSL/TLS; choose None only for a mail relay inside your network.")
                conn.starttls(context=ctx)
                conn.ehlo()
            if s["smtp_username"]:
                if not password:
                    raise MailError(f"The password of {s['smtp_username']} is not saved. Type it in Settings, Teams and "
                                    "email alerts.")
                conn.login(s["smtp_username"], password)
            refused = conn.send_message(msg, from_addr=s["sender"], to_addrs=s["to"])
        return sorted(refused)
    except MailError:
        raise
    except Exception as exc:  # noqa: BLE001 - every failure gets plain words
        raise _smtp_problem(exc, s) from None


# --------------------------------------------------------------------------- sending through Microsoft Graph
def _graph_problem(code: int, text: str, sender: str) -> str:
    low = text.lower()
    if code == 403 or "accessdenied" in low:
        return (f"Microsoft refused to send as {sender}. Give the app the Exchange role Application Mail.Send for "
                "this mailbox (Settings, Teams and email alerts: How to set up Microsoft 365). A new role can take "
                "up to 2 hours to work.")
    if code == 404 or "invaliduser" in low or "mailboxnotenabled" in low or "resourcenotfound" in low:
        return f"{sender} is not a mailbox in your Microsoft 365. Use a user mailbox or a shared mailbox."
    if "invalidrecipients" in low:
        return "Microsoft did not accept one of the addresses to send to."
    if code == 401:
        return "Microsoft Graph did not accept the sign-in. Check the connection in Settings, Microsoft 365."
    return f"Microsoft Graph answered {code}: {text[:200]}"


def send_mail(g: graph.Graph, sender: str, to: list[str], subject: str, content: str) -> None:
    """One email from the sender's mailbox. Raises MailError (or graph.GraphError when the network failed)."""
    url = g.api + "/v1.0/users/" + urllib.parse.quote(sender, safe="@.") + "/sendMail"
    body = json.dumps({"message": {"subject": subject, "body": {"contentType": "HTML", "content": content},
                                   "toRecipients": [{"emailAddress": {"address": a}} for a in to]},
                       "saveToSentItems": False}).encode("utf-8")
    busy = 0
    for attempt in range(1 + len(graph.NET_WAITS) + 3):
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + g.token(), "Content-Type": "application/json"})
        try:
            with g.open(req) as r:
                if r.status in (200, 202):
                    return
                raise MailError(f"Microsoft Graph answered {r.status}.")
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503, 504) and busy < 3:
                busy += 1
                wait = int(exc.headers.get("Retry-After", "5") or 5)
                time.sleep(min(max(wait, 1), 30))
                continue
            text = exc.read().decode("utf-8", "replace")
            try:
                err = json.loads(text).get("error") or {}
                text = (err.get("code") or "") + " " + (err.get("message") or "")
            except ValueError:
                pass
            raise MailError(_graph_problem(exc.code, text.strip(), sender))
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            if not graph._net_retry(attempt - busy, exc):
                raise graph._unreachable("graph.microsoft.com", exc)
    raise MailError("Microsoft Graph is busy. The email is tried again later.")


# --------------------------------------------------------------------------- one way to send, for one round
def _test_cafile(db: Database) -> str | None:
    """Only the demo data may trust the self-test's own certificate authority (a file on this computer)."""
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if not (row and row["value"] == "1"):
        return None
    path = db.get_setting(TEST_CAFILE) or ""
    return path if path and Path(path).is_file() else None


def sender_for(db: Database, cfg, s: dict):
    """A function that sends one saved email (m) the way Settings says. Raises MailError when it can't be made."""
    base = cfg["base_url"]
    if s["method"] == "graph":
        try:
            g = graph.client(db, cfg)
        except graph.GraphError as exc:
            raise MailError(str(exc), network=exc.network)

        def send_graph(m: dict) -> list[str]:
            try:
                send_mail(g, s["sender"], s["to"], m["subject"], body_html(m, base))
            except graph.GraphError as exc:
                raise MailError(str(exc), network=exc.network)
            return []
        return send_graph
    password = cfg.secret(PASSWORD_SECRET) if s["smtp_username"] else ""
    cafile = _test_cafile(db)

    def send_smtp(m: dict) -> list[str]:
        return smtp_send(s, password, message(s, m, base), cafile)
    return send_smtp


_wake = threading.Event()


def wake() -> None:
    """An email was saved: the sender sends it now instead of at its next round."""
    _wake.set()


class MailWorker(threading.Thread):
    """Sends waiting emails every few seconds."""

    def __init__(self, db: Database, cfg, interval: float = 10.0):
        super().__init__(name="mail-worker", daemon=True)
        self.db, self.cfg, self.interval = db, cfg, interval
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()
        _wake.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            _wake.clear()
            try:
                self.send_due()
            except Exception:
                log.exception("Mail worker problem")
            _wake.wait(self.interval)

    def _later(self, rid: int, why: str, minutes: int) -> None:
        """Not sent, and not counted as a try (a setting is missing): looked at again later."""
        with self.db.tx() as c:
            c.execute("UPDATE alerts_outbox SET last_error=?, next_try_utc=? WHERE id=?", (why, utc_in(minutes=minutes), rid))

    def send_due(self) -> int:
        with self.db.conn() as c:
            rows = c.execute(
                "SELECT id, payload, tries FROM alerts_outbox WHERE channel=? AND sent_utc IS NULL AND gave_up=0 "
                "AND next_try_utc <= ? ORDER BY id LIMIT 10", (CHANNEL, now_utc())).fetchall()
        if not rows:
            return 0
        s = get(self.db)
        if not ready(s):
            with self.db.tx() as c:          # turned off: the waiting emails are not sent
                for row in rows:
                    c.execute("UPDATE alerts_outbox SET gave_up=1, last_error=? WHERE id=?", (OFF_TEXT, row["id"]))
            return 0
        try:
            send = sender_for(self.db, self.cfg, s)
        except MailError as exc:
            for row in rows:
                self._later(row["id"], str(exc)[:300], 10)
            return 0
        sent = 0
        for row in rows:
            m = json.loads(row["payload"])
            try:
                refused = send(m)
            except MailError as exc:
                tries = int(row["tries"]) + 1
                with self.db.tx() as c:
                    c.execute("UPDATE alerts_outbox SET tries=?, last_error=?, next_try_utc=?, gave_up=? WHERE id=?",
                              (tries, str(exc)[:300], utc_in(minutes=min(2 ** tries, 60)),
                               1 if tries >= MAX_TRIES else 0, row["id"]))
                log.warning("Email %s not sent (%s), try %s", row["id"], exc, tries)
                if exc.network:
                    break                    # the mail server can't be reached: the others wait for the next round
                continue
            if refused:
                log.warning("Email %s: the mail server did not take %s", row["id"], ", ".join(refused))
            with self.db.tx() as c:
                c.execute("UPDATE alerts_outbox SET sent_utc=?, last_error=?, tries=tries+1 WHERE id=?",
                          (now_utc(), ("Not taken by the mail server: " + ", ".join(refused))[:300] if refused else None,
                           row["id"]))
            sent += 1
        return sent


def send_test(db: Database, cfg, by: str) -> tuple[bool, str]:
    s = get(db)
    if not (s["sender"] and s["to"] and (s["smtp_host"] or s["method"] == "graph")):
        return False, "Save the settings first: how the emails are sent, the address they come from and the addresses to send to."
    m = build("test", "Test email", f"Sent from the admin panel by {by}. Email alerts will arrive like this one.",
              severity="info", org=cfg["org_name"])
    try:
        refused = sender_for(db, cfg, s)(m)
    except MailError as exc:
        return False, str(exc)
    took = [a for a in s["to"] if a not in refused]
    note = f" The mail server did not take: {', '.join(refused)}." if refused else ""
    return True, f"Sent to {', '.join(took)}. It can take a minute to arrive.{note}"
