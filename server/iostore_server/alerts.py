"""Red alerts to Microsoft Teams through a Workflows webhook (email alerts: mailer.py, the same outbox).

The old Office 365 connectors were retired, so Teams messages go to a
"Post to a channel when a webhook request is received" workflow. Each alert is
first saved in the alerts_outbox table, then a background worker sends it and
tries again later if Teams or the network is down. Nothing is lost on a restart.
"""

from __future__ import annotations

import json
import logging
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import netsafe
from .db import Database, now_utc, utc_in

log = logging.getLogger("iostore.alerts")

# Teams workflow links live on these Microsoft hosts. Anything else is refused,
# so the server can never be made to post data to some other address.
ALLOWED_HOST_ENDINGS = (".logic.azure.com", ".powerplatform.com")
MAX_TRIES = 12
SEVERITY_COLOR = {"alert": "Attention", "warn": "Warning", "info": "Default"}


def webhook_problem(url: str) -> str | None:
    """Why a Teams link is not acceptable, or None when it looks right."""
    url = (url or "").strip()
    if not url:
        return "The link is empty."
    if len(url) > 2000:
        return "The link is too long."
    parts = urlsplit(url)
    if parts.scheme != "https":
        return "The link must start with https://"
    host = (parts.hostname or "").lower()
    if not any(host.endswith(end) for end in ALLOWED_HOST_ENDINGS):
        return "This is not a Teams Workflows link (it must be on logic.azure.com or powerplatform.com)."
    return None


def webhook_host(url: str) -> str:
    return (urlsplit(url).hostname or "") if url else ""


# rc.51: the panel's own address (config base_url, set when the server starts), so a message's link to one page
# ("#/approvals?r=12") becomes a whole link that opens that request, alert or laptop
BASE_URL = ""


def set_base_url(url: str) -> None:
    global BASE_URL
    BASE_URL = str(url or "").rstrip("/")


def full_link(link: str | None) -> str | None:
    """A whole https link: as given, or a page of the panel ("#/...") on the panel's address; None otherwise."""
    link = str(link or "").strip()
    if link.startswith("#/") and BASE_URL.startswith(("https://", "http://")):
        return BASE_URL + "/" + link
    return link if link.startswith(("https://", "http://")) else None


def build_message(title: str, text: str = "", facts: list[tuple[str, str]] | None = None,
                  severity: str = "alert", link: str | None = None, org: str = "Info Origin") -> dict:
    """A Teams message with one Adaptive Card, in the shape Workflows expects."""
    body: list[dict] = [
        {"type": "TextBlock", "text": f"{org} \u00b7 IO Store + Admin Access", "size": "Small",
         "isSubtle": True, "wrap": True},
        {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True,
         "color": SEVERITY_COLOR.get(severity, "Default")},
    ]
    if text:
        body.append({"type": "TextBlock", "text": text, "wrap": True})
    if facts:
        body.append({"type": "FactSet",
                     "facts": [{"title": str(k), "value": str(v)} for k, v in facts if v not in (None, "")]})
    card: dict = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    link = full_link(link)
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in the admin panel", "url": link}]
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": card,
        }],
    }


def post_json(url: str, payload: dict, timeout: int = 15, local_ok: bool = False) -> tuple[bool, str]:
    """Send JSON to a Teams Workflows link (netsafe: only to logic.azure.com or powerplatform.com, on the internet;
    local_ok: a test server on this computer, for the self-tests). Returns (accepted, short message)."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8",
                                          "User-Agent": "IOStore-Server"})
    try:
        with netsafe.urlopen(req, timeout=timeout, hosts=None if local_ok else ALLOWED_HOST_ENDINGS,
                             local_ok=local_ok) as resp:
            code = resp.status
            return (200 <= code < 300), f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, type(exc).__name__ + ": " + str(exc)[:200]


_wake = threading.Event()


def wake() -> None:
    """A message was saved: the sender sends it now instead of at its next round."""
    _wake.set()


def enqueue(conn, title: str, payload: dict, event_seq: int | None = None) -> int:
    """Save a message to send. Call inside an open write transaction."""
    cur = conn.execute(
        "INSERT INTO alerts_outbox(created_utc, event_seq, title, payload, next_try_utc) VALUES(?,?,?,?,?)",
        (now_utc(), event_seq, title[:300], json.dumps(payload, ensure_ascii=False), now_utc()),
    )
    return int(cur.lastrowid)


def outbox_counts(db: Database) -> dict:
    with db.conn() as c:
        row = c.execute(
            "SELECT SUM(sent_utc IS NOT NULL) AS sent, "
            "SUM(sent_utc IS NULL AND gave_up=0) AS waiting, SUM(gave_up=1) AS failed FROM alerts_outbox "
            "WHERE channel='teams'"
        ).fetchone()
        last = c.execute("SELECT last_error FROM alerts_outbox WHERE channel='teams' AND sent_utc IS NULL "
                         "AND last_error IS NOT NULL "
                         "ORDER BY id DESC LIMIT 1").fetchone()
    return {"sent": row["sent"] or 0, "waiting": row["waiting"] or 0, "failed": row["failed"] or 0,
            "last_error": last["last_error"] if last else None}


class AlertWorker(threading.Thread):
    """Sends waiting Teams messages every few seconds."""

    def __init__(self, db: Database, cfg, interval: float = 10.0):
        super().__init__(name="alert-worker", daemon=True)
        self.db = db
        self.cfg = cfg
        self.interval = interval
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
                log.exception("Alert worker problem")
            _wake.wait(self.interval)          # a new message wakes it at once (wake())

    def send_due(self) -> int:
        with self.db.conn() as c:
            rows = c.execute(
                "SELECT id, payload, tries FROM alerts_outbox "
                "WHERE channel='teams' AND sent_utc IS NULL AND gave_up=0 AND next_try_utc <= ? ORDER BY id LIMIT 10",
                (now_utc(),),
            ).fetchall()
        if not rows:
            return 0
        url = self.cfg.secret("teams_webhook_url")
        sent = 0
        for row in rows:
            if not url or webhook_problem(url):
                # No Teams link yet: keep the message and look again in 10 minutes (does not count as a try).
                with self.db.tx() as c:
                    c.execute("UPDATE alerts_outbox SET last_error=?, next_try_utc=? WHERE id=?",
                              ("The Teams link is not set in Settings.", utc_in(minutes=10), row["id"]))
                continue
            ok, msg = post_json(url, json.loads(row["payload"]))
            with self.db.tx() as c:
                if ok:
                    c.execute("UPDATE alerts_outbox SET sent_utc=?, last_error=NULL, tries=tries+1 WHERE id=?",
                              (now_utc(), row["id"]))
                    sent += 1
                else:
                    tries = int(row["tries"]) + 1
                    wait = min(2 ** tries, 60)
                    c.execute(
                        "UPDATE alerts_outbox SET tries=?, last_error=?, next_try_utc=?, gave_up=? WHERE id=?",
                        (tries, msg[:300], utc_in(minutes=wait), 1 if tries >= MAX_TRIES else 0, row["id"]),
                    )
                    log.warning("Teams message %s not accepted (%s), try %s", row["id"], msg, tries)
        return sent


def send_test(cfg, by: str) -> tuple[bool, str]:
    url = cfg.secret("teams_webhook_url")
    problem = webhook_problem(url)
    if problem:
        return False, problem
    payload = build_message("Test message", f"Sent from the admin panel by {by}. Alerts will appear here.",
                            severity="info", org=cfg["org_name"])
    return post_json(url, payload)
