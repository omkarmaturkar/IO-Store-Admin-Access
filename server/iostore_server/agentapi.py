"""What the laptop agent talks to: registration, then signed reports.

Registration needs a laptop code (made in Settings). The agent makes its own
Ed25519 key pair and sends only the public half. After that every request is
signed with the private key, which never leaves the laptop:

    X-IO-Device     the laptop's number on this server
    X-IO-Time       the laptop's clock, in seconds (must be within 5 minutes)
    X-IO-Nonce      32 random hex characters, never used twice
    X-IO-Signature  Ed25519 signature of signing_text(), base64

A copied request cannot be sent again (nonce), changed (signature) or kept for
later (time).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import threading
import time
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import admintime, adminwatch, approvals, audit, retention, enroll, knownaccts, laptopprefs, live, otherapps, otherupdates, policy, requestrules, updates
from .db import ISO, Database, now_utc, parse_utc

log = logging.getLogger("iostore.agentapi")

SIG_PREFIX = "IOSTORE-AGENT-1"
MAX_SKEW_SECONDS = 300
HEARTBEAT_SECONDS = 60
ONLINE_GAP_MINUTES = 30          # a report after this long offline is logged as "online again"
REREGISTER_BLOCK_HOURS = 2       # a laptop seen this recently cannot be registered again
MAX_APPS = 4000
MAX_EVENTS_PER_CALL = 200
MAX_APP_EVENTS = 150             # more changes than this in one list become one summary row

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
UID_RE = re.compile(r"^[0-9a-f]{32}$")

# event types an agent may send, with how serious they are
AGENT_TYPES = {
    "CHANGE_ACCOUNT", "CHANGE_ADMINS", "CHANGE_SERVICE", "CHANGE_DRIVER", "CHANGE_TASK",
    "CHANGE_STARTUP", "CHANGE_PATH", "CHANGE_DEFENDER", "PROGRAM_OPENED", "PROGRAM_BLOCKED", "AGENT_STARTED",
    "AGENT_PROBLEM", "ADMIN_TIME_CLEANUP", "AGENT_REPAIRED", "AGENT_REPAIR_FAILED", "AGENT_UNSTABLE", "AGENT_STABLE",
    "ADMIN_PROGRAMS_CLOSED", "ADMIN_TIME_BACKSTOP", "ADMIN_BACKSTOP_REMOVED", "SELF_FIX",
}

# what IT reads in Teams for the agent's own problems (the agent repairs itself; IT hears only when it cannot)
AGENT_CARE_TEXT = {
    "AGENT_REPAIR_FAILED": "The IO Store agent on this laptop found a problem it could not repair by itself.",
    "AGENT_UNSTABLE": "The IO Store agent on this laptop had to repair or restart itself 3 or more times in a day.",
    "ADMIN_TIME_BACKSTOP": "The IO Store Agent was not running when admin time ended, so the second clean-up on the "
                           "laptop removed the admin rights. Find out why the agent was not running.",
    "ADMIN_BACKSTOP_REMOVED": "Someone removed the scheduled task that ends admin time if the agent cannot. The agent "
                              "made it again. Only someone with admin rights can do this: check the laptop.",
    "RISKY_IN_ADMIN_TIME": "During admin time something was set up to start by itself from a folder people can write "
                           "to, or as a script. This is how admin rights can be taken back later: check the laptop.",
}


class AgentError(Exception):
    def __init__(self, status: int, message: str, code: str = "error", extra: dict | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.extra = extra or {}

    def body(self) -> dict:
        out = {"error": self.message, "code": self.code}
        out.update(self.extra)
        return out


def signing_text(method: str, path: str, ts: str, nonce: str, body: bytes) -> bytes:
    return "\n".join([SIG_PREFIX, method.upper(), path, ts, nonce, hashlib.sha256(body).hexdigest()]).encode("utf-8")


def _text(data: dict, name: str, max_len: int, required: bool = False) -> str:
    value = data.get(name)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise AgentError(400, f"{name} must be text.", "bad_request")
    value = value.strip()
    if required and not value:
        raise AgentError(400, f"{name} is missing.", "bad_request")
    return value[:max_len]


def _short(value, max_len: int = 300) -> str:
    return ("" if value is None else str(value)).strip()[:max_len]


# --------------------------------------------------------------------------- signatures
class NonceCache:
    """Nonces seen in the last 10 minutes (kept in memory; the time window covers restarts)."""

    def __init__(self, keep_seconds: int = 2 * MAX_SKEW_SECONDS):
        self.keep = keep_seconds
        self._seen: dict[tuple[int, str], float] = {}
        self._lock = threading.Lock()
        self._last_clean = time.monotonic()

    def add(self, device_id: int, nonce: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if now - self._last_clean > 60:
                cutoff = now - self.keep
                self._seen = {k: t for k, t in self._seen.items() if t >= cutoff}
                self._last_clean = now
            key = (device_id, nonce)
            if key in self._seen:
                return False
            self._seen[key] = now
            return True


class AgentAuth:
    def __init__(self, db: Database):
        self.db = db
        self.nonces = NonceCache()
        self._refused_logged: dict[int, float] = {}
        self._lock = threading.Lock()

    def _log_refused(self, device: dict, reason: str, address: str) -> None:
        """At most one log row per laptop per hour, so a broken agent cannot flood the log."""
        now = time.monotonic()
        with self._lock:
            last = self._refused_logged.get(device["id"])
            if last is not None and now - last < 3600:
                return
            self._refused_logged[device["id"]] = now
        audit.record(self.db, "LAPTOP_REFUSED", f"Report from {device['name']} refused: {reason}",
                     severity="warn", actor=f"agent ({address})", device_id=device["id"],
                     person_id=device["person_id"], details={"reason": reason, "address": address})

    def _knock(self, device: dict) -> None:
        last = parse_utc(device.get("knock_utc") or "")
        now = now_utc()
        if last and (parse_utc(now) - last).total_seconds() < 300:
            return
        try:
            with self.db.tx() as c:
                c.execute("UPDATE devices SET knock_utc=? WHERE id=?", (now, device["id"]))
        except Exception:  # noqa: BLE001 - never a reason to answer differently
            log.exception("A removed laptop's try could not be kept")

    def verify(self, method: str, path: str, headers, body: bytes, address: str) -> dict:
        dev = headers.get("x-io-device", "")
        ts = headers.get("x-io-time", "")
        nonce = headers.get("x-io-nonce", "")
        sig = headers.get("x-io-signature", "")
        if not (dev.isdigit() and ts.isdigit() and NONCE_RE.match(nonce) and sig):
            raise AgentError(401, "This request is not signed.", "unsigned")
        now = int(time.time())
        if abs(now - int(ts)) > MAX_SKEW_SECONDS:
            raise AgentError(401, "The laptop clock is wrong by more than 5 minutes.", "clock",
                             {"server_time_unix": now})
        with self.db.conn() as c:
            row = c.execute("SELECT * FROM devices WHERE id=?", (int(dev),)).fetchone()
        if not row:
            raise AgentError(401, "This laptop is not registered here.", "unknown_device")
        device = dict(row)
        # rc.50: a laptop whose own uninstall said goodbye but kept its key comes back by itself when IO Store is
        # installed again (its key proves it is the same laptop); one IT removed, or whose key was deleted, does not
        comes_back = device["status"] == "retired" and device.get("removed_how") == "uninstall"
        removed = device["status"] != "active" and not comes_back
        try:
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(device["public_key"]))
            key.verify(base64.b64decode(sig, validate=True), signing_text(method, path, ts, nonce, body))
        except (InvalidSignature, ValueError, TypeError):
            if removed:
                raise AgentError(403, "This laptop was removed. Install the current IO Store package: the laptop "
                                 "joins again by itself.", "removed")
            self._log_refused(device, "the signature does not match the laptop's key", address)
            raise AgentError(401, "The signature does not match this laptop's key.", "bad_signature")
        if removed:
            # rc.51: a removed laptop whose IO Store still reports, signed with its key: kept (at most every 5
            # minutes) so the panel can say so and offer Bring back
            self._knock(device)
            raise AgentError(403, "This laptop was removed. Install the current IO Store package: the laptop joins "
                             "again by itself.", "removed")
        if not self.nonces.add(device["id"], nonce):
            self._log_refused(device, "the same request was sent twice", address)
            raise AgentError(401, "This request was already used.", "replay")
        if comes_back:
            if path.split("?")[0] == "/api/agent/goodbye":
                raise AgentError(403, "This laptop was already removed.", "removed")
            device = come_back(self.db, device, address)
        return device


# --------------------------------------------------------------------------- registration
def laptop_fields(data: dict) -> dict:
    """What a laptop sends to join or register, checked: name, serial, model, Windows version, agent version and the
    public half of the agent's own key (Ed25519)."""
    name = _text(data, "name", 63, True)
    serial = _text(data, "serial", 100)
    public_key = _text(data, "public_key", 100, True)
    if not NAME_RE.match(name):
        raise AgentError(400, "The laptop name has characters that are not allowed.", "bad_request")
    try:
        raw = base64.b64decode(public_key, validate=True)
        Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError):
        raise AgentError(400, "The public key is not a valid Ed25519 key.", "bad_request")
    if serial.lower() in ("", "to be filled by o.e.m.", "default string", "system serial number", "0"):
        serial = ""
    return {"name": name, "serial": serial, "model": _text(data, "model", 200),
            "os_version": _text(data, "os_version", 200), "agent_version": _text(data, "agent_version", 40),
            "public_key": public_key}


def put_device(c, f: dict, address: str, now: str, recent: str = "block") -> tuple[int, int | None, str, str | None]:
    """Adds the laptop (or takes it back) in an open transaction: (device id, person id, how, old name).
    recent: what happens when a laptop with this name reported in the last 2 hours: block (refused), same_serial
    (allowed only for the same laptop: a reinstall), allow (IT decided)."""
    name = f["name"]
    row = c.execute("SELECT * FROM devices WHERE name=?", (name,)).fetchone()
    if row and row["status"] == "active" and recent != "allow":
        seen = parse_utc(row["last_seen_utc"] or row["registered_utc"])
        same = bool(row["serial"] and f["serial"] and row["serial"].upper() == f["serial"].upper())
        if seen and (parse_utc(now) - seen) < timedelta(hours=REREGISTER_BLOCK_HOURS) and \
                not (recent == "same_serial" and same):
            raise AgentError(409, f"A laptop named {name} is already registered and reported "
                             f"in the last {REREGISTER_BLOCK_HOURS} hours. If this is a reinstall, "
                             "remove the laptop in the admin panel first.", "already_active")
    cols = (f["name"], f["serial"], f["model"], f["os_version"], f["agent_version"], f["public_key"], now, address)
    if row is None:
        cur = c.execute(
            "INSERT INTO devices(name, serial, model, os_version, agent_version, public_key, registered_utc, "
            "last_ip, status) VALUES(?,?,?,?,?,?,?,?, 'active')", cols)
        return int(cur.lastrowid), None, "new", None
    if row["serial"] and f["serial"] and row["serial"].upper() != f["serial"].upper():
        # a different laptop now has this name: keep the old one's history under another name
        old_name = f"{row['name']}-old-{row['id']}"[:63]
        c.execute("UPDATE devices SET name=?, status='retired', removed_utc=?, removed_how='replaced' WHERE id=?",
                  (old_name, now, row["id"]))
        cur = c.execute(
            "INSERT INTO devices(name, serial, model, os_version, agent_version, public_key, registered_utc, "
            "last_ip, status) VALUES(?,?,?,?,?,?,?,?, 'active')", cols)
        return int(cur.lastrowid), None, "replaced", old_name
    how = "back" if row["status"] != "active" else "again"
    c.execute("UPDATE devices SET public_key=?, serial=?, model=?, os_version=?, agent_version=?, "
              "registered_utc=?, last_ip=?, status='active', baseline_json=NULL, removed_utc=NULL, removed_how=NULL, "
              "knock_utc=NULL WHERE id=?",
              (f["public_key"], f["serial"] or row["serial"], f["model"], f["os_version"], f["agent_version"], now,
               address, row["id"]))
    return int(row["id"]), row["person_id"], how, None


def registered(db: Database, f: dict, address: str, device_id: int, person_id, how: str, old_name, actor: str,
               details: dict) -> dict:
    """Writes the activity log line of a laptop that joined, and the answer for its agent."""
    name, model = f["name"], f["model"]
    text = {"new": f"{name} registered", "again": f"{name} registered again (new agent key)",
            "back": f"{name} registered again after it was removed",
            "replaced": f"{name} registered (a new laptop with this name; the old one is now {old_name})"}[how]
    audit.record(db, "LAPTOP_REGISTERED", text + (f" \u00b7 {model}" if model else ""),
                 severity="info" if how == "new" else "warn", actor=actor, device_id=device_id, person_id=person_id,
                 details=dict({"serial": f["serial"], "address": address, "agent_version": f["agent_version"],
                               "how": how}, **details))
    return {"ok": True, "device_id": device_id, "name": name, "heartbeat_seconds": HEARTBEAT_SECONDS,
            "server_time_unix": int(time.time())}


def register(db: Database, data: dict, address: str, codes: bool = True) -> dict:
    """Registration with a laptop code: only on the demo and on test copies (the self-tests, the PC where IO Store
    is built). The real server takes laptops by their Windows device proof (joining.py)."""
    if not codes:
        raise AgentError(403, "Laptop codes are not used any more: install the current IO Store package, the laptop "
                         "joins by itself.", "codes_off")
    code = _text(data, "code", 64, True)
    f = laptop_fields(data)
    now = now_utc()
    with db.tx() as c:
        if not enroll.valid(c, code):
            raise AgentError(403, "This laptop code is not valid, used up or expired.", "bad_code")
        device_id, person_id, how, old_name = put_device(c, f, address, now)
        code_id = enroll.use(c, code)
        if not code_id:
            raise AgentError(403, "This laptop code is not valid, used up or expired.", "bad_code")
        label = c.execute("SELECT label FROM enroll_codes WHERE id=?", (code_id,)).fetchone()["label"]
    return registered(db, f, address, device_id, person_id, how, old_name, f"agent ({address})", {"code": label})


# --------------------------------------------------------------------------- a laptop leaves the list (rc.50)
# how a laptop left: devices.removed_how (the Devices page and the laptop's page say it)
REMOVED_TEXT = {
    "it": "Removed in the admin panel",
    "script": "IO Store removed from the laptop",
    "uninstall": "IO Store uninstalled",
    "uninstall_data": "IO Store uninstalled",
    "replaced": "Replaced by a new laptop with this name",
}
GOODBYE_HOWS = ("script", "uninstall", "uninstall_data")
GOODBYE_WHO = {"script": "the removal script (Remove-IOStore.ps1)", "uninstall": "the IO Store uninstall",
               "uninstall_data": "the IO Store uninstall (with the laptop's key)"}


def retire(c, device_id: int, how: str, now: str) -> int:
    """The laptop leaves the list, in an open transaction: retired, with when and how; no longer linked to its
    Intune record, so the Devices page shows it at once as "Agent not installed" (the next Intune read links only
    laptops in use); its jobs that were waiting are cancelled. Returns how many jobs were cancelled."""
    c.execute("UPDATE devices SET status='retired', removed_utc=?, removed_how=? WHERE id=?", (now, how, device_id))
    c.execute("UPDATE intune_devices SET device_id=NULL WHERE device_id=?", (device_id,))
    jobs = c.execute("SELECT id, request_id FROM jobs WHERE device_id=? AND status IN ('queued','sent')",
                     (device_id,)).fetchall()
    for j in jobs:
        c.execute("UPDATE jobs SET status='cancelled', finished_utc=?, result=? WHERE id=?",
                  (now, "The laptop left the list", j["id"]))
        if j["request_id"]:
            c.execute("UPDATE requests SET status='cancelled', ok=0, result=? WHERE id=? AND status='approved'",
                      ("The laptop left the list", j["request_id"]))
    return len(jobs)


def remove_device(db: Database, device_id: int, actor: str) -> bool:
    now = now_utc()
    with db.tx() as c:
        row = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not row or row["status"] != "active":
            return False
        jobs = retire(c, device_id, "it", now)
    audit.record(db, "LAPTOP_REMOVED", f"{row['name']} removed from the admin panel; its agent stops reporting",
                 severity="warn", actor=actor, device_id=device_id, person_id=row["person_id"],
                 details={"jobs_cancelled": jobs} if jobs else None)
    return True


def bring_back(db: Database, device_id: int, actor: str) -> bool:
    """rc.51: undo "Remove this laptop" (only for a laptop IT removed: its key is still on it, so its IO Store reports
    again at its next try, at most 10 minutes)."""
    with db.tx() as c:
        row = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not row or row["status"] == "active" or row["removed_how"] != "it":
            return False
        clash = c.execute("SELECT id FROM devices WHERE name=? AND id<>? AND status='active'",
                          (row["name"], device_id)).fetchone()
        if clash:
            return False
        c.execute("UPDATE devices SET status='active', removed_utc=NULL, removed_how=NULL, knock_utc=NULL WHERE id=?",
                  (device_id,))
    audit.record(db, "LAPTOP_BROUGHT_BACK", f"{row['name']} brought back in the admin panel; its agent reports again",
                 severity="warn", actor=actor, device_id=device_id, person_id=row["person_id"],
                 details={"still_trying_utc": row["knock_utc"]})
    return True


def goodbye(db: Database, device: dict, data: dict, address: str) -> dict:
    """POST /api/agent/goodbye (rc.50): IO Store is being removed from this laptop (the removal script, or the
    laptop package's uninstall). Sent with the laptop's own signature before anything is deleted, so the panel
    shows the laptop as without IO Store at once, instead of "Offline" with its old version."""
    how = _text(data, "how", 20) or "script"
    if how not in GOODBYE_HOWS:
        raise AgentError(400, "how must be script, uninstall or uninstall_data.", "bad_request")
    version = _text(data, "agent_version", 40)
    now = now_utc()
    with db.tx() as c:
        row = c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone()
        if not row or row["status"] != "active":
            raise AgentError(403, "This laptop was already removed.", "removed")
        session = c.execute("SELECT * FROM admin_sessions WHERE device_id=? AND ended_utc IS NULL AND ends_utc > ? "
                            "ORDER BY id DESC LIMIT 1", (device["id"], now)).fetchone()
        jobs = retire(c, device["id"], how, now)
        c.execute("UPDATE devices SET last_ip=? WHERE id=?", (address, device["id"]))
        person_name = _person_name(c, row["person_id"])
    name = row["name"]
    version_text = f" ({version})" if version else (f" ({row['agent_version']})" if row["agent_version"] else "")
    audit.record(db, "LAPTOP_AGENT_REMOVED", f"IO Store{version_text} removed from {name} by {GOODBYE_WHO[how]}; "
                 "the laptop no longer reports", severity="warn", actor=f"agent ({address})", device_id=device["id"],
                 person_id=row["person_id"],
                 details={"how": how, "agent_version": version or row["agent_version"], "address": address,
                          "jobs_cancelled": jobs})
    if session:
        text = (f"IO Store was removed from {name} while admin time was still running: the admin rights may still "
                "be on the laptop. Check it.")
        audit.record(db, "LAPTOP_REMOVED_IN_ADMIN_TIME", text, severity="alert", actor=f"agent ({address})",
                     device_id=device["id"], person_id=row["person_id"],
                     details={"admin_session_id": session["id"], "how": how, "ends_utc": session["ends_utc"]},
                     teams=_teams("IO Store removed during admin time", dict(row), person_name, text))
    try:
        live.LIVE.event_recorded()
    except Exception:  # noqa: BLE001 - the panel refreshes by itself anyway
        pass
    return {"ok": True, "device_id": device["id"], "removed_utc": now}


def come_back(db: Database, device: dict, address: str) -> dict:
    """A laptop whose plain uninstall said goodbye (key kept) reported again: IO Store is installed again."""
    now = now_utc()
    with db.tx() as c:
        cur = c.execute("UPDATE devices SET status='active', removed_utc=NULL, removed_how=NULL, knock_utc=NULL "
                        "WHERE id=? AND status='retired' AND removed_how='uninstall'", (device["id"],))
        changed = bool(cur.rowcount)
        row = c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone()
    if changed:
        audit.record(db, "LAPTOP_AGENT_BACK", f"IO Store installed again on {row['name']}; it reports again",
                     severity="info", actor=f"agent ({address})", device_id=device["id"], person_id=row["person_id"],
                     details={"address": address})
    return dict(row)


def device_by_name(db: Database, name: str) -> dict | None:
    with db.conn() as c:
        row = c.execute("SELECT * FROM devices WHERE name=?", (name,)).fetchone()
    return dict(row) if row else None


# --------------------------------------------------------------------------- shared helpers
def _minus_minutes(ts: str, minutes: int) -> str:
    when = parse_utc(ts)
    return (when - timedelta(minutes=minutes)).strftime(ISO) if when else ts


def _admin_session_at(c, device_id: int, ts: str) -> dict | None:
    """Admin time that covers this moment (with the 10 minutes after it ends)."""
    row = c.execute(
        "SELECT * FROM admin_sessions WHERE device_id=? AND started_utc <= ? "
        "AND COALESCE(ended_utc, ends_utc) >= ? "
        "ORDER BY started_utc DESC LIMIT 1", (device_id, ts, _minus_minutes(ts, 10))).fetchone()
    return dict(row) if row else None


def _teams(title: str, device: dict, person_name: str | None, text: str = "", org: str = "Info Origin") -> dict:
    facts = [("Laptop", device["name"])]
    if person_name:
        facts.append(("Person", person_name))
    return {"title": title, "text": text, "facts": facts, "org": org}


def _person_name(c, person_id: int | None) -> str | None:
    if not person_id:
        return None
    row = c.execute("SELECT display_name FROM people WHERE id=?", (person_id,)).fetchone()
    return row["display_name"] if row else None


# --------------------------------------------------------------------------- heartbeat
def _health_flags(h: dict) -> dict:
    """True = on, False = off, None = not reported."""
    out = {}
    d = h.get("defender")
    out["Defender"] = None if not isinstance(d, dict) or d.get("on") is None else bool(d.get("on"))
    b = h.get("bitlocker")
    out["BitLocker"] = None if not isinstance(b, dict) or b.get("on") is None else bool(b.get("on"))
    f = h.get("firewall")
    out["Firewall"] = None if not isinstance(f, dict) or f.get("on") is None else bool(f.get("on"))
    return out


def _clean_health(h) -> dict:
    if not isinstance(h, dict):
        return {}
    text = json.dumps(h)
    if len(text) > 60000:
        raise AgentError(413, "The health report is too large.", "too_large")
    return h


def _is_builtin_admin(sid: str) -> bool:
    return sid.startswith("S-1-5-21-") and sid.endswith("-500")


def heartbeat(db: Database, device: dict, data: dict, address: str, org: str = "Info Origin") -> dict:
    health = _clean_health(data.get("health"))
    agent_version = _short(data.get("agent_version"), 40)
    os_version = _short(data.get("os_version"), 200)
    user = data.get("user") if isinstance(data.get("user"), dict) else None
    now = now_utc()
    to_log: list[tuple] = []       # (type, summary, severity, details, teams)
    known = knownaccts.names_cached(db)     # IT's own local accounts (Settings, Security, Known IT accounts)

    with db.tx() as c:
        dev = dict(c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone())
        prev_health = json.loads(dev["health_json"] or "{}")
        baseline = json.loads(dev["baseline_json"] or "{}")
        person_id = dev["person_id"]
        old_person = person_id

        # who is signed in
        signed_in = None
        user_sid = ""
        if user:
            upn = _short(user.get("upn"), 200).lower()
            display = _short(user.get("display_name"), 200)
            account = _short(user.get("account"), 200)
            user_sid = _short(user.get("sid"), 200)
            signed_in = {"upn": upn, "display_name": display, "account": account, "sid": user_sid}
            if "@" in upn:
                p = c.execute("SELECT * FROM people WHERE upn=?", (upn,)).fetchone()
                if p is None:
                    cur = c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                                    (upn, display or upn.split("@")[0], now, now))
                    person_id = int(cur.lastrowid)
                else:
                    person_id = p["id"]
                    if display and display != p["display_name"]:
                        c.execute("UPDATE people SET display_name=?, updated_utc=? WHERE id=?", (display, now, p["id"]))

        # Administrators group and local accounts, compared with the first report
        admins = health.get("admins") if isinstance(health.get("admins"), list) else None
        accounts = health.get("local_accounts") if isinstance(health.get("local_accounts"), list) else None
        if admins is not None and "admins" not in baseline:
            baseline["admins"] = sorted({_short(m.get("sid"), 200) for m in admins if isinstance(m, dict)})
            baseline["admins_utc"] = now
        if accounts is not None and "accounts" not in baseline:
            baseline["accounts"] = sorted({_short(a.get("name") if isinstance(a, dict) else a, 100).lower()
                                           for a in accounts})
            baseline["accounts_utc"] = now
        if admins is not None:
            base = set(baseline.get("admins", []))
            extra = []
            for m in admins:
                if not isinstance(m, dict):
                    continue
                sid = _short(m.get("sid"), 200)
                name = _short(m.get("name"), 200) or sid
                if _is_builtin_admin(sid):
                    continue
                if knownaccts.is_known_member(known, name, sid, dev["name"]):
                    continue                # IT's own account: not an extra admin
                if sid not in base or (user_sid and sid == user_sid):
                    extra.append(name)
            health["extra_admins"] = extra
        if accounts is not None:
            base = set(baseline.get("accounts", []))
            health["local_accounts_new"] = [
                _short(a.get("name") if isinstance(a, dict) else a, 100) for a in accounts
                if _short(a.get("name") if isinstance(a, dict) else a, 100).lower() not in base
                and _short(a.get("name") if isinstance(a, dict) else a, 100).lower() not in known]
        health["signed_in"] = signed_in
        health["reported_utc"] = now

        c.execute("UPDATE devices SET last_seen_utc=?, last_ip=?, health_json=?, agent_version=?, "
                  "os_version=COALESCE(NULLIF(?, ''), os_version), person_id=?, baseline_json=? WHERE id=?",
                  (now, address, json.dumps(health), agent_version or dev["agent_version"], os_version,
                   person_id, json.dumps(baseline), dev["id"]))
        # which IO Store apps are installed (agents from 5.0.0-dev.15 send it)
        store_list = approvals.clean_store_installed(data.get("store_installed"))
        store_changed = store_list is not None and json.dumps(store_list) != (dev.get("store_installed_json") or "")
        if store_list is not None:
            c.execute("UPDATE devices SET store_installed_json=?, store_installed_utc=? WHERE id=?",
                      (json.dumps(store_list), now, dev["id"]))
        # what the person chose in the IO Store app's Settings for this laptop (agents from 5.0.0-rc.30)
        prefs = laptopprefs.clean(data.get("prefs"))
        if prefs is not None:
            was = laptopprefs.read(dev.get("prefs_json"))
            if json.dumps(prefs, sort_keys=True) != json.dumps(was, sort_keys=True) or not dev.get("prefs_json"):
                c.execute("UPDATE devices SET prefs_json=? WHERE id=?", (json.dumps(prefs), dev["id"]))
            if prefs["auto_updates"] != was["auto_updates"]:
                to_log.append(("LAPTOP_AUTO_UPDATES", f"Automatic updates turned {'on' if prefs['auto_updates'] else 'off'} "
                               f"on {dev['name']}" + (f" by {prefs['by']}" if prefs["by"] else ""), "info",
                               {"auto_updates": prefs["auto_updates"], "by": prefs["by"]}, None))
        new_name = _person_name(c, person_id)
        old_name = _person_name(c, old_person)

    # logged after the update, each in its own row
    seen = parse_utc(dev["last_seen_utc"])
    gap = (parse_utc(now) - seen) if seen else None
    if person_id != old_person and person_id:
        to_log.append(("LAPTOP_USER", f"{dev['name']} is now used by {new_name}"
                       + (f" (was {old_name})" if old_name else ""), "info",
                       {"upn": (signed_in or {}).get("upn"), "was": old_name}, None))
    if gap is None or gap > timedelta(minutes=ONLINE_GAP_MINUTES):
        who = (signed_in or {}).get("display_name") or (signed_in or {}).get("account")
        to_log.append(("LAPTOP_ONLINE", f"{dev['name']} online" + (f", {who} signed in" if who else ", nobody signed in"),
                       "info", {"address": address, "agent_version": agent_version}, None))

    flags, before = _health_flags(health), _health_flags(prev_health)
    first = not prev_health.get("reported_utc")
    off_now = [k for k, v in flags.items() if v is False and (first or before.get(k) is not False)]
    on_again = [k for k, v in flags.items() if v is True and before.get(k) is False]
    if off_now:
        what = ", ".join(off_now)
        title = f"{what} {'is' if len(off_now) == 1 else 'are'} off on {dev['name']}"
        to_log.append(("HEALTH_PROBLEM", title, "alert", {"off": off_now},
                       _teams(title, dev, new_name, "Check the laptop. This alert is sent once, until it is on again.", org)))
    if on_again:
        to_log.append(("HEALTH_OK", f"{', '.join(on_again)} on again on {dev['name']}", "info", {"on": on_again}, None))
    if first and not off_now and all(v is True for v in flags.values()):
        to_log.append(("HEALTH_OK", "Health check: Defender, BitLocker and firewall on", "info", {}, None))

    for type_, summary, sev, details, teams in to_log:
        audit.record(db, type_, summary, severity=sev, actor="agent", device_id=dev["id"], person_id=person_id,
                     details=details, teams=teams)
    if store_changed:
        live.LIVE.event_recorded()          # the panel's laptop page shows it at once
    # what the laptop's update check found, and the automatic updates it should do now (updates.py); none while
    # the person turned them off, or while the laptop is on a metered connection and waits there (laptopprefs.py)
    with db.conn() as c:
        held = laptopprefs.held(laptopprefs.for_device(c, dev["id"]))
    try:
        if isinstance(data.get("updates"), dict) and updates.record(db, dev["id"], data["updates"]):
            live.LIVE.event_recorded()
        if not held:
            updates.plan(db, dev["id"], user_sid)
    except Exception:  # noqa: BLE001 - a problem with updates must never stop the heartbeat
        log.exception("Updates of %s could not be handled", dev["name"])
    # the same for the apps that are not in the IO Store (otherupdates.py): the report carries them as "others"
    try:
        rep = data.get("updates") if isinstance(data.get("updates"), dict) else {}
        if rep.get("ok") is True and otherupdates.record(db, dev["id"], rep.get("others"),
                                                          str(rep.get("checked_utc") or "")[:20]):
            live.LIVE.event_recorded()
        if not held:
            otherupdates.plan(db, dev["id"], user_sid)
    except Exception:  # noqa: BLE001
        log.exception("Updates of other apps on %s could not be handled", dev["name"])
    with db.conn() as c:
        jobs_waiting = c.execute("SELECT COUNT(*) FROM jobs WHERE device_id=? AND status='queued' AND valid_until_utc > ?",
                                 (dev["id"], now_utc())).fetchone()[0]
        s = c.execute("SELECT a.id, a.ends_utc, a.user_sid, a.account, (SELECT j.id FROM jobs j WHERE j.admin_session_id=a.id "
                      "AND j.kind='admin_on') AS job_id FROM admin_sessions a WHERE a.device_id=? AND a.ended_utc IS NULL "
                      "AND a.ends_utc > ? ORDER BY a.id DESC LIMIT 1", (dev["id"], now_utc())).fetchone()
    session = None
    if s:
        session = {"id": s["id"], "job_id": s["job_id"], "ends_utc": s["ends_utc"], "sid": s["user_sid"],
                   "account": s["account"], "before": baseline.get("admins", [])}
    return {"ok": True, "server_time_unix": int(time.time()), "heartbeat_seconds": HEARTBEAT_SECONDS,
            "commands": [], "jobs_waiting": jobs_waiting,
            "policy": dict(policy.for_agent(admintime.get(db), otherapps.get(db), requestrules.get(db), updates.get(db),
                                            otherupdates.get(db)), log_keep_months=retention.months(db)),
            "admin_session": session}


# --------------------------------------------------------------------------- installed apps
SOURCE_STORE_APP = "msstore"


def _app_source(scope: str, admin_session: dict | None) -> str:
    if admin_session:
        return "admin_time"
    if scope == "user":
        return "user"
    if scope == "store":
        return SOURCE_STORE_APP
    return "system"


def inventory(db: Database, device: dict, data: dict) -> dict:
    apps = data.get("apps")
    if not isinstance(apps, list):
        raise AgentError(400, "apps must be a list.", "bad_request")
    if len(apps) > MAX_APPS:
        raise AgentError(413, "The app list is too long.", "too_large")
    # apps the laptop saw for the first time in a new place (a user's first sign-in, the first Store list):
    # they were already there, so they are saved without an "installed" row
    already = data.get("baseline_keys") if isinstance(data.get("baseline_keys"), list) else []
    already = {_short(k, 200).lower() for k in already[:MAX_APPS] if isinstance(k, str)}
    clean: dict[str, dict] = {}
    for a in apps:
        if not isinstance(a, dict):
            continue
        key = _short(a.get("key"), 200).lower()
        name = _short(a.get("name"), 200)
        if not key or not name:
            continue
        scope = _short(a.get("scope"), 20) or "machine"
        clean[key] = {"name": name, "version": _short(a.get("version"), 100),
                      "publisher": _short(a.get("publisher"), 200),
                      "install_date": _short(a.get("install_date"), 20), "scope": scope}
    now = now_utc()
    added, removed, updated = [], [], []
    with db.tx() as c:
        dev = dict(c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone())
        baseline = json.loads(dev["baseline_json"] or "{}")
        first = not baseline.get("apps_done")
        existing = {r["app_key"]: dict(r) for r in c.execute("SELECT * FROM device_apps WHERE device_id=?", (dev["id"],))}
        session = _admin_session_at(c, dev["id"], now)
        for key, a in clean.items():
            old = existing.get(key)
            if old is None:
                quiet = first or key in already
                source = "preinstalled" if quiet else _app_source(a["scope"], session)
                c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, install_date, scope, "
                          "source, first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (dev["id"], key, a["name"], a["version"], a["publisher"], a["install_date"], a["scope"],
                           source, now, now))
                if not quiet:
                    added.append((a, source))
            else:
                if (old["version"] or "") != a["version"] and not first:
                    updated.append((a, old["version"]))
                c.execute("UPDATE device_apps SET name=?, version=?, publisher=?, install_date=?, scope=?, "
                          "last_seen_utc=? WHERE device_id=? AND app_key=?",
                          (a["name"], a["version"], a["publisher"], a["install_date"], a["scope"], now, dev["id"], key))
        for key, old in existing.items():
            if key not in clean:
                c.execute("DELETE FROM device_apps WHERE device_id=? AND app_key=?", (dev["id"], key))
                removed.append(old)
        if first:
            baseline["apps_done"] = True
            c.execute("UPDATE devices SET baseline_json=? WHERE id=?", (json.dumps(baseline), dev["id"]))
        person_id = dev["person_id"]

    if first:
        audit.record(db, "LAPTOP_APPS", f"First list of installed apps: {len(clean)} apps", actor="agent",
                     device_id=dev["id"], person_id=person_id, details={"count": len(clean)})
        return {"ok": True, "count": len(clean), "added": 0, "removed": 0, "updated": 0, "first": True}

    changes = len(added) + len(removed) + len(updated)
    if changes > MAX_APP_EVENTS:
        audit.record(db, "LAPTOP_APPS", f"Many app changes at once: {len(added)} installed, {len(removed)} removed, "
                     f"{len(updated)} updated", severity="warn", actor="agent", device_id=dev["id"],
                     person_id=person_id, details={"installed": [a["name"] for a, _ in added][:300],
                                                   "removed": [o["name"] for o in removed][:300]})
    else:
        for a, source in added:
            details = {"publisher": a["publisher"], "scope": a["scope"], "source": source}
            if source == "admin_time":
                details["admin_time"] = True
            how = {"user": " (for this user only, no admin rights needed)", "msstore": " from the Microsoft Store",
                   "admin_time": " with admin rights"}.get(source, "")
            audit.record(db, "SOFTWARE_INSTALLED", f"Installed {a['name']} {a['version']}".strip() + how,
                         actor="agent", device_id=dev["id"], person_id=person_id, details=details)
        for old in removed:
            audit.record(db, "SOFTWARE_REMOVED", f"Removed {old['name']} {old['version'] or ''}".strip(),
                         actor="agent", device_id=dev["id"], person_id=person_id,
                         details={"publisher": old["publisher"], "scope": old["scope"]})
        for a, was in updated:
            audit.record(db, "SOFTWARE_UPDATED", f"Updated {a['name']} to {a['version']}",
                         actor="agent", device_id=dev["id"], person_id=person_id,
                         details={"from": was, "to": a["version"], "publisher": a["publisher"]})
    return {"ok": True, "count": len(clean), "added": len(added), "removed": len(removed), "updated": len(updated),
            "first": False}


# --------------------------------------------------------------------------- change events
def _severity(type_: str, details: dict, in_admin_time: bool) -> str:
    action = details.get("action")
    if in_admin_time:
        during = adminwatch.severity_in_admin_time(type_, details)
        if during:
            return during
    if type_ in ("ADMIN_TIME_BACKSTOP", "ADMIN_BACKSTOP_REMOVED"):
        return "alert"
    if type_ == "CHANGE_ACCOUNT" and action in ("added", "enabled"):
        return "alert"
    if type_ == "CHANGE_ADMINS" and action == "added":
        return "warn" if in_admin_time and details.get("is_session_user") else "alert"
    if type_ == "CHANGE_DEFENDER" and action == "added":
        return "alert"
    if type_ == "CHANGE_DRIVER" and action == "added":
        return "warn"
    if type_ == "PROGRAM_BLOCKED":
        return "alert"
    if type_ == "ADMIN_TIME_CLEANUP":
        return "info" if details.get("done") else "alert"
    if type_ == "AGENT_PROBLEM":
        return "warn"
    if type_ in ("AGENT_REPAIR_FAILED", "AGENT_UNSTABLE"):
        return "alert"
    return "info"


def agent_events(db: Database, device: dict, data: dict, org: str = "Info Origin") -> dict:
    items = data.get("events")
    if not isinstance(items, list):
        raise AgentError(400, "events must be a list.", "bad_request")
    if len(items) > MAX_EVENTS_PER_CALL:
        raise AgentError(413, f"Send at most {MAX_EVENTS_PER_CALL} events at a time.", "too_large")
    now = parse_utc(now_utc())
    saved = skipped = 0
    known = knownaccts.names_cached(db)     # IT's own local accounts (Settings, Security, Known IT accounts)
    for ev in items:
        if not isinstance(ev, dict):
            skipped += 1
            continue
        uid = _short(ev.get("uid"), 32).lower()
        type_ = _short(ev.get("type"), 40)
        summary = _short(ev.get("summary"), 400)
        details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
        if not UID_RE.match(uid) or type_ not in AGENT_TYPES or not summary or len(json.dumps(details)) > 8000:
            skipped += 1
            continue
        ts = parse_utc(ev.get("ts_utc")) if isinstance(ev.get("ts_utc"), str) and len(ev["ts_utc"]) == 20 else None
        if ts is None or ts > now + timedelta(minutes=5) or ts < now - timedelta(days=30):
            ts = now
        ts_text = ts.strftime(ISO)
        with db.tx() as c:
            if c.execute("SELECT 1 FROM agent_event_ids WHERE device_id=? AND uid=?", (device["id"], uid)).fetchone():
                skipped += 1
                continue
            c.execute("INSERT INTO agent_event_ids(device_id, uid, seen_utc) VALUES(?,?,?)",
                      (device["id"], uid, now_utc()))
            dev = c.execute("SELECT person_id, name FROM devices WHERE id=?", (device["id"],)).fetchone()
            session = _admin_session_at(c, device["id"], ts_text)
            person_name = _person_name(c, dev["person_id"])
        if session:
            details["admin_time"] = True
        details.pop("hidden", None)                 # only the server decides what is hidden (below)
        details.pop("iostore_own", None)
        details.pop("risky", None)
        details.pop("known_it_account", None)
        hidden = hidden_reason(type_, details)
        if hidden:
            details["hidden"] = hidden
        if adminwatch.iostore_own(type_, details):
            details["iostore_own"] = True           # the agent's own second clean-up task
        # IT's own local account (Admin of Intune / LAPS): information, not a red alert; never during admin time
        it_own = "" if session else knownaccts.match(known, type_, details, dev["name"])
        if it_own:
            details["known_it_account"] = it_own
        sev = "info" if hidden or it_own else _severity(type_, details, bool(session))
        if session and adminwatch.risky(type_, details):
            details["risky"] = True
        teams = None
        if sev == "alert":
            context = AGENT_CARE_TEXT.get(type_) or (
                AGENT_CARE_TEXT["RISKY_IN_ADMIN_TIME"] if details.get("risky")
                else ("During admin time." if session else "Outside admin time."))
            teams = _teams(summary, {"name": dev["name"]}, person_name, context, org)
        audit.record(db, type_, summary, severity=sev, actor="agent", device_id=device["id"],
                     person_id=dev["person_id"], details=details, teams=teams, ts=ts_text)
        saved += 1
    return {"ok": True, "saved": saved, "skipped": skipped}


# Changes Windows makes by itself, many times a day. They are kept in the log (and in its chain), marked
# "hidden": the panel leaves them out until someone presses "Show hidden". The laptop checks the program
# (winsys.windows_own_task); the server also checks the place, so a laptop cannot hide anything else.
HIDDEN_RULES = (
    ("CHANGE_TASK", "task", "\\softlanding\\"),
)


def hidden_reason(type_: str, details: dict) -> str:
    own = details.get("windows_own")
    if not isinstance(own, str) or not own.strip():
        return ""
    for t, field, prefix in HIDDEN_RULES:
        if type_ == t and str(details.get(field) or "").lower().startswith(prefix):
            return own.strip()[:120]
    return ""


def clean_old_ids(db: Database, days: int = 60) -> int:
    cutoff = (parse_utc(now_utc()) - timedelta(days=days)).strftime(ISO)
    with db.tx() as c:
        return c.execute("DELETE FROM agent_event_ids WHERE seen_utc < ?", (cutoff,)).rowcount
