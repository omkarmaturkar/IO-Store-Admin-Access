"""The activity log.

Every row stores the hash of the row before it, like links in a chain. If anyone
changes or removes an old row directly in the database file, the chain breaks
and verify() shows exactly where. The database also refuses UPDATE and DELETE
on the log (see the triggers in db.py).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading

from . import alertq, alerts, live, mailer
from .db import Database, now_utc, utc_in

GENESIS = "0" * 64
SEVERITIES = ("info", "warn", "alert")
_chain_lock = threading.Lock()
# events that mean something changed for the laptop (its agent and the IO Store app are told at once, live.py)
DEVICE_NOTIFY = {"REQUEST_SENT", "REQUEST_APPROVED", "REQUEST_DENIED", "REQUEST_CANCELLED", "REQUEST_EXPIRED",
                 "ADMIN_TIME_STARTED", "ADMIN_TIME_ENDED", "ADMIN_TIME_END_ASKED", "ADMIN_TIME_FAILED",
                 "STORE_INSTALLED", "STORE_INSTALL_FAILED", "STORE_UNINSTALL_ASKED", "STORE_UNINSTALLED",
                 "STORE_UNINSTALL_FAILED", "LAPTOP_CHECKED", "ADMIN_TIME_CHANGE_ASKED", "ADMIN_TIME_CHANGED",
                 "ADMIN_TIME_GIVEN", "STORE_UPDATED", "STORE_UPDATE_FAILED", "STORE_OTHER_UPDATE_ASKED",
                 "STORE_OTHER_UPDATED", "STORE_OTHER_UPDATE_FAILED", "STORE_CANCELLED"}
# a red alert that counts (self-test alerts are kept in the log but not counted): use in SQL on the events table
REAL_ALERT = "severity='alert' AND json_extract(details,'$.self_test') IS NULL"   # self_test is only ever true

# Words shown in the panel for each kind of event. Later steps add more.
TYPE_TEXT = {
    "SERVER_STARTED": "Server started",
    "SERVER_STOPPED": "Server stopped",
    "DB_UPDATED": "Database updated",
    "DB_RESTORED": "Database restored from a backup",
    "DB_FRESH": "Fresh start: a new database",
    "IT_SIGNIN": "IT signed in",
    "IT_SIGNIN_FAILED": "IT sign-in failed",
    "IT_LOCKED": "IT account locked",
    "IT_SIGNOUT": "IT signed out",
    "IT_USER_CREATED": "IT account created",
    "IT_PASSWORD_CHANGED": "IT password changed",
    "SETTINGS_CHANGED": "Settings changed",
    "TEAMS_TEST": "Teams test message",
    "MAIL_TEST": "Test email",
    "BACKUP_DONE": "Backup made",
    "BACKUP_FAILED": "Backup failed",
    "LOG_CHECKED": "Activity log checked",
    "LOG_BROKEN": "Activity log damaged",
    "LOG_DOWNLOADED": "Activity log downloaded",
    "SELFTEST": "Self-test run",
    "IT_USER_CHANGED": "IT account changed",
    "ENROLL_CODE_CREATED": "Laptop code made",
    "ENROLL_CODE_REVOKED": "Laptop code removed",
    "PERSON_CHANGED": "Person setting changed",
    "DEMO_DATA": "Demo data made",
    # sent by the agent on the laptops (Step 4 and 5)
    "LAPTOP_REGISTERED": "Laptop registered",
    "LAPTOP_WAITING": "Laptop waits to join",
    "LAPTOP_JOIN_REFUSED": "Laptop refused by IT",
    "LAPTOP_ONLINE": "Laptop online",
    "HEALTH_OK": "Health check",
    "HEALTH_PROBLEM": "Health problem",
    "SOFTWARE_INSTALLED": "App installed",
    "SOFTWARE_REMOVED": "App removed",
    "STORE_INSTALLED": "Installed from the IO Store",
    "STORE_APP_ICON": "IO Store app's icon changed",
    "REQUEST_SENT": "Request sent",
    "REQUEST_APPROVED": "Request approved",
    "REQUEST_DENIED": "Request denied",
    "REQUEST_CANCELLED": "Request cancelled",
    "ADMIN_TIME_STARTED": "Admin time started",
    "ADMIN_TIME_ENDED": "Admin time ended",
    "PROGRAM_OPENED": "Program opened",
    "CHANGE_PATH": "PATH changed",
    "CHANGE_SERVICE": "Service changed",
    "CHANGE_TASK": "Scheduled task changed",
    "CHANGE_STARTUP": "Startup item changed",
    "CHANGE_DRIVER": "Driver changed",
    "CHANGE_ACCOUNT": "Local account changed",
    "CHANGE_ADMINS": "Administrators group changed",
    "CHANGE_DEFENDER": "Defender exclusions changed",
    "SOFTWARE_UPDATED": "App updated",
    "LAPTOP_APPS": "Installed apps listed",
    "LAPTOP_USER": "Laptop user changed",
    "LAPTOP_AUTO_UPDATES": "Automatic updates turned on or off on a laptop",
    "LAPTOP_REMOVED": "Laptop removed",
    "LAPTOP_AGENT_REMOVED": "IO Store removed from a laptop",
    "LAPTOP_AGENT_BACK": "IO Store installed again on a laptop",
    "LAPTOP_REMOVED_IN_ADMIN_TIME": "IO Store removed during admin time",
    "LAPTOP_BROUGHT_BACK": "Laptop brought back",
    "STORE_INSTALL_BY_IT": "App installed by IT",
    "IT_SELF_UPDATE_RELEASED": "IO Store update released",
    "IT_SELF_UPDATE_RING": "IO Store update given to more laptops",
    "IT_SELF_UPDATE_RETRY": "IO Store update tried again",
    "SELF_UPDATE_STARTED": "IO Store updates itself",
    "SELF_UPDATE_FAILED": "IO Store update failed",
    "SELF_UPDATE_DONE": "IO Store updated itself",
    "LAPTOP_NOT_REPORTING": "IO Store not reporting",
    "LAPTOP_REFUSED": "Laptop report refused",
    "AGENT_STARTED": "Agent started",
    "AGENT_PROBLEM": "Agent problem",
    "IT_GRAPH_SETTINGS": "Microsoft Graph connection changed",
    "IT_GRAPH_SYNC": "Intune and Entra ID read",
    "IT_GRAPH_FAILED": "Intune and Entra ID could not be read",
    "IT_STORE_APP_ADDED": "App added to the IO Store",
    "IT_STORE_APP_CHANGED": "IO Store app changed",
    "IT_STORE_FILE_UPLOADED": "Installer uploaded",
    "IT_APP_PICTURE_SET": "App picture set",
    "STORE_UPDATE_WAITING": "Update waits for the app to close",
    "STORE_INSTALL_FAILED": "IO Store install failed",
    "STORE_UNINSTALL_ASKED": "Uninstall asked",
    "ALERT_ACKNOWLEDGED": "Alert acknowledged",
    "ALERT_RESOLVED": "Alert resolved",
    "ALERT_REOPENED": "Alert reopened",
    "STORE_UNINSTALLED": "Uninstalled with the IO Store",
    "STORE_UNINSTALL_FAILED": "IO Store uninstall failed",
    "REQUEST_EXPIRED": "Request expired",
    "ADMIN_TIME_FAILED": "Admin time problem",
    "ADMIN_TIME_END_ASKED": "Admin time end asked",
    "ADMIN_TIME_CHANGE_ASKED": "Admin time change asked",
    "ADMIN_TIME_CHANGED": "Admin time changed",
    "IT_STORE_APP_PUBLISHED": "IO Store app published",
    "IT_STORE_APP_TESTING": "IO Store app back to testing",
    "STORE_APP_PAUSED": "IO Store app taken out by itself",
    "STORE_APP_ID_FIXED": "winget ID corrected",
    "STORE_WINGET_CHECKED": "winget ID checked",
    "STORE_UPDATED": "IO Store app updated",
    "STORE_UPDATE_FAILED": "IO Store update failed",
    "STORE_UPDATE_STOPPED": "IO Store update stopped",
    "STORE_UPDATE_RELEASED": "IO Store update given to everyone",
    "IT_UPDATES_CHECK": "Update check asked",
    "STORE_OTHER_UPDATE_ASKED": "App update asked",
    "STORE_OTHER_UPDATED": "App updated",
    "STORE_OTHER_UPDATE_FAILED": "App update failed",
    "STORE_CANCELLED": "Install or update cancelled",
    "STORE_OTHER_UPDATE_STOPPED": "App update stopped",
    "STORE_OTHER_UPDATE_RELEASED": "App update given to everyone",
    "STORE_OTHER_HOLD": "App held at its version",
    "IT_TEST_LAPTOP": "Test laptop changed",
    "PROGRAM_BLOCKED": "Program stopped",
    "LAPTOP_CHECKED": "Laptop check",
    "ADMIN_TIME_CLEANUP": "Administrators clean-up",
    "ADMIN_TIME_GIVEN": "Admin time given by IT",
    "ADMIN_TIME_END_ALL": "All admin time ended",
    "ADMIN_TIME_SILENT": "Laptop silent during admin time",
    "IT_PASSWORD_SIGNIN": "Password sign-in",
    "OFFSITE_COPY_DONE": "Copy off the VM made",
    "OFFSITE_COPY_FAILED": "Copy off the VM failed",
    "OFFSITE_INSTALLERS_FETCHED": "Installer files taken back",
    "RECOVERY_KEY_MADE": "Recovery key made",
    "LOG_ARCHIVED": "Activity log archived",
    "SUMMARY_SENT": "Weekly summary sent",
    "GOLIVE_CHECKED": "Go-live check confirmed",
    "GOLIVE_UNCHECKED": "Go-live check taken back",
    "LICENCES_OVER": "More installs than licences",
    "LICENCES_OK": "Licences enough again",
    "SELF_FIX": "Fixed by the person",
    "ADMIN_TIME_OVERDUE": "Admin time end not confirmed",
    "ADMIN_TIME_REVIEW": "Left by admin time",
    "ADMIN_TIME_BACKSTOP": "Ended by the second clean-up",
    "ADMIN_BACKSTOP_REMOVED": "Second clean-up removed",
    "ADMIN_PROGRAMS_CLOSED": "Admin programs closed at the end",
    "SELF_APPROVAL_BLOCKED": "Own request: refused",
    "SELF_APPROVED_TESTING": "Own request approved (testing)",
    "SELF_APPROVAL_TESTING": "Approving own requests (testing) changed",
    "STORE_DETECT_FOUND": "How Windows lists an app: found",
    # the agent and the server looking after themselves
    "AGENT_REPAIRED": "Agent repaired itself",
    "AGENT_REPAIR_FAILED": "Agent could not repair itself",
    "AGENT_UNSTABLE": "Agent keeps needing repairs",
    "AGENT_STABLE": "Agent stable again",
    "SERVER_PROBLEM": "Server problem",
    "SERVER_OK": "Server problem solved",
    "SERVER_REPAIRED": "Server repaired itself",
}

# Groups used by the filters on a person's page (by the start of the event type).
CATEGORIES = {
    "apps": ("SOFTWARE_", "STORE_"),
    "admin": ("ADMIN_TIME_", "ADMIN_BACKSTOP_", "REQUEST_"),
    "changes": ("CHANGE_",),
    "programs": ("PROGRAM_",),
    "laptop": ("LAPTOP_", "HEALTH_", "AGENT_", "SELF_FIX"),
    "it": ("IT_", "SETTINGS_", "ENROLL_", "PERSON_", "TEAMS_", "MAIL_", "LOG_", "ALERT_", "SERVER_", "OFFSITE_",
           "RECOVERY_", "SUMMARY_", "GOLIVE_", "LICENCES_"),
}


def category_of(type_: str) -> str:
    for name, prefixes in CATEGORIES.items():
        if type_.startswith(prefixes):
            return name
    return "other"


def _canonical(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(prev_hash: str, seq: int, ts: str, type_: str, severity: str, actor: str,
                 device_id, person_id, summary: str, details: str) -> str:
    payload = _canonical({
        "prev": prev_hash, "seq": seq, "ts": ts, "type": type_, "severity": severity, "actor": actor,
        "device_id": device_id, "person_id": person_id, "summary": summary, "details": details,
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def page_for(type_: str, severity: str, device_id, details: dict, kind: str) -> str | None:
    """rc.51: the panel page a Teams message or an email opens: the request itself, the laptop's alerts, the laptop."""
    d = details if isinstance(details, dict) else {}
    if kind == "request":
        rid = d.get("request_id")
        return f"#/approvals?r={int(rid)}" if isinstance(rid, int) else "#/approvals"
    if device_id:
        return f"#/alerts?device={int(device_id)}" if severity == "alert" else f"#/device/{int(device_id)}"
    return None


def record(db: Database, type_: str, summary: str, *, severity: str = "info", actor: str = "system",
           device_id: int | None = None, person_id: int | None = None, details: dict | None = None,
           teams: dict | None = None, ts: str | None = None) -> int:
    """Add one event to the log and return its number.

    teams: when given ({"title":..., "text":..., "facts": [...], "link":...}) a Teams
    message is saved in the same transaction, so the event and its alert are never split; and an email when
    email alerts are on for its kind ("kind": "alert", the default, or "request"). "to_teams": False saves
    only the email (a request when Teams is not told about requests).
    """
    if severity not in SEVERITIES:
        raise ValueError("severity must be info, warn or alert")
    details = dict(details or {})
    details.pop("self_test", None)          # only the server marks self-tests (below), never the caller
    summary = (summary or "")[:500]
    actor = (actor or "system")[:200]
    with _chain_lock, db.tx() as c:
        last = c.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (last["seq"] + 1) if last else 1
        prev = last["hash"] if last else GENESIS
        ts = ts or now_utc()
        if severity == "alert" and device_id is not None and _in_selftest(c, device_id, ts):
            details["self_test"] = True     # an expected result of a self-test: shown, not counted, not sent
            teams = None
        details_text = _canonical(details)
        h = compute_hash(prev, seq, ts, type_, severity, actor, device_id, person_id, summary, details_text)
        c.execute(
            "INSERT INTO events(seq, ts_utc, type, severity, actor, device_id, person_id, summary, details, "
            "prev_hash, hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (seq, ts, type_, severity, actor, device_id, person_id, summary, details_text, prev, h),
        )
        alertq.on_event(c, seq, ts, type_, severity, summary, device_id, person_id, details)   # the alert queue
        to_teams = to_mail = False
        if teams:
            teams = dict(teams)
            teams.setdefault("link", page_for(type_, severity, device_id, details, teams.get("kind") or "alert"))
            title = teams.get("title") or summary
            if teams.get("to_teams", True):
                payload = alerts.build_message(
                    title, teams.get("text", ""), teams.get("facts"),
                    severity=severity, link=teams.get("link"), org=teams.get("org", "Info Origin"),
                )
                alerts.enqueue(c, title, payload, event_seq=seq)
                to_teams = True
            kind = teams.get("kind") or "alert"
            if mailer.wanted(c, kind):
                mailer.enqueue(c, mailer.build(kind, title, teams.get("text", ""), teams.get("facts"), severity,
                                               teams.get("link"), teams.get("org", "Info Origin")), event_seq=seq)
                to_mail = True
        hidden = bool(details.get("hidden"))
        tell = [device_id] if device_id is not None and type_ in DEVICE_NOTIFY else []
        if type_ == "PERSON_CHANGED" and person_id is not None and device_id is None:
            tell = [r[0] for r in c.execute("SELECT id FROM devices WHERE person_id=? AND status='active'", (person_id,))]
    # after the commit: the panel, the laptop and the Teams sender hear about it at once (a hidden event
    # changes nothing the panel shows, so the panel is not woken for it)
    if not hidden:
        live.LIVE.event_recorded()
    if tell:
        live.LIVE.device(*tell)
    if to_teams:
        alerts.wake()
    if to_mail:
        mailer.wake()
    return seq


def _in_selftest(c, device_id: int, ts: str) -> bool:
    return c.execute("SELECT 1 FROM selftests WHERE device_id=? AND started_utc<=? AND ?<=COALESCE(ended_utc, until_utc) "
                     "LIMIT 1", (device_id, ts, ts)).fetchone() is not None


def selftest_begin(db: Database, device_id: int, name: str, minutes: int = 20) -> int:
    """Start a self-test on a laptop. Until selftest_end (or `minutes` at most), its red alerts are marked
    "self-test": they stay in the log, but are not counted as alerts and are not sent to Teams.
    Only the self-test scripts call this (they run on the server with the database); no web page can."""
    with db.tx() as c:
        tid = int(c.execute("INSERT INTO selftests(device_id, name, started_utc, until_utc) VALUES(?,?,?,?)",
                            (device_id, name[:100], now_utc(), utc_in(minutes=max(1, min(minutes, 60))))).lastrowid)
        dev = c.execute("SELECT name FROM devices WHERE id=?", (device_id,)).fetchone()
    record(db, "SELFTEST", f"{name} started on {dev['name'] if dev else 'a laptop'}. Its red alerts until the test "
           "ends are marked self-test and not sent to Teams.", actor="self-test", device_id=device_id,
           details={"selftest_id": tid})
    return tid


def selftest_end(db: Database, tid: int, grace_seconds: int = 120) -> None:
    """End a self-test. Alerts found up to `grace_seconds` later are still its own (the laptop finds and sends
    changes up to a minute after they happen)."""
    with db.tx() as c:
        c.execute("UPDATE selftests SET ended_utc=MIN(until_utc, ?) WHERE id=? AND ended_utc IS NULL",
                  (utc_in(minutes=max(0, grace_seconds) / 60), tid))


SEAL_HEX = 16      # the hash characters a seal shows (64 bits: enough to prove a row was not rewritten)
SEAL_RE = re.compile(r"(?:row\s*)?#?(\d{1,12})\D{1,12}?([0-9a-fA-F]{12,64})")


def seal(db: Database) -> dict | None:
    """The newest row's number and the start of its hash (rc.47): a 'seal' of the whole log up to it. It goes off
    the VM in the weekly summary email and in the encrypted copy to SharePoint, so a seal kept there proves later
    that the rows up to it were not rewritten, even by someone in full control of the VM (check_seal)."""
    with db.conn() as c:
        row = c.execute("SELECT seq, ts_utc, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    if row is None:
        return None
    short = str(row["hash"])[:SEAL_HEX]
    return {"seq": int(row["seq"]), "ts_utc": row["ts_utc"], "hash": short, "text": f"row {row['seq']} {short}"}


def check_seal(db: Database, text: str) -> dict:
    """Is a seal from earlier (copied from an email) still true for the log as it is now?"""
    m = SEAL_RE.search(str(text or ""))
    if not m:
        return {"ok": False, "problem": "This does not look like a seal (for example: row 12345 4f3a9b21c0d7e8f6)."}
    seq, want = int(m.group(1)), m.group(2).lower()
    with db.conn() as c:
        row = c.execute("SELECT hash, ts_utc FROM events WHERE seq=?", (seq,)).fetchone()
        first = c.execute("SELECT MIN(seq) FROM events").fetchone()[0]
    if row is None:
        if first is not None and seq < int(first):
            return {"ok": None, "seq": seq, "problem": f"Row {seq} is older than the rows the log keeps (the oldest "
                    f"kept is {first}, see Settings, Backups, Keep the activity log). It can be checked in a backup."}
        return {"ok": False, "seq": seq, "problem": f"Row {seq} is not in the activity log."}
    if not str(row["hash"]).lower().startswith(want):
        return {"ok": False, "seq": seq, "problem": f"Row {seq} was rewritten: its seal does not match any more."}
    whole = verify(db)
    if not whole["ok"]:
        return {"ok": False, "seq": seq, "problem": "The seal matches, but the chain is broken: " + str(whole["problem"])}
    return {"ok": True, "seq": seq, "ts_utc": row["ts_utc"], "checked": whole["checked"]}


def verify(db: Database) -> dict:
    """Walk the whole chain. ok=False and first_bad_seq tell where it breaks."""
    checked = 0
    prev = GENESIS
    expected_seq = 1
    # rows archived by retention.py: the chain goes on from the hash of the last archived row
    try:
        anchor = json.loads(db.get_setting("log_anchor") or "{}")
    except ValueError:
        anchor = {}
    with db.conn() as c:
        first = c.execute("SELECT seq, prev_hash FROM events ORDER BY seq LIMIT 1").fetchone()
        if first is not None and first["seq"] != 1 and isinstance(anchor, dict) \
                and anchor.get("first_seq") == first["seq"] and isinstance(anchor.get("prev_hash"), str):
            prev, expected_seq = anchor["prev_hash"], first["seq"]
        for row in c.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != expected_seq:
                return {"ok": False, "checked": checked, "first_bad_seq": expected_seq,
                        "problem": f"event {expected_seq} is missing"}
            if row["prev_hash"] != prev:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"],
                        "problem": f"event {row['seq']} does not follow the one before it"}
            h = compute_hash(row["prev_hash"], row["seq"], row["ts_utc"], row["type"], row["severity"],
                             row["actor"], row["device_id"], row["person_id"], row["summary"], row["details"])
            if h != row["hash"]:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"],
                        "problem": f"event {row['seq']} was changed"}
            prev = row["hash"]
            expected_seq += 1
            checked += 1
    return {"ok": True, "checked": checked, "first_bad_seq": None, "problem": None, "last_hash": prev}


def event_public(row) -> dict:
    try:
        details = json.loads(row["details"])
    except Exception:
        details = {}
    return {
        "seq": row["seq"], "ts_utc": row["ts_utc"], "type": row["type"],
        "type_text": TYPE_TEXT.get(row["type"], row["type"].replace("_", " ").capitalize()),
        "severity": row["severity"], "actor": row["actor"], "device_id": row["device_id"],
        "person_id": row["person_id"], "summary": row["summary"], "details": details,
        "hidden": details.get("hidden") or None,
        "category": category_of(row["type"]),
        "person_name": row["person_name"] if "person_name" in row.keys() else None,
        "device_name": row["device_name"] if "device_name" in row.keys() else None,
    }


HIDDEN_SQL = "json_extract(e.details,'$.hidden') IS NOT NULL"     # see agentapi.HIDDEN_RULES


# IT accounts' own sign-ins and account changes: only IT owners see them (rc.44: IT activity)
IT_SIGNIN_TYPES = ("IT_SIGNIN", "IT_SIGNIN_FAILED", "IT_LOCKED", "IT_SIGNOUT", "IT_PASSWORD_SIGNIN")
IT_PRIVATE_TYPES = IT_SIGNIN_TYPES + ("IT_USER_CREATED", "IT_USER_CHANGED", "IT_PASSWORD_CHANGED")


def _like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _event_filters(before_seq=None, type_=None, device_id=None, person_id=None, category=None,
                   q=None, since=None, until=None, laptops_only=False, hidden=False,
                   after_seq=None, it_actors=None, it_who=None, it_kind=None,
                   private_it=False) -> tuple[list[str], list]:
    """it_actors: only what IT accounts did (the actor ends with "(<username>)" of one of them), their refused
    sign-ins and commands on the server; it_who: one IT account only; it_kind: "signins" or "changes";
    private_it: leave out IT accounts' own sign-ins and account changes (for an IT viewer or approver)."""
    where, args = [], []
    if not hidden:
        where.append("NOT (" + HIDDEN_SQL + ")")
    if private_it:
        where.append("e.type NOT IN (" + ",".join("?" for _ in IT_PRIVATE_TYPES) + ")")
        args.extend(IT_PRIVATE_TYPES)
    if it_actors is not None:
        names = [it_who] if it_who else list(it_actors)
        parts = ["e.actor LIKE ? ESCAPE '\\'" for _ in names]
        args.extend("% (" + _like(n) + ")" for n in names)
        if it_who:
            parts.append("(e.type IN ('IT_SIGNIN_FAILED','IT_LOCKED') AND e.summary LIKE ? ESCAPE '\\')")
            args.append("%'" + _like(it_who) + "'%")
        else:
            parts.append("e.type IN ('IT_SIGNIN_FAILED','IT_LOCKED')")
            parts.append("e.actor LIKE 'command line%'")
        where.append("(" + " OR ".join(parts) + ")")
    if it_kind in ("signins", "changes"):
        where.append("e.type " + ("IN" if it_kind == "signins" else "NOT IN") + " (" +
                     ",".join("?" for _ in IT_SIGNIN_TYPES) + ")")
        args.extend(IT_SIGNIN_TYPES)
    if laptops_only:
        where.append("(e.device_id IS NOT NULL OR e.person_id IS NOT NULL)")
    if category == "alerts":
        where.append("e.severity = 'alert'")      # self-test alerts are listed too, with their tag
    elif category == "warnings":
        where.append("e.severity IN ('warn','alert')")
    elif category in CATEGORIES:
        where.append("(" + " OR ".join("e.type LIKE ?" for _ in CATEGORIES[category]) + ")")
        args.extend(p + "%" for p in CATEGORIES[category])
    if before_seq:
        where.append("e.seq < ?")
        args.append(int(before_seq))
    if after_seq:
        where.append("e.seq > ?")
        args.append(int(after_seq))
    if type_:
        where.append("e.type = ?")
        args.append(type_)
    if device_id:
        where.append("e.device_id = ?")
        args.append(int(device_id))
    if person_id:
        where.append("e.person_id = ?")
        args.append(int(person_id))
    if since:
        where.append("e.ts_utc >= ?")
        args.append(since)
    if until:
        where.append("e.ts_utc < ?")
        args.append(until)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(e.summary LIKE ? ESCAPE '\\' OR e.actor LIKE ? ESCAPE '\\' OR p.display_name LIKE ? ESCAPE '\\' "
                     "OR d.name LIKE ? ESCAPE '\\')")
        args.extend([like, like, like, like])
    return where, args


_EVENT_SQL = ("SELECT e.*, p.display_name AS person_name, d.name AS device_name FROM events e "
              "LEFT JOIN people p ON p.id = e.person_id LEFT JOIN devices d ON d.id = e.device_id")


def list_events(db: Database, limit: int = 100, before_seq: int | None = None, type_: str | None = None,
                device_id: int | None = None, person_id: int | None = None,
                category: str | None = None, q: str | None = None, since: str | None = None,
                until: str | None = None, laptops_only: bool = False, hidden: bool = False,
                after_seq: int | None = None, it_actors=None, it_who: str | None = None, it_kind: str | None = None,
                private_it: bool = False) -> list[dict]:
    """Newest first. Hidden events (Windows' own changes) only with hidden=True. after_seq: the page just newer
    than that event (the "Newer" button of a paged list), still newest first. it_*, private_it: _event_filters."""
    limit = max(1, min(int(limit), 500))
    where, args = _event_filters(before_seq, type_, device_id, person_id, category, q, since, until, laptops_only,
                                 hidden, after_seq, it_actors, it_who, it_kind, private_it)
    order = "ASC" if after_seq and not before_seq else "DESC"
    sql = _EVENT_SQL + (" WHERE " + " AND ".join(where) if where else "") + f" ORDER BY e.seq {order} LIMIT ?"
    args.append(limit)
    with db.conn() as c:
        rows = [event_public(r) for r in c.execute(sql, args)]
    return rows[::-1] if order == "ASC" else rows


def count_events(db: Database, **filters) -> int:
    """How many events the filters give (without paging)."""
    filters = {k: v for k, v in filters.items() if k not in ("before_seq", "after_seq")}
    where, args = _event_filters(**filters)
    sql = ("SELECT COUNT(*) FROM events e LEFT JOIN people p ON p.id = e.person_id LEFT JOIN devices d "
           "ON d.id = e.device_id" + (" WHERE " + " AND ".join(where) if where else ""))
    with db.conn() as c:
        return int(c.execute(sql, args).fetchone()[0])


def count_hidden(db: Database, **filters) -> int:
    """How many hidden events the same filters would add (for the panel's "Show hidden" button)."""
    filters = {k: v for k, v in filters.items() if k not in ("before_seq", "after_seq", "hidden")}
    where, args = _event_filters(hidden=True, **filters)
    where.append(HIDDEN_SQL)
    sql = ("SELECT COUNT(*) FROM events e LEFT JOIN people p ON p.id = e.person_id LEFT JOIN devices d "
           "ON d.id = e.device_id WHERE " + " AND ".join(where))
    with db.conn() as c:
        return int(c.execute(sql, args).fetchone()[0])


def iter_events(db: Database, max_rows: int = 50000, **filters):
    """Rows for a CSV download, oldest first (same filters as list_events)."""
    where, args = _event_filters(**filters)
    sql = _EVENT_SQL + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY e.seq DESC LIMIT ?"
    args.append(max_rows)
    with db.conn() as c:
        rows = [dict(r) for r in c.execute(sql, args)]
    rows.reverse()
    return rows
