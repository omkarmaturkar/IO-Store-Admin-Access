"""The alert queue: what needs IT's attention, one row per problem per laptop.

The activity log keeps every event (signed, never changed). On top of it, each red alert opens a row here, for
example "Defender is off" on LAPTOP-1. When the same problem comes again while the row is still open, the row
counts it (Times) instead of adding another row, so a busy laptop does not flood the list.

A row is   open          new, nobody has looked at it
           acknowledged  someone in IT is on it (who and when are kept)
           resolved      by IT (with an optional note), by itself (Defender on again, the extra account removed
                         from Administrators ...), or "old" (from before the queue existed, older than 30 days)

A problem that comes back after it was resolved opens a new row. Self-test alerts never open a row.
IT's acknowledge, resolve and reopen are in the activity log too (ALERT_ACKNOWLEDGED, ALERT_RESOLVED, ALERT_REOPENED).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

from .db import ISO, Database, now_utc, parse_utc

STATUSES = ("open", "acknowledged", "resolved")
VIEWS = ("active", "open", "acknowledged", "resolved", "all")      # active = open + acknowledged
OLD_DAYS = 30
MAX_BULK = 200

HEALTH_NAMES = {"defender": "Defender", "bitlocker": "BitLocker", "firewall": "Firewall"}
KIND_TEXT = {
    "health": "Laptop protection off",
    "account": "Local account",
    "admins": "Added to Administrators",
    "exclusion": "Defender exclusion",
    "blocked": "Program stopped",
    "cleanup": "Admin time clean-up",
    "admin_end": "Admin time not ended",
    "review": "Left by admin time",
    "signin": "Password sign-in",
    "persist": "Set up during admin time",
    "log": "Activity log",
    "backup": "Backup",
    "agent": "Agent on the laptop",
    "server": "Server",
    "store": "IO Store app",
    "other": "Other",
}


def _low(x) -> str:
    return str(x or "").strip().lower()[:200]


def keys_for(type_: str, summary: str, details: dict) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    """What an event means for the queue.

    Returns (opens, resolves): opens = [(key, kind, title)] for a red alert; resolves = [(key, why)] for an event
    that ends a problem (only used when it is not an alert itself)."""
    d = details if isinstance(details, dict) else {}
    act = d.get("action")
    # the laptop left the list (rc.50): every open alert of that laptop is closed ("*" = all of its keys)
    if type_ == "LAPTOP_AGENT_REMOVED":
        return [], [("*", "IO Store was removed from the laptop")]
    if type_ == "LAPTOP_REMOVED":
        return [], [("*", "The laptop was removed in the admin panel")]
    if type_ == "LAPTOP_REMOVED_IN_ADMIN_TIME":
        return [("admin_end:removed", "admin_end", summary)], []
    # rc.51: IO Store silent while Intune sees the laptop; closes when the laptop reports again
    if type_ == "LAPTOP_NOT_REPORTING":
        return [("agent:silent", "agent", summary)], []
    if type_ == "SELF_UPDATE_FAILED":                     # rc.51: after the last try only (the others are warnings)
        return [("agent:update", "agent", summary)], []
    if type_ in ("SELF_UPDATE_DONE", "IT_SELF_UPDATE_RETRY"):
        return [], [("agent:update", "IO Store is up to date again" if type_ == "SELF_UPDATE_DONE"
                     else "IT asked the laptop to try again")]
    if type_ in ("LAPTOP_ONLINE", "LAPTOP_AGENT_BACK", "LAPTOP_BROUGHT_BACK"):
        return [], [("agent:silent", "The laptop reports again")]
    if type_ == "HEALTH_PROBLEM":
        return [(f"health:{_low(f)}", "health", f"{HEALTH_NAMES.get(_low(f), str(f))} is off")
                for f in (d.get("off") or []) if _low(f)] or [("health:?", "health", summary)], []
    if type_ == "HEALTH_OK":
        return [], [(f"health:{_low(f)}", f"{HEALTH_NAMES.get(_low(f), str(f))} is on again") for f in (d.get("on") or [])]
    if type_ == "CHANGE_ACCOUNT" and d.get("account"):
        key = f"account:{_low(d['account'])}"
        if act in ("added", "enabled"):
            verb = "created" if act == "added" else "turned on"
            return [(key, "account", f"Local account {d['account']} {verb}")], []
        if act in ("removed", "disabled"):
            return [], [(key, f"The account was {'removed' if act == 'removed' else 'turned off'}")]
    if type_ == "CHANGE_ADMINS" and (d.get("sid") or d.get("member")):
        key = f"admins:{_low(d.get('sid') or d.get('member'))}"
        if act == "added":
            return [(key, "admins", f"{d.get('member') or d.get('sid')} added to Administrators")], []
        if act == "removed":
            return [], [(key, "Removed from Administrators again")]
    if type_ == "CHANGE_DEFENDER" and d.get("value"):
        key = f"exclusion:{_low(d.get('kind'))}:{_low(d['value'])}"
        if act == "added":
            return [(key, "exclusion", f"Defender exclusion added: {d['value']}")], []
        if act == "removed":
            return [], [(key, "The exclusion was removed")]
    if type_ == "PROGRAM_BLOCKED":
        name = d.get("name") or summary
        return [(f"blocked:{_low(name)}", "blocked", summary)], []
    if type_ == "ADMIN_TIME_CLEANUP":
        if d.get("done"):
            return [], [("cleanup", "The clean-up finished later")]
        return [("cleanup", "cleanup", "Admin time clean-up failed")], []
    if type_ == "ADMIN_TIME_FAILED":
        return [("admin_end", "admin_end", "Admin time could not be ended")], []
    if type_ in ("ADMIN_TIME_SILENT", "ADMIN_TIME_OVERDUE"):
        return [("admin_end", "admin_end", summary)], []
    if type_ == "ADMIN_TIME_BACKSTOP":
        return [("backstop", "admin_end", "Admin time ended by the second clean-up (the agent was not running)")], []
    if type_ == "ADMIN_BACKSTOP_REMOVED":
        return [("backstop_removed", "admin_end", "The second clean-up of admin time was removed")], []
    if type_ == "ADMIN_TIME_REVIEW" and d.get("session_id"):
        return [(f"review:{d['session_id']}", "review", summary)], []
    if type_ in ("CHANGE_SERVICE", "CHANGE_TASK", "CHANGE_DRIVER", "CHANGE_STARTUP") and d.get("admin_time"):
        name = d.get("name") or d.get("task") or d.get("where") or summary
        return [(f"persist:{_low(type_)}:{_low(name)}", "persist", summary)], []
    if type_ == "ADMIN_TIME_ENDED":
        return [], [("admin_end", "Admin time ended later")]
    if type_ == "LOG_BROKEN":
        return [("log", "log", "Activity log damaged")], []
    if type_ == "BACKUP_FAILED":
        return [("backup", "backup", "Backup failed")], []
    if type_ == "BACKUP_DONE":
        return [], [("backup", "A later backup worked")]
    if type_ == "OFFSITE_COPY_FAILED":
        return [("offsite", "backup", "The copy off the VM failed")], []
    if type_ == "OFFSITE_COPY_DONE":
        return [], [("offsite", "A later copy reached SharePoint")]
    if type_ == "IT_PASSWORD_SIGNIN":
        return [(f"signin:{_low(d.get('username'))}", "signin", summary)], []
    if type_ == "LICENCES_OVER" and isinstance(d.get("app_id"), int):
        return [(f"licences:{d['app_id']}", "store", summary)], []
    if type_ == "LICENCES_OK" and isinstance(d.get("app_id"), int):
        return [], [(f"licences:{d['app_id']}", "Enough licences again")]
    if type_ == "AGENT_REPAIR_FAILED":
        return [("agent:repair", "agent", summary)], []
    if type_ == "AGENT_UNSTABLE":
        return [("agent:unstable", "agent", summary)], []
    if type_ == "AGENT_STABLE":
        return [], [("agent:repair", "The agent has worked without problems for a day"),
                    ("agent:unstable", "The agent has worked without problems for a day")]
    if type_ == "STORE_APP_PAUSED" and isinstance(d.get("app_id"), int):
        return [(f"store:{d['app_id']}", "store", summary)], []
    if type_ == "STORE_UPDATE_STOPPED" and isinstance(d.get("app_id"), int):
        return [(f"update:{d['app_id']}", "store", summary)], []
    if type_ == "STORE_UPDATE_RELEASED" and isinstance(d.get("app_id"), int):
        return [], [(f"update:{d['app_id']}", "IT gave the update to everyone")]
    if type_ == "IT_STORE_APP_PUBLISHED" and isinstance(d.get("app_id"), int):
        return [], [(f"store:{d['app_id']}", "IT published the app again")]
    if type_ == "SERVER_PROBLEM" and d.get("check"):
        return [(f"server:{_low(d['check'])}", "server", summary)], []
    if type_ == "SERVER_OK" and d.get("check"):
        return [], [(f"server:{_low(d['check'])}", summary)]
    return [(f"other:{_low(type_)}", "other", summary)], []


def on_event(c: sqlite3.Connection, seq: int, ts: str, type_: str, severity: str, summary: str, device_id, person_id,
             details: dict) -> None:
    """Called by audit.record inside the same transaction as the event (so the queue and the log never differ)."""
    opens, resolves = keys_for(type_, summary, details)
    if severity == "alert":
        if details.get("self_test"):
            return
        for key, kind, title in opens:
            row = c.execute("SELECT id FROM alerts WHERE akey=? AND device_id IS ? AND status!='resolved' "
                            "ORDER BY id DESC LIMIT 1", (key, device_id)).fetchone()
            if row:
                aid = row["id"]
                c.execute("UPDATE alerts SET last_seq=?, last_utc=?, count=count+1, person_id=COALESCE(?, person_id) "
                          "WHERE id=?", (seq, ts, person_id, aid))
            else:
                aid = c.execute("INSERT INTO alerts(akey, kind, device_id, person_id, title, status, first_seq, last_seq, "
                                "first_utc, last_utc) VALUES(?,?,?,?,?, 'open', ?,?,?,?)",
                                (key, kind, device_id, person_id, title[:300], seq, seq, ts, ts)).lastrowid
            c.execute("INSERT OR IGNORE INTO alert_events(alert_id, seq) VALUES(?,?)", (aid, seq))
        return
    for key, why in resolves:
        if key == "*":
            if device_id is None:
                continue
            rows = c.execute("SELECT id FROM alerts WHERE device_id=? AND status!='resolved'", (device_id,)).fetchall()
        else:
            rows = c.execute("SELECT id FROM alerts WHERE akey=? AND device_id IS ? AND status!='resolved'",
                             (key, device_id)).fetchall()
        for row in rows:
            c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_by='automatic', resolved_how='auto', "
                      "note=? WHERE id=?", (ts, why[:300], row["id"]))
            c.execute("INSERT OR IGNORE INTO alert_events(alert_id, seq) VALUES(?,?)", (row["id"], seq))


# rc.51: alerts about one moment (a program stopped, a password sign-in, anything else) close by themselves after this
# many days with nothing new; they stay in the activity log
QUIET_DAYS = 7
QUIET_PREFIXES = ("blocked:", "signin:", "other:")


def close_quiet(db: Database) -> int:
    """Closes open or acknowledged alerts of QUIET_PREFIXES with nothing new for QUIET_DAYS. Returns how many."""
    cutoff = (parse_utc(now_utc()) - timedelta(days=QUIET_DAYS)).strftime(ISO)
    now = now_utc()
    with db.tx() as c:
        rows = [r["id"] for r in c.execute("SELECT id, akey FROM alerts WHERE status!='resolved' AND last_utc < ?",
                                           (cutoff,)).fetchall()
                if any(str(r["akey"]).startswith(p) for p in QUIET_PREFIXES)]
        for aid in rows:
            c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_by='automatic', resolved_how='auto', "
                      "note=? WHERE id=?", (now, f"Closed by itself: nothing new for {QUIET_DAYS} days", aid))
    return len(rows)


def fill(db: Database) -> int:
    """Once, after the update that made the queue: put the alerts already in the log into it. Alerts older than
    30 days that nothing resolved are closed as "old" (still in the log). Returns how many rows were made."""
    with db.tx() as c:
        flag = c.execute("SELECT value FROM meta WHERE key='alerts_filled'").fetchone()
        if not flag or flag["value"] != "0":
            return 0
        for r in c.execute("SELECT seq, ts_utc, type, severity, summary, device_id, person_id, details FROM events "
                           "ORDER BY seq").fetchall():
            try:
                details = json.loads(r["details"] or "{}")
            except ValueError:
                details = {}
            on_event(c, r["seq"], r["ts_utc"], r["type"], r["severity"], r["summary"], r["device_id"], r["person_id"],
                     details if isinstance(details, dict) else {})
        cutoff = (parse_utc(now_utc()) - timedelta(days=OLD_DAYS)).strftime(ISO)
        c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_by='automatic', resolved_how='old', "
                  "note='Older than 30 days when the alert list started' WHERE status!='resolved' AND last_utc < ?",
                  (now_utc(), cutoff))
        made = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        c.execute("UPDATE meta SET value='1' WHERE key='alerts_filled'")
    return made


# --------------------------------------------------------------------------- reading
_ROW_SQL = ("SELECT a.*, d.name AS device_name, p.display_name AS person_name FROM alerts a "
            "LEFT JOIN devices d ON d.id = a.device_id LEFT JOIN people p ON p.id = a.person_id")


def _public(r) -> dict:
    return {"id": r["id"], "kind": r["kind"], "kind_text": KIND_TEXT.get(r["kind"], "Other"), "title": r["title"],
            "status": r["status"], "count": r["count"], "first_utc": r["first_utc"], "last_utc": r["last_utc"],
            "device_id": r["device_id"], "device_name": r["device_name"], "person_id": r["person_id"],
            "person_name": r["person_name"], "ack_by": r["ack_by"], "ack_utc": r["ack_utc"],
            "resolved_by": r["resolved_by"], "resolved_utc": r["resolved_utc"], "resolved_how": r["resolved_how"],
            "note": r["note"]}


def _where(view: str, kind: str | None, q: str | None, device_id=None, person_id=None) -> tuple[list[str], list]:
    where, args = [], []
    if view == "active":
        where.append("a.status IN ('open','acknowledged')")
    elif view in STATUSES:
        where.append("a.status = ?")
        args.append(view)
    if kind and kind in KIND_TEXT:
        where.append("a.kind = ?")
        args.append(kind)
    if device_id:
        where.append("a.device_id = ?")
        args.append(int(device_id))
    if person_id:
        where.append("a.person_id = ?")
        args.append(int(person_id))
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(a.title LIKE ? ESCAPE '\\' OR d.name LIKE ? ESCAPE '\\' OR p.display_name LIKE ? ESCAPE '\\')")
        args.extend([like, like, like])
    return where, args


def list_alerts(db: Database, view: str = "active", kind: str | None = None, q: str | None = None, page: int = 1,
                per_page: int = 50, device_id=None, person_id=None) -> dict:
    """One page of the queue: open ones first (newest problem first), then acknowledged, then resolved."""
    view = view if view in VIEWS else "active"
    page = max(1, int(page))
    per_page = max(10, min(int(per_page), 200))
    where, args = _where(view, kind, q, device_id, person_id)
    sql_where = (" WHERE " + " AND ".join(where)) if where else ""
    week = (parse_utc(now_utc()) - timedelta(days=7)).strftime(ISO)
    with db.conn() as c:
        total = c.execute("SELECT COUNT(*) FROM alerts a LEFT JOIN devices d ON d.id=a.device_id "
                          "LEFT JOIN people p ON p.id=a.person_id" + sql_where, args).fetchone()[0]
        rows = c.execute(_ROW_SQL + sql_where + " ORDER BY CASE a.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 "
                         "ELSE 2 END, a.last_utc DESC, a.id DESC LIMIT ? OFFSET ?",
                         args + [per_page, (page - 1) * per_page]).fetchall()
        n = c.execute("SELECT SUM(status='open'), SUM(status='acknowledged'), SUM(status='resolved' AND "
                      "resolved_utc >= ?), SUM(first_utc >= ?) FROM alerts", (week, week)).fetchone()
        counts = dict(zip(("open", "acknowledged", "resolved_7d", "new_7d"), n))
        kw, ka = _where(view, None, q, device_id, person_id)
        kinds = [{"kind": r[0], "kind_text": KIND_TEXT.get(r[0], "Other"), "count": r[1]} for r in c.execute(
            "SELECT a.kind, COUNT(*) FROM alerts a LEFT JOIN devices d ON d.id=a.device_id LEFT JOIN people p "
            "ON p.id=a.person_id" + ((" WHERE " + " AND ".join(kw)) if kw else "") + " GROUP BY a.kind "
            "ORDER BY COUNT(*) DESC", ka)]
    return {"rows": [_public(r) for r in rows], "total": total, "page": page, "per_page": per_page,
            "pages": max(1, -(-total // per_page)), "view": view,
            "counts": {k: int(v or 0) for k, v in counts.items()}, "kinds": kinds}


def get_alert(db: Database, alert_id: int) -> dict | None:
    """One alert with the events behind it (newest first, at most 200)."""
    from . import audit
    with db.conn() as c:
        r = c.execute(_ROW_SQL + " WHERE a.id=?", (alert_id,)).fetchone()
        if r is None:
            return None
        events = [audit.event_public(e) for e in c.execute(
            "SELECT e.*, p.display_name AS person_name, d.name AS device_name FROM alert_events x "
            "JOIN events e ON e.seq = x.seq LEFT JOIN people p ON p.id = e.person_id LEFT JOIN devices d "
            "ON d.id = e.device_id WHERE x.alert_id=? ORDER BY e.seq DESC LIMIT 200", (alert_id,))]
    out = _public(r)
    out["events"] = events
    return out


def counts(c: sqlite3.Connection) -> dict:
    """For the menu and the overview: new (open) and acknowledged alerts, and the newest open one."""
    n = c.execute("SELECT SUM(status='open'), SUM(status='acknowledged') FROM alerts").fetchone()
    last = c.execute(_ROW_SQL + " WHERE a.status IN ('open','acknowledged') ORDER BY a.last_utc DESC LIMIT 1").fetchone()
    return {"open": int(n[0] or 0), "acknowledged": int(n[1] or 0), "last": _public(last) if last else None}


def people_with_alerts(c: sqlite3.Connection) -> set[int]:
    return {r[0] for r in c.execute("SELECT DISTINCT person_id FROM alerts WHERE status IN ('open','acknowledged') "
                                    "AND person_id IS NOT NULL")}


# --------------------------------------------------------------------------- IT's actions
class AlertError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


ACTIONS = {"acknowledge": ("acknowledged", "ALERT_ACKNOWLEDGED", "acknowledged"),
           "resolve": ("resolved", "ALERT_RESOLVED", "resolved"),
           "reopen": ("open", "ALERT_REOPENED", "reopened")}


def act(db: Database, ids, action: str, actor: str, note: str = "") -> dict:
    """IT acknowledges, resolves or reopens one or more alerts (at most 200 at once). Logged once."""
    from . import audit
    if action not in ACTIONS:
        raise AlertError("Unknown action.")
    if not isinstance(ids, list) or not ids or len(ids) > MAX_BULK or not all(
            isinstance(i, int) and not isinstance(i, bool) and i > 0 for i in ids):
        raise AlertError(f"Choose 1 to {MAX_BULK} alerts.")
    note = (note or "").strip() if isinstance(note, str) else ""
    if len(note) > 500 or any(ord(ch) < 32 and ch not in "\n" for ch in note):
        raise AlertError("The note can be at most 500 characters, without control characters.")
    status, type_, verb = ACTIONS[action]
    now = now_utc()
    changed = []
    with db.tx() as c:
        for aid in sorted(set(ids)):
            r = c.execute(_ROW_SQL + " WHERE a.id=?", (aid,)).fetchone()
            if r is None:
                continue
            if action == "acknowledge" and r["status"] != "open":
                continue
            if action == "resolve" and r["status"] == "resolved":
                continue
            if action == "reopen" and r["status"] != "resolved":
                continue
            if action == "acknowledge":
                c.execute("UPDATE alerts SET status='acknowledged', ack_by=?, ack_utc=?, note=COALESCE(NULLIF(?, ''), note) "
                          "WHERE id=?", (actor, now, note, aid))
            elif action == "resolve":
                c.execute("UPDATE alerts SET status='resolved', resolved_by=?, resolved_utc=?, resolved_how='it', "
                          "note=COALESCE(NULLIF(?, ''), note) WHERE id=?", (actor, now, note, aid))
            else:
                c.execute("UPDATE alerts SET status='open', resolved_by=NULL, resolved_utc=NULL, resolved_how=NULL, "
                          "ack_by=NULL, ack_utc=NULL WHERE id=?", (aid,))
            changed.append(r)
    if not changed:
        raise AlertError("Nothing to change: those alerts are already " +
                         {"acknowledge": "acknowledged or resolved", "resolve": "resolved",
                          "reopen": "open"}[action] + ".", 409)
    names = "; ".join(f"{r['title']}" + (f" on {r['device_name']}" if r["device_name"] else "") for r in changed[:5])
    more = f" and {len(changed) - 5} more" if len(changed) > 5 else ""
    audit.record(db, type_, f"{actor} {verb} {len(changed)} alert{'s' if len(changed) != 1 else ''}: {names}{more}"[:500],
                 actor=actor, device_id=changed[0]["device_id"] if len(changed) == 1 else None,
                 person_id=changed[0]["person_id"] if len(changed) == 1 else None,
                 details={"alert_ids": [r["id"] for r in changed], "note": note or None})
    return {"ok": True, "changed": len(changed), "status": status}
