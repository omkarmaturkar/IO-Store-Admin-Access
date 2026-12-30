"""What the admin panel shows about people and their laptops.

People are the employees. Each laptop (device) belongs to one person: the one
who signs in on it. The list is small (an office, not a city), so it is built
in Python from a few simple queries.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

from . import admintime, alertq, approvals, audit
from .db import ISO, Database, now_utc, parse_utc

ONLINE_SECONDS = 180  # a laptop that reported in the last 3 minutes is online

# how an app got onto a laptop (device_apps.source)
SOURCE_TEXT = {"store": "IO Store", "store_approved": "IO Store, approved by IT",
               "admin_time": "By hand, during admin time", "intune": "Intune",
               "preinstalled": "Was already there", "user": "By the user, without admin rights",
               "system": "Intune, Windows or another IT tool", "msstore": "Microsoft Store",
               "unknown": "Not known"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def local_midnight_utc(days_ago: int = 0) -> str:
    """Midnight of the server's local day, as a UTC text (for "today" counts)."""
    local_now = datetime.now().astimezone()
    midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    return midnight.astimezone(timezone.utc).strftime(ISO)


def initials(name: str) -> str:
    parts = [p for p in (name or "").replace(".", " ").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _online(last_seen: str | None) -> bool:
    seen = parse_utc(last_seen)
    return bool(seen and (_utc_now() - seen).total_seconds() <= ONLINE_SECONDS)


def _ago_text(utc: str | None) -> str:
    seen = parse_utc(utc)
    if not seen:
        return "never seen"
    secs = (_utc_now() - seen).total_seconds()
    if secs < 3600:
        return f"{max(1, int(secs // 60))} min"
    if secs < 86400:
        return f"{int(secs // 3600)} h"
    days = int(secs // 86400)
    return f"{days} day" + ("s" if days != 1 else "")


def _health(text: str | None) -> dict:
    try:
        data = json.loads(text) if text else {}
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


# --------------------------------------------------------------------------- shared lookups
def _active_sessions(c) -> dict[int, dict]:
    """Admin time that is running now, by person."""
    now = now_utc()
    out: dict[int, dict] = {}
    for r in c.execute("SELECT a.*, d.name AS device_name FROM admin_sessions a JOIN devices d ON d.id=a.device_id "
                       "WHERE a.ended_utc IS NULL AND a.ends_utc > ?", (now,)):
        if r["person_id"] is not None:
            out[r["person_id"]] = dict(r)
    return out


def _admin_state(person: dict, active: dict | None, waiting: list, ended_today: str | None) -> dict:
    if active:
        start, end = parse_utc(active["started_utc"]), parse_utc(active["ends_utc"])
        total = max(1.0, (end - start).total_seconds())
        left = max(0.0, (end - _utc_now()).total_seconds())
        return {"state": "active", "started_utc": active["started_utc"], "ends_utc": active["ends_utc"],
                "session_id": active.get("id"), "device_id": active.get("device_id"),     # rc.52: End now, Change time
                "minutes_left": int(left // 60) + (1 if left % 60 else 0), "fraction_left": round(left / total, 3),
                "device_name": active["device_name"], "text": f"{int(left // 60) + (1 if left % 60 else 0)} min left"}
    if waiting:
        return {"state": "waiting", "text": "Waiting for you", "count": len(waiting),
                "request_id": waiting[0]["id"]}                                          # rc.52: Decide (one click)
    if ended_today:
        return {"state": "ended", "ended_utc": ended_today, "text": "Ended"}
    if not person["admin_time_allowed"]:
        return {"state": "off", "text": "Turned off"}
    return {"state": "none", "text": "Not used today"}


def _request_text(r) -> str:
    if r["kind"] == "admin_time":
        return f"Asked for {r['minutes_asked'] or '?'} min of admin time"
    if r["kind"] == "app":
        return f"Asked for {r['app_name'] or 'an app'} (needs IT approval)"
    return f"Suggested an app: {r['app_name'] or '?'}"


# --------------------------------------------------------------------------- summary cards
def summary(db: Database) -> dict:
    now = now_utc()
    with db.conn() as c:
        waiting = c.execute("SELECT COUNT(*) AS n, MIN(created_utc) AS oldest FROM requests WHERE status='waiting'").fetchone()
        active = c.execute("SELECT ends_utc FROM admin_sessions WHERE ended_utc IS NULL AND ends_utc > ? ORDER BY ends_utc",
                           (now,)).fetchall()
        today = c.execute("SELECT COUNT(*) FROM events WHERE type IN ('SOFTWARE_INSTALLED','STORE_INSTALLED') AND ts_utc >= ?",
                          (local_midnight_utc(),)).fetchone()[0]
        yesterday = c.execute("SELECT COUNT(*) FROM events WHERE type IN ('SOFTWARE_INSTALLED','STORE_INSTALLED') "
                              "AND ts_utc >= ? AND ts_utc < ?", (local_midnight_utc(1), local_midnight_utc())).fetchone()[0]
        queue = alertq.counts(c)               # the alert queue: new (open) and acknowledged
        people_n = c.execute("SELECT COUNT(*) FROM people").fetchone()[0]
        devices_n = c.execute("SELECT COUNT(*) FROM devices WHERE status='active'").fetchone()[0]
    return {
        "waiting": {"count": waiting["n"], "oldest_utc": waiting["oldest"]},
        "admin_now": {"count": len(active), "ends_utc": [r["ends_utc"] for r in active]},
        "installed": {"today": today, "yesterday": yesterday},
        "alerts": {"count": queue["open"], "acknowledged": queue["acknowledged"], "last": ({
            "id": queue["last"]["id"], "ts_utc": queue["last"]["last_utc"], "summary": queue["last"]["title"],
            "device_name": queue["last"]["device_name"], "person_name": queue["last"]["person_name"],
            "person_id": queue["last"]["person_id"], "count": queue["last"]["count"]} if queue["last"] else None)},
        "people": people_n, "laptops": devices_n, "time_utc": now,
    }


# --------------------------------------------------------------------------- people list
FILTERS = ("all", "admin_now", "waiting", "alerts", "offline", "no_agent")


# rc.51: a click on a column title sorts the Users list by it (again: the other way)
PEOPLE_SORTS = ("name", "department", "laptop", "status", "admin", "last")


def people_list(db: Database, filter_: str = "all", q: str = "", limit: int = 50, offset: int = 0,
                sort: str = "", desc: bool = False, everyone: bool = False) -> dict:
    filter_ = filter_ if filter_ in FILTERS else "all"
    q = (q or "").strip().lower()[:100]
    midnight = local_midnight_utc()
    with db.conn() as c:
        people = [dict(r) for r in c.execute("SELECT * FROM people")]
        devices: dict[int, list] = {}
        for d in c.execute("SELECT id, name, person_id, last_seen_utc FROM devices WHERE status='active' "
                           "ORDER BY last_seen_utc DESC"):
            devices.setdefault(d["person_id"], []).append(dict(d, kind="agent"))
        # laptops Intune knows but where the agent is not installed yet
        for d in c.execute("SELECT id, name, person_id FROM intune_devices WHERE gone_utc IS NULL AND device_id IS NULL "
                           "AND person_id IS NOT NULL ORDER BY name"):
            devices.setdefault(d["person_id"], []).append(dict(d, kind="intune", last_seen_utc=None))
        active = _active_sessions(c)
        waiting: dict[int, list] = {}
        for r in c.execute("SELECT * FROM requests WHERE status='waiting' ORDER BY created_utc"):
            waiting.setdefault(r["person_id"], []).append(r)
        ended = {r["person_id"]: r["m"] for r in c.execute(
            "SELECT person_id, MAX(ended_utc) AS m FROM admin_sessions WHERE ended_utc >= ? GROUP BY person_id",
            (midnight,))}
        last_events = {r["person_id"]: dict(r) for r in c.execute(
            "SELECT e.person_id, e.seq, e.ts_utc, e.summary, e.severity, e.type FROM events e "
            "JOIN (SELECT person_id, MAX(seq) AS m FROM events WHERE person_id IS NOT NULL "
            "AND json_extract(details,'$.hidden') IS NULL GROUP BY person_id) x "
            "ON e.seq = x.m")}
        alert_people = alertq.people_with_alerts(c)      # an open or acknowledged alert

    rows = []
    for p in people:
        devs = devices.get(p["id"], [])
        has_agent = any(d["kind"] == "agent" for d in devs)
        last_seen = max((d["last_seen_utc"] or "" for d in devs), default="") or None
        online = any(_online(d["last_seen_utc"]) for d in devs)
        wait = waiting.get(p["id"], [])
        admin = _admin_state(p, active.get(p["id"]), wait, ended.get(p["id"]))
        last = last_events.get(p["id"])
        if wait and (not last or wait[-1]["created_utc"] >= last["ts_utc"]):
            last_text = {"summary": _request_text(wait[-1]), "ts_utc": wait[-1]["created_utc"], "severity": "info"}
        elif last:
            last_text = {"summary": last["summary"], "ts_utc": last["ts_utc"], "severity": last["severity"]}
        else:
            last_text = None
        rows.append({
            "id": p["id"], "name": p["display_name"], "upn": p["upn"], "initials": initials(p["display_name"]),
            "department": p["department"], "job_title": p.get("job_title"),
            "devices": [{"id": d["id"], "name": d["name"], "kind": d["kind"]} for d in devs],
            "online": online, "last_seen_utc": last_seen, "has_agent": has_agent,
            "offline_text": None if online else ("Offline " + _ago_text(last_seen) if last_seen
                                                 else "Agent not installed" if devs else "No laptop"),
            "admin": admin, "last": last_text, "alert": p["id"] in alert_people,
            "sort": (last_text or {}).get("ts_utc") or "",
        })

    counts = {
        "all": len(rows),
        "admin_now": sum(1 for r in rows if r["admin"]["state"] == "active"),
        "waiting": sum(1 for r in rows if r["admin"]["state"] == "waiting"),
        "alerts": sum(1 for r in rows if r["alert"]),
        "offline": sum(1 for r in rows if r["has_agent"] and not r["online"]),
        "no_agent": sum(1 for r in rows if r["devices"] and not r["has_agent"]),
    }
    if filter_ == "admin_now":
        rows = [r for r in rows if r["admin"]["state"] == "active"]
    elif filter_ == "waiting":
        rows = [r for r in rows if r["admin"]["state"] == "waiting"]
    elif filter_ == "alerts":
        rows = [r for r in rows if r["alert"]]
    elif filter_ == "offline":
        rows = [r for r in rows if r["has_agent"] and not r["online"]]
    elif filter_ == "no_agent":
        rows = [r for r in rows if r["devices"] and not r["has_agent"]]
    if q:
        rows = [r for r in rows if q in r["name"].lower() or q in r["upn"].lower()
                or any(q in d["name"].lower() for d in r["devices"])]
    # alerts first, then people with admin time or a waiting request, then everyone else;
    # inside each group: newest activity first
    groups: dict = {}
    for r in rows:
        groups.setdefault((not r["alert"], r["admin"]["state"] not in ("active", "waiting")), []).append(r)
    ordered = []
    for key in sorted(groups):
        ordered.extend(sorted(groups[key], key=lambda r: r["sort"], reverse=True))
    keys = {"name": lambda r: r["name"].lower(), "department": lambda r: (r.get("department") or "\uffff").lower(),
            "laptop": lambda r: (r["devices"][0]["name"].lower() if r["devices"] else "\uffff"),
            "status": lambda r: (r.get("last_seen_utc") or ""), "admin": lambda r: r["admin"]["state"] or "",
            "last": lambda r: r["sort"]}
    if sort in keys:
        ordered.sort(key=keys[sort], reverse=desc)
    total = len(ordered)
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    if everyone:                                   # the download: every row
        limit, offset = max(1, total), 0
    page = ordered[offset:offset + limit]
    for r in page:
        r.pop("sort", None)
    return {"total": total, "offset": offset, "limit": limit, "counts": counts, "rows": page}


# --------------------------------------------------------------------------- one person
def person_detail(db: Database, person_id: int) -> dict | None:
    midnight = local_midnight_utc()
    with db.conn() as c:
        p = c.execute("SELECT * FROM people WHERE id=?", (person_id,)).fetchone()
        if not p:
            return None
        p = dict(p)
        devs = [dict(d) for d in c.execute("SELECT * FROM devices WHERE person_id=? ORDER BY last_seen_utc DESC",
                                           (person_id,))]
        active = _active_sessions(c).get(person_id)
        open_alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE person_id=? AND status!='resolved'",
                                (person_id,)).fetchone()[0]
        wait = c.execute("SELECT * FROM requests WHERE person_id=? AND status='waiting' ORDER BY created_utc",
                         (person_id,)).fetchall()
        ended = c.execute("SELECT MAX(ended_utc) FROM admin_sessions WHERE person_id=? AND ended_utc >= ?",
                          (person_id, midnight)).fetchone()[0]
        intune = [dict(r) for r in c.execute("SELECT * FROM intune_devices WHERE person_id=? AND gone_utc IS NULL "
                                             "AND device_id IS NULL ORDER BY name", (person_id,))]
        today = approvals.admin_today(c, p)
        rules = admintime.from_conn(c)
    devices = []
    for d in devs:
        devices.append({
            "id": d["id"], "name": d["name"], "serial": d["serial"], "model": d["model"],
            "os_version": d["os_version"], "agent_version": d["agent_version"], "status": d["status"],
            "registered_utc": d["registered_utc"], "last_seen_utc": d["last_seen_utc"],
            "online": _online(d["last_seen_utc"]),
            "offline_text": None if _online(d["last_seen_utc"]) else "Offline " + _ago_text(d["last_seen_utc"]),
            "health": _health(d["health_json"]),
        })
    return {
        "id": p["id"], "name": p["display_name"], "upn": p["upn"], "initials": initials(p["display_name"]),
        "open_alerts": open_alerts,                         # rc.52: one click to the person's alerts
        "department": p["department"], "job_title": p.get("job_title"), "office": p.get("office"),
        "account_enabled": None if p.get("account_enabled") is None else bool(p["account_enabled"]),
        "admin_time_allowed": bool(p["admin_time_allowed"]),
        "admin_today": today, "admin_requests_choices": list(range(1, admintime.PER_DAY_MAX + 1)),
        "admin_requests_standard": rules["per_day"], "admin_rules": rules,
        "devices": devices, "admin": _admin_state(p, active, list(wait), ended),
        "intune_devices": [{"id": i["id"], "name": i["name"], "model": i["model"], "serial": i["serial"],
                            "compliance": i["compliance"], "last_sync_utc": i["last_sync_utc"]} for i in intune],
        "waiting": [{"id": r["id"], "kind": r["kind"], "text": _request_text(r), "created_utc": r["created_utc"]}
                    for r in wait],
    }


def person_events(db: Database, person_id: int, category: str = "all", before: int | None = None,
                  limit: int = 50, hidden: bool = False) -> list[dict]:
    cat = None if category in (None, "", "all") else category
    return audit.list_events(db, limit=limit, before_seq=before, person_id=person_id, category=cat, hidden=hidden)


def set_admin_allowed(db: Database, person_id: int, allowed: bool, actor: str) -> bool:
    with db.tx() as c:
        row = c.execute("SELECT display_name FROM people WHERE id=?", (person_id,)).fetchone()
        if not row:
            return False
        c.execute("UPDATE people SET admin_time_allowed=?, updated_utc=? WHERE id=?",
                  (1 if allowed else 0, now_utc(), person_id))
    audit.record(db, "PERSON_CHANGED",
                 f"Admin time {'allowed' if allowed else 'turned off'} for {row['display_name']}",
                 severity="info" if allowed else "warn", actor=actor, person_id=person_id,
                 details={"admin_time_allowed": allowed})
    if not allowed:
        approvals.decline_admin_waiting(db, person_id, actor)
    return True


def set_admin_limit(db: Database, person_id: int, per_day: int | None, actor: str) -> bool:
    """How many times a day this person may ask for admin time (None = the standard number)."""
    with db.tx() as c:
        row = c.execute("SELECT display_name, admin_requests_per_day FROM people WHERE id=?", (person_id,)).fetchone()
        if not row:
            return False
        c.execute("UPDATE people SET admin_requests_per_day=?, updated_utc=? WHERE id=?", (per_day, now_utc(), person_id))
    standard = admintime.get(db)["per_day"]
    text = (f"{per_day} times a day" if per_day else f"the standard {standard} times a day")
    audit.record(db, "PERSON_CHANGED", f"{row['display_name']} may now ask for admin time {text}",
                 actor=actor, person_id=person_id,
                 details={"admin_requests_per_day": per_day, "was": row["admin_requests_per_day"]})
    return True


def people_csv(db: Database, filter_: str = "all", q: str = "", sort: str = "", desc: bool = False) -> str:
    """rc.51: the Users list as a CSV file (the filter, search and sort in use; every row)."""
    rows = people_list(db, filter_, q, sort=sort, desc=desc, everyone=True)["rows"]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["User", "Email", "Department", "Job title", "Laptops", "Status", "Last report (UTC)", "Admin time",
                "Last thing that happened", "When (UTC)", "Open alert"])
    for r in rows:
        last = r.get("last") or {}
        w.writerow([_csv_cell(x) for x in (
            r["name"], r["upn"], r.get("department"), r.get("job_title"), ", ".join(d["name"] for d in r["devices"]),
            "Online" if r["online"] else r.get("offline_text"), r.get("last_seen_utc"),
            (r.get("admin") or {}).get("text") or (r.get("admin") or {}).get("state"), last.get("summary"),
            last.get("ts_utc"), "yes" if r.get("alert") else "")])
    return out.getvalue()


def _csv_cell(value) -> str:
    text = "" if value is None else str(value)
    # stop Excel from treating a cell as a formula
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def person_name(db: Database, person_id: int) -> str | None:
    with db.conn() as c:
        row = c.execute("SELECT display_name FROM people WHERE id=?", (person_id,)).fetchone()
    return row["display_name"] if row else None


def _hidden_of(details_text) -> str:
    try:
        return str(json.loads(details_text or "{}").get("hidden") or "")
    except ValueError:
        return ""


def person_events_csv(db: Database, person_id: int) -> tuple[str, str]:
    with db.conn() as c:
        p = c.execute("SELECT display_name, upn FROM people WHERE id=?", (person_id,)).fetchone()
        rows = c.execute(
            "SELECT e.*, d.name AS device_name FROM events e LEFT JOIN devices d ON d.id=e.device_id "
            "WHERE e.person_id=? ORDER BY e.seq", (person_id,)).fetchall()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Number", "Time (UTC)", "Type", "Severity", "Laptop", "What happened", "Done by", "Hidden", "Details"])
    for r in rows:
        w.writerow([_csv_cell(x) for x in (r["seq"], r["ts_utc"], audit.TYPE_TEXT.get(r["type"], r["type"]),
                                            r["severity"], r["device_name"], r["summary"], r["actor"],
                                            _hidden_of(r["details"]), r["details"])])
    safe = "".join(ch if ch.isalnum() else "-" for ch in (p["upn"] if p else str(person_id)).split("@")[0])
    return out.getvalue(), f"activity-{safe}-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
