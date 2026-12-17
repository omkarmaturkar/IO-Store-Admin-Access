"""Admin time watched by the server (every minute, from the housekeeping job).

Three checks, each a red alert (activity log, alert list, Teams and email):

silent    A laptop that has admin time running stopped reporting for SILENT_MINUTES. Someone with admin rights
          may have stopped the agent (the second clean-up on the laptop still ends admin time; see the agent's
          backstop.py). Resolved when the laptop reports the end of admin time.
overdue   The end of admin time passed OVERDUE_MINUTES ago and the laptop has not confirmed it (it reports,
          but the end did not come). Resolved the same way.
review    Admin time that ended left things that start by themselves: new services, scheduled tasks, drivers
          or startup items for everyone (found by the agent during admin time and the 10 minutes after it).
          One alert per admin time, with the list, so IT checks they are expected (installs make some).

Each admin session is alerted once per check (admin_sessions.watch_utc, review_utc; database version 19).

Also here: what makes a change during admin time a red alert at once (risky): a new service, task or startup
item that runs a program from a folder people can write to (their profile, Temp, Downloads, Public) or a script
host (PowerShell, Windows Script Host, mshta). Those are what someone leaves behind to get admin rights back.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import timedelta

from . import audit
from .db import ISO, Database, now_utc, parse_utc

log = logging.getLogger("iostore.adminwatch")

SILENT_MINUTES = 5               # a laptop reports every minute
OVERDUE_MINUTES = 10             # the end not confirmed this long after it
REVIEW_AFTER_MINUTES = 12        # the agent reports changes up to 10 minutes after the end
REVIEW_TYPES = ("CHANGE_SERVICE", "CHANGE_TASK", "CHANGE_DRIVER", "CHANGE_STARTUP")
REVIEW_MAX_ITEMS = 25
OWN_TASK = "\\io store\\admintimeend"            # the agent's own second clean-up (backstop.py)

USER_FOLDERS = re.compile(r"\\(users|documents and settings)\\|\\appdata\\|\\temp\\|\\tmp\\|\\downloads\\|"
                          r"\\desktop\\|\\recycle", re.I)
SCRIPT_HOSTS = re.compile(r"(^|[\\/\s\"'])(powershell|pwsh|wscript|cscript|mshta)(\.exe)?([\s\"']|$)", re.I)


def _command_of(type_: str, details: dict) -> str:
    for field in ("path", "command", "runs"):
        value = details.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def iostore_own(type_: str, details: dict) -> bool:
    """The agent's own scheduled task for the second clean-up of admin time."""
    return (type_ == "CHANGE_TASK" and str(details.get("task") or "").strip().lower() == OWN_TASK
            and "iostore_agent" in str(details.get("runs") or "").lower())


def for_everyone(type_: str, details: dict) -> bool:
    """A change that runs for the whole laptop (not one person's own startup item)."""
    return not (type_ == "CHANGE_STARTUP" and details.get("user"))


def risky(type_: str, details: dict) -> bool:
    """A new or changed service, task or startup item that runs from a folder people can write to, or a script."""
    if type_ not in REVIEW_TYPES or details.get("action") not in ("added", "changed"):
        return False
    if not for_everyone(type_, details) or iostore_own(type_, details):
        return False
    cmd = _command_of(type_, details)
    return bool(cmd and (USER_FOLDERS.search(cmd) or SCRIPT_HOSTS.search(cmd)))


def severity_in_admin_time(type_: str, details: dict) -> str | None:
    """How serious a change is when it happens during admin time (None: the usual rules)."""
    if type_ not in REVIEW_TYPES or details.get("action") not in ("added", "changed"):
        return None
    if not for_everyone(type_, details) or iostore_own(type_, details):
        return None
    return "alert" if risky(type_, details) else "warn"


# ---------------------------------------------------------------------- the checks
def _minutes_ago(minutes: int) -> str:
    return (parse_utc(now_utc()) - timedelta(minutes=minutes)).strftime(ISO)


def _plus(ts: str, minutes: int) -> str:
    when = parse_utc(ts)
    return (when + timedelta(minutes=minutes)).strftime(ISO) if when else ts


def _local(ts: str) -> str:
    when = parse_utc(ts)
    if not when:
        return ts
    return (when + timedelta(hours=5, minutes=30)).strftime("%d %b %H:%M")


def _cfg(cfg, key: str):
    try:
        return cfg[key] if cfg is not None else None
    except (KeyError, TypeError):
        return None


def check(db: Database, cfg=None) -> dict:
    """One round. Returns how many alerts each check made (for the self-tests)."""
    out = {"silent": 0, "overdue": 0, "review": 0}
    org, link = _cfg(cfg, "org_name") or "Info Origin", _cfg(cfg, "base_url") or None
    now = now_utc()
    with db.conn() as c:
        running = [dict(r) for r in c.execute(
            "SELECT a.id, a.device_id, a.person_id, a.started_utc, a.ends_utc, a.watch_utc, d.name AS device_name, "
            "d.last_seen_utc, p.display_name AS person_name FROM admin_sessions a "
            "JOIN devices d ON d.id=a.device_id LEFT JOIN people p ON p.id=a.person_id "
            "WHERE a.ended_utc IS NULL AND a.watch_utc IS NULL")]
        ended = [dict(r) for r in c.execute(
            "SELECT a.id, a.device_id, a.person_id, a.started_utc, a.ends_utc, a.ended_utc, d.name AS device_name, "
            "p.display_name AS person_name FROM admin_sessions a "
            "JOIN devices d ON d.id=a.device_id LEFT JOIN people p ON p.id=a.person_id "
            "WHERE a.ended_utc IS NOT NULL AND a.review_utc IS NULL AND a.ended_utc <= ?",
            (_minutes_ago(REVIEW_AFTER_MINUTES),))]
    silent_before = _minutes_ago(SILENT_MINUTES)
    overdue_before = _minutes_ago(OVERDUE_MINUTES)
    for s in running:
        who = s["person_name"] or "the person"
        facts = [("Laptop", s["device_name"]), ("Person", who), ("Admin time until", _local(s["ends_utc"]) + " India time")]
        kind = None
        if (s["last_seen_utc"] or "") < silent_before:
            kind = "silent"
            type_ = "ADMIN_TIME_SILENT"
            summary = f"{s['device_name']} stopped reporting during admin time of {who}"
            text = ("The laptop has not reported for more than 5 minutes while its admin time runs: it may be asleep "
                    "or off the network, or someone stopped the IO Store Agent. The second clean-up on the laptop "
                    "still removes the admin rights at the end. Check the laptop if it does not report again soon.")
        elif s["ends_utc"] < overdue_before:
            kind = "overdue"
            type_ = "ADMIN_TIME_OVERDUE"
            summary = f"Admin time of {who} on {s['device_name']} should have ended at {_local(s['ends_utc'])}, " \
                      "but the laptop has not confirmed it"
            text = "Check the laptop: the person may still have admin rights. Admin time now: End now."
        if kind is None:
            continue
        with db.tx() as c:
            if c.execute("UPDATE admin_sessions SET watch_utc=? WHERE id=? AND watch_utc IS NULL AND ended_utc IS NULL",
                         (now, s["id"])).rowcount != 1:
                continue
        audit.record(db, type_, summary, severity="alert", device_id=s["device_id"], person_id=s["person_id"],
                     details={"session_id": s["id"], "ends_utc": s["ends_utc"], "last_seen_utc": s["last_seen_utc"]},
                     teams={"title": summary, "text": text, "facts": facts, "org": org, "link": link})
        out[kind] += 1
    for s in ended:
        with db.conn() as c:
            rows = c.execute(
                "SELECT seq, type, summary, details FROM events WHERE device_id=? AND ts_utc >= ? AND ts_utc <= ? "
                "AND type IN ('CHANGE_SERVICE','CHANGE_TASK','CHANGE_DRIVER','CHANGE_STARTUP') ORDER BY seq",
                (s["device_id"], s["started_utc"], _plus(s["ended_utc"], 10))).fetchall()
        items = []
        for r in rows:
            try:
                d = json.loads(r["details"] or "{}")
            except ValueError:
                d = {}
            if d.get("hidden") or d.get("action") not in ("added", "changed"):
                continue
            if not for_everyone(r["type"], d) or iostore_own(r["type"], d):
                continue
            items.append({"seq": r["seq"], "summary": r["summary"], "risky": risky(r["type"], d)})
        with db.tx() as c:
            if c.execute("UPDATE admin_sessions SET review_utc=? WHERE id=? AND review_utc IS NULL",
                         (now, s["id"])).rowcount != 1:
                continue
        if not items:
            continue
        who = s["person_name"] or "the person"
        summary = (f"Admin time of {who} on {s['device_name']} left {len(items)} new "
                   + ("item" if len(items) == 1 else "items") + " that start by themselves: check they are expected")
        listed = [i["summary"] + (" (from a folder people can write to, or a script)" if i["risky"] else "")
                  for i in items[:REVIEW_MAX_ITEMS]]
        more = len(items) - len(listed)
        text = "; ".join(listed) + (f"; and {more} more" if more > 0 else "") + \
            ". Installs often add some (an updater service or task). Remove anything you do not expect."
        audit.record(db, "ADMIN_TIME_REVIEW", summary, severity="alert", device_id=s["device_id"],
                     person_id=s["person_id"],
                     details={"session_id": s["id"], "items": [i["summary"] for i in items[:REVIEW_MAX_ITEMS]],
                              "seqs": [i["seq"] for i in items[:REVIEW_MAX_ITEMS]], "count": len(items)},
                     teams={"title": summary, "text": text,
                            "facts": [("Laptop", s["device_name"]), ("Person", who),
                                      ("Admin time", f"{_local(s['started_utc'])} to {_local(s['ended_utc'])} India time")],
                            "org": org, "link": link})
        out["review"] += 1
    return out
