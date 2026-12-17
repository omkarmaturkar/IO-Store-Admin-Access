"""Rules for what people ask IT for in the IO Store app. An IT owner sets them in the panel (Settings, Requests).

    paused         no new requests and no installs from the IO Store app (what is already running continues;
                   uninstalling IO Store apps still works); pause_message is shown to people
    hours_on       requests to IT (admin time, apps that need approval, uninstalls) only in office hours:
                   days, start, end (the server's time zone); outside = "block" (refused) or "allow" (allowed,
                   marked "outside office hours" for IT)
    ticket         helpdesk ticket number with requests to IT: "off", "optional" or "required"
    conduct        rules a person must accept before each request to IT ('' = none)
    expire_hours   admin time requests that nobody decided are cancelled after this many hours (0 = never)
    teams_new      a Teams message when someone asks IT (needs the Teams link in Settings, Teams alerts)

Saved in the database (settings key "request_rules", as JSON). The agent gets what the IO Store app needs
with the policy; the server checks every request again.
"""

from __future__ import annotations

import json
import re
from datetime import datetime

KEY = "request_rules"
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
TICKET = ("off", "optional", "required")
OUTSIDE = ("block", "allow")
PAUSE_MESSAGE_MAX = 300
CONDUCT_MAX = 2000
TICKET_MAX = 40
EXPIRE_MAX = 168
DEFAULT = {"paused": False, "pause_message": "", "hours_on": False, "days": ["Mon", "Tue", "Wed", "Thu", "Fri"],
           "start": "09:00", "end": "19:00", "outside": "block", "ticket": "off", "conduct": "",
           "expire_hours": 8, "teams_new": True}
PAUSE_DEFAULT = "New requests are paused by IT for now. Please try again later."
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
TICKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 #/_.\-]{0,39}$")


class RulesError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _clean(raw) -> dict:
    out = json.loads(json.dumps(DEFAULT))
    if not isinstance(raw, dict):
        return out
    for k in ("paused", "hours_on", "teams_new"):
        if isinstance(raw.get(k), bool):
            out[k] = raw[k]
    if isinstance(raw.get("pause_message"), str):
        out["pause_message"] = " ".join(raw["pause_message"].split())[:PAUSE_MESSAGE_MAX]
    if isinstance(raw.get("days"), list) and all(d in DAYS for d in raw["days"]) and raw["days"]:
        out["days"] = [d for d in DAYS if d in raw["days"]]
    for k in ("start", "end"):
        if isinstance(raw.get(k), str) and TIME_RE.match(raw[k]):
            out[k] = raw[k]
    if out["end"] <= out["start"]:
        out["start"], out["end"] = DEFAULT["start"], DEFAULT["end"]
    if raw.get("outside") in OUTSIDE:
        out["outside"] = raw["outside"]
    if raw.get("ticket") in TICKET:
        out["ticket"] = raw["ticket"]
    if isinstance(raw.get("conduct"), str):
        out["conduct"] = raw["conduct"].strip()[:CONDUCT_MAX]
    e = raw.get("expire_hours")
    if isinstance(e, int) and not isinstance(e, bool) and 0 <= e <= EXPIRE_MAX:
        out["expire_hours"] = e
    return out


def get(db) -> dict:
    with db.conn() as c:
        return from_conn(c)


def from_conn(c) -> dict:
    row = c.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    try:
        raw = json.loads(row[0]) if row else None
    except (ValueError, TypeError):
        raw = None
    return _clean(raw)


def check(data: dict) -> dict:
    """The rules IT sent from the panel, checked. Raises RulesError with a message for IT."""
    if not isinstance(data, dict):
        raise RulesError("Send the rules.")
    out = {}
    for k in ("paused", "hours_on", "teams_new"):
        if not isinstance(data.get(k), bool):
            raise RulesError(f"{k} must be true or false.")
        out[k] = data[k]
    msg = data.get("pause_message", "")
    if not isinstance(msg, str) or len(" ".join(msg.split())) > PAUSE_MESSAGE_MAX:
        raise RulesError(f"The pause message can have at most {PAUSE_MESSAGE_MAX} characters.")
    out["pause_message"] = " ".join(msg.split())
    days = data.get("days")
    if not isinstance(days, list) or not all(d in DAYS for d in days):
        raise RulesError("Office days must be from Mon to Sun.")
    if out["hours_on"] and not days:
        raise RulesError("Choose at least one office day.")
    out["days"] = [d for d in DAYS if d in days] or list(DEFAULT["days"])
    for k, label in (("start", "start"), ("end", "end")):
        v = data.get(k)
        if not isinstance(v, str) or not TIME_RE.match(v):
            raise RulesError(f"Write the office hours {label} as HH:MM (24 hours), for example 09:00.")
        out[k] = v
    if out["end"] <= out["start"]:
        raise RulesError("Office hours must end after they start, on the same day.")
    if data.get("outside") not in OUTSIDE:
        raise RulesError("Choose what happens outside office hours.")
    out["outside"] = data["outside"]
    if data.get("ticket") not in TICKET:
        raise RulesError("Choose off, optional or required for the ticket number.")
    out["ticket"] = data["ticket"]
    conduct = data.get("conduct", "")
    if not isinstance(conduct, str) or len(conduct.strip()) > CONDUCT_MAX:
        raise RulesError(f"The rules people accept can have at most {CONDUCT_MAX} characters.")
    out["conduct"] = conduct.strip().replace("\r\n", "\n")
    e = data.get("expire_hours")
    if not isinstance(e, int) or isinstance(e, bool) or not 0 <= e <= EXPIRE_MAX:
        raise RulesError(f"Cancel admin time requests after 0 to {EXPIRE_MAX} hours (0 = never).")
    out["expire_hours"] = e
    return out


def save(db, data: dict, actor: str) -> tuple[dict, dict]:
    new = check(data)
    old = get(db)
    db.set_setting(KEY, json.dumps(new, sort_keys=True), actor)
    return old, new


def pause_text(rules: dict) -> str:
    return rules["pause_message"] or PAUSE_DEFAULT


def _local_now() -> datetime:
    return datetime.now().astimezone()


def tz_name() -> str:
    n = _local_now().tzname() or ""
    return {"India Standard Time": "IST"}.get(n, n)


def days_text(days: list[str]) -> str:
    idx = [DAYS.index(d) for d in days]
    if len(idx) > 2 and idx == list(range(idx[0], idx[-1] + 1)):
        return f"{DAYS[idx[0]]} to {DAYS[idx[-1]]}"
    return ", ".join(days)


def hours_text(rules: dict) -> str:
    tz = tz_name()
    return f"{days_text(rules['days'])}, {rules['start']} to {rules['end']}" + (f" ({tz})" if tz else "")


def in_hours(rules: dict, now: datetime | None = None) -> bool:
    if not rules["hours_on"]:
        return True
    now = now or _local_now()
    return DAYS[now.weekday()] in rules["days"] and rules["start"] <= now.strftime("%H:%M") < rules["end"]


def window(rules: dict, now: datetime | None = None) -> dict:
    """For the IO Store app: may people send requests to IT now, and what to show when not."""
    if rules["paused"]:
        return {"open": False, "paused": True, "text": pause_text(rules)}
    if rules["hours_on"] and not in_hours(rules, now):
        if rules["outside"] == "block":
            return {"open": False, "paused": False,
                    "text": f"Requests to IT can be sent in office hours: {hours_text(rules)}."}
        return {"open": True, "paused": False, "outside": True,
                "text": f"It is outside office hours ({hours_text(rules)}), so IT may answer later."}
    return {"open": True, "paused": False, "text": ""}


def check_ticket(rules: dict, value) -> str:
    """The ticket number a person wrote, checked. Raises ValueError with a message for the person."""
    if rules["ticket"] == "off":
        return ""
    v = " ".join(str(value or "").split())
    if not v:
        if rules["ticket"] == "required":
            raise ValueError("Write your helpdesk ticket number.")
        return ""
    if len(v) > TICKET_MAX or not TICKET_RE.match(v):
        raise ValueError("The ticket number can have letters, numbers and - / # _ . (at most 40).")
    return v


def conduct_version(rules: dict) -> str:
    """A short fingerprint of the rules people accept, saved with each request (so the log shows which text)."""
    import hashlib
    return hashlib.sha256(rules["conduct"].encode("utf-8")).hexdigest()[:12] if rules["conduct"] else ""


def for_app(rules: dict) -> dict:
    """What the IO Store app needs (sent to the agent with the policy)."""
    w = window(rules)
    return {"window": w, "ticket": rules["ticket"], "conduct": rules["conduct"],
            "conduct_version": conduct_version(rules)}


def describe(rules: dict) -> str:
    parts = ["new requests paused" if rules["paused"] else "requests open"]
    if rules["hours_on"]:
        parts.append(f"office hours {hours_text(rules)}, outside them "
                     + ("refused" if rules["outside"] == "block" else "allowed and marked"))
    parts.append(f"ticket number {rules['ticket']}")
    parts.append("rules to accept: " + ("yes" if rules["conduct"] else "none"))
    parts.append(f"admin time requests cancelled after {rules['expire_hours']} hours" if rules["expire_hours"]
                 else "admin time requests wait until IT decides")
    parts.append("Teams told about new requests" if rules["teams_new"] else "no Teams message for new requests")
    return "; ".join(parts)
