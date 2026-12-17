"""The admin time rules of the organization. An IT owner sets them in the panel (Settings, Admin time).

    ask           the lengths a person can choose from in the IO Store app when asking for admin time
                  (1 to 8 lengths, each 1 to 480 minutes: IT types them, for example 5, 15 and 30)
    max           the longest admin time IT can give (when it approves, or gives it without a request), and the
                  most time left IT can set on admin time that is running. IT can type any number of minutes
                  from 1 to this.
    per_day       how many times a person can ask in one day (the standard; IT can change it for one person
                  on their page). Admin time that IT gives without a request does not count.
    warn          how many minutes before the end the IO Store app warns the person
    close_at_end  when admin time ends, programs the person opened with admin rights during it are closed
                  (otherwise they would keep admin rights after the end)
    health        what happens when the laptop has a security problem (Defender, BitLocker or the firewall
                  off): "flag" = allowed, but the request is marked for IT; "block" = refused until it is
                  fixed; "off" = not checked

They are saved in the database (settings key "admin_time", as JSON) and sent to every agent with the
policy, so the IO Store app offers the right lengths and the agent refuses anything longer than max.
"""

from __future__ import annotations

import json

MINUTES_MIN, MINUTES_MAX = 1, 480                       # any whole number of minutes in between (480 = 8 hours)
LENGTHS = (15, 30, 45, 60, 90, 120, 180, 240, 480)      # suggestions shown next to the minutes box
LEFT_CHOICES = (5, 10) + LENGTHS                        # suggestions for "time left from now"
ASK_MAX = 8                                              # at most this many lengths for people to choose from
WARN_MAX = 30
HEALTH = ("flag", "block", "off")
DEFAULT = {"ask": [15, 30], "max": 60, "per_day": 5, "warn": 5, "close_at_end": True, "health": "flag"}
PER_DAY_MAX = 20
KEY = "admin_time"
HEALTH_TEXT = {"flag": "allowed, the request is marked for IT", "block": "refused until it is fixed",
               "off": "not checked"}


class RulesError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def minutes_ok(m) -> bool:
    return _is_int(m) and MINUTES_MIN <= m <= MINUTES_MAX


def _clean(raw) -> dict:
    """The saved rules, or the standard ones for anything missing or damaged."""
    out = dict(DEFAULT)
    out["ask"] = list(DEFAULT["ask"])
    if isinstance(raw, dict):
        ask = raw.get("ask")
        if isinstance(ask, list) and ask and len(ask) <= ASK_MAX and all(minutes_ok(m) for m in ask):
            out["ask"] = sorted(set(ask))
        if minutes_ok(raw.get("max")):
            out["max"] = raw["max"]
        if _is_int(raw.get("per_day")) and 1 <= raw["per_day"] <= PER_DAY_MAX:
            out["per_day"] = raw["per_day"]
        if _is_int(raw.get("warn")) and 1 <= raw["warn"] <= WARN_MAX:
            out["warn"] = raw["warn"]
        if isinstance(raw.get("close_at_end"), bool):
            out["close_at_end"] = raw["close_at_end"]
        if raw.get("health") in HEALTH:
            out["health"] = raw["health"]
    out["max"] = max(out["max"], max(out["ask"]))
    return out


def get(db) -> dict:
    with db.conn() as c:
        return from_conn(c)


def from_conn(c) -> dict:
    """The rules, read with an open database connection (inside a transaction)."""
    row = c.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    try:
        raw = json.loads(row[0]) if row else None
    except (ValueError, TypeError):
        raw = None
    return _clean(raw)


def check(data: dict, old: dict | None = None) -> dict:
    """The rules IT sent from the panel, checked. Raises RulesError with a message for IT. Settings the panel
    did not send (an older panel page) keep their saved value."""
    old = old or dict(DEFAULT)
    ask = data.get("ask")
    if not isinstance(ask, list) or not ask:
        raise RulesError("Add at least one length people can ask for.")
    if not all(minutes_ok(m) for m in ask):
        raise RulesError(f"Each length people can ask for must be a whole number of minutes from {MINUTES_MIN} to "
                         f"{MINUTES_MAX}.")
    ask = sorted(set(ask))
    if len(ask) > ASK_MAX:
        raise RulesError(f"People can choose from at most {ASK_MAX} lengths. Remove some.")
    longest = data.get("max")
    if not minutes_ok(longest):
        raise RulesError(f"The longest admin time must be a whole number of minutes from {MINUTES_MIN} to {MINUTES_MAX}.")
    if longest < max(ask):
        raise RulesError(f"The longest admin time IT can give ({text(longest)}) cannot be shorter than the longest "
                         f"people can ask for ({text(max(ask))}).")
    per_day = data.get("per_day")
    if not _is_int(per_day) or not 1 <= per_day <= PER_DAY_MAX:
        raise RulesError(f"Asks a day must be a number from 1 to {PER_DAY_MAX}.")
    warn = data.get("warn", old["warn"])
    if not _is_int(warn) or not 1 <= warn <= WARN_MAX:
        raise RulesError(f"Warn the person a number of minutes from 1 to {WARN_MAX} before the end.")
    close = data.get("close_at_end", old["close_at_end"])
    if not isinstance(close, bool):
        raise RulesError("close_at_end must be true or false.")
    health = data.get("health", old["health"])
    if health not in HEALTH:
        raise RulesError("Choose what happens when a laptop has a security problem.")
    return {"ask": ask, "max": longest, "per_day": per_day, "warn": warn, "close_at_end": close, "health": health}


def save(db, data: dict, actor: str) -> tuple[dict, dict]:
    """Save new rules. Returns (old, new)."""
    old = get(db)
    new = check(data, old)
    db.set_setting(KEY, json.dumps(new, sort_keys=True), actor)
    return old, new


def give_choices(rules: dict) -> list[int]:
    """Suggestions next to the minutes box when IT approves or gives admin time (IT can type any other)."""
    return sorted({m for m in LENGTHS + tuple(rules["ask"]) + (5, 10) if m <= rules["max"]})


def left_choices(rules: dict) -> list[int]:
    """Suggestions for the time left when IT changes admin time that is running (IT can type any other)."""
    return sorted({m for m in LEFT_CHOICES if m <= rules["max"]})


def text(minutes: int) -> str:
    """15 min, 1 hour, 1 hour 30 min, 8 hours."""
    if minutes < 60:
        return f"{minutes} min"
    h, m = divmod(minutes, 60)
    return f"{h} hour{'s' if h > 1 else ''}" + (f" {m} min" if m else "")


def describe(rules: dict) -> str:
    return (f"people can ask for {', '.join(text(m) for m in rules['ask'])}; IT can give up to {text(rules['max'])}; "
            f"{rules['per_day']} asks a day; warning {rules['warn']} min before the end; programs opened with admin "
            f"rights {'close' if rules['close_at_end'] else 'stay open'} at the end; laptop with a security problem: "
            f"{HEALTH_TEXT[rules['health']]}")
