"""IT's own local accounts on the laptops (rc.42): Settings, Security, Known IT accounts.

Some laptops have a local account that IT itself manages, such as "Admin" (Intune's local administrator, its
password kept by Windows LAPS). When Intune creates it or puts it back in Administrators, the agent reports it like
any other change, and it was a red alert ("IOTPL429PC429\\Admin added to Administrators") although no employee did
anything. An IT owner lists such account names here. Then, for a local account of the laptop itself with one of
these names:

 - "Local account Admin created / turned on" and "...\\Admin added to Administrators" are kept in the activity log as
   information (marked as IT's own account), not as red alerts, and nothing goes to Teams or email;
 - the laptop's page shows the account as IT's own, and it does not make the laptop count as "extra admin" or
   "new local account";
 - when the list is saved, the open alerts about these accounts are resolved (the activity log says how many).

Still red alerts: the same name during someone's admin time (a person with admin rights could make an "Admin"
account), any other name, and an account of another computer or of a domain with the same name.

rc.45: "Admin" is known as standard (STANDARD), with nothing to set: until an IT owner saves a list of their own,
the list is STANDARD. When the server starts the first time with it, the open alerts about it are resolved once
(by "IO Store (known IT account)"), and the activity log says so.
"""

from __future__ import annotations

import json
import re

from .db import Database, now_utc

KEY = "known_it_accounts"
APPLIED_KEY = "known_it_accounts_standard_applied"
STANDARD = ["Admin"]                    # Intune's local administrator (its password kept by Windows LAPS)
MAX_NAMES = 10
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,19}$")     # a Windows local account name (at most 20 letters)
ADMINS_TITLE = " added to Administrators"
_cache: dict = {"names": None}


class KnownError(Exception):
    pass


def is_standard(db: Database) -> bool:
    """No IT owner saved a list of their own: the standard one is used."""
    return db.get_setting(KEY) is None


def names(db: Database) -> list[str]:
    stored = db.get_setting(KEY)
    if stored is None:
        return list(STANDARD)
    try:
        raw = json.loads(stored or "[]")
    except ValueError:
        raw = []
    return [n for n in raw if isinstance(n, str) and NAME_RE.match(n)][:MAX_NAMES] if isinstance(raw, list) else []


def names_cached(db: Database) -> set[str]:
    """The names in lower case. Each heartbeat asks: the stored value is read (one row), and read as a list again
    only when it changed (also when another process changed it)."""
    stored = db.get_setting(KEY)
    if _cache["names"] is None or _cache.get("db") is not db or _cache.get("stored", "") != stored:
        _cache.update({"names": {n.lower() for n in names(db)}, "db": db, "stored": stored})
    return _cache["names"]


def check(value) -> list[str]:
    """IT's list: a list of names, or a text with one name per line (commas too). Each name once (any case)."""
    if isinstance(value, str):
        value = [x for part in value.splitlines() for x in part.split(",")]
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise KnownError("Give the account names as a list.")
    out: list[str] = []
    for x in value:
        x = x.strip()
        if not x:
            continue
        if "\\" in x:
            raise KnownError(f"Type only the account's name, without the laptop's name: {x.split(chr(92))[-1]} "
                             f"(not {x}).")
        if not NAME_RE.match(x):
            raise KnownError(f"Not a local account name: {x}. Use 1 to 20 letters, digits, spaces, dots, dashes "
                             "or underscores.")
        if x.lower() not in {o.lower() for o in out}:
            out.append(x)
    if len(out) > MAX_NAMES:
        raise KnownError(f"At most {MAX_NAMES} accounts.")
    return out


def _local_name(member: str, sid: str, device_name: str) -> str:
    """The account name when member is a local account of this laptop itself ("LAPTOP\\Admin"), else ""."""
    if "\\" not in member or (sid and not sid.upper().startswith("S-1-5-21-")):
        return ""
    where, name = member.rsplit("\\", 1)
    dev = (device_name or "").strip().lower()
    if not dev or where.strip().lower() not in (dev, dev[:15]):      # Windows' own name for the PC: 15 letters
        return ""
    return name.strip()


def is_known_member(known: set[str], member: str, sid: str, device_name: str) -> bool:
    name = _local_name(str(member or ""), str(sid or ""), device_name)
    return bool(name) and name.lower() in known


def match(known: set[str], type_: str, details: dict, device_name: str) -> str:
    """The known name an event is about (a local account created or turned on, or added to Administrators), or ""."""
    if not known or not isinstance(details, dict):
        return ""
    act = details.get("action")
    if type_ == "CHANGE_ACCOUNT" and act in ("added", "enabled"):
        name = str(details.get("account") or "").strip()
        return name if name.lower() in known else ""
    if type_ == "CHANGE_ADMINS" and act == "added":
        name = _local_name(str(details.get("member") or ""), str(details.get("sid") or ""), device_name)
        return name if name and name.lower() in known else ""
    return ""


def save(db: Database, value, actor: str) -> dict:
    """Keep IT's list and resolve the open alerts about these accounts. Logged by the caller."""
    new = check(value)
    db.set_setting(KEY, json.dumps(new), actor)
    _cache["names"] = None
    return {"names": new, "resolved": _resolve(db, {n.lower() for n in new}, actor)}


def apply_standard(db: Database) -> int:
    """At the server's start: with the standard list (nobody saved one), its open alerts are resolved, once."""
    if not is_standard(db) or db.get_setting(APPLIED_KEY) == "1":
        return 0
    done = _resolve(db, {n.lower() for n in STANDARD}, "IO Store (known IT account)")
    db.set_setting(APPLIED_KEY, "1", "IO Store")
    return done


def _resolve(db: Database, known: set[str], actor: str) -> int:
    """Resolve the open alerts (local account made, added to Administrators) about these accounts of a laptop."""
    resolved = 0
    if known:
        now = now_utc()
        note = "IT's own account (Settings, Security, Known IT accounts)"
        with db.tx() as c:
            rows = c.execute("SELECT a.id, a.kind, a.akey, a.title, d.name AS device_name FROM alerts a "
                             "LEFT JOIN devices d ON d.id = a.device_id "
                             "WHERE a.status != 'resolved' AND a.kind IN ('admins', 'account')").fetchall()
            for r in rows:
                hit = False
                if r["kind"] == "account":
                    hit = str(r["akey"] or "").split(":", 1)[-1] in known
                elif str(r["title"] or "").endswith(ADMINS_TITLE):
                    member = str(r["title"])[:-len(ADMINS_TITLE)]
                    hit = is_known_member(known, member, "", r["device_name"] or "")
                if hit:
                    c.execute("UPDATE alerts SET status='resolved', resolved_utc=?, resolved_by=?, resolved_how='it', "
                              "note=? WHERE id=?", (now, actor, note, r["id"]))
                    resolved += 1
    return resolved
