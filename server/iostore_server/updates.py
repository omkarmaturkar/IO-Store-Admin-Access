"""Updates of IO Store apps: the laptops find new versions by themselves, and IT chooses per app what happens.

Each laptop's agent asks winget once a day which of its IO Store apps have a newer version ("winget list
--upgrade-available"; "winget show" for an app installed only in a person's own profile). For an app from an
installer file, the newer version is the version IT typed in the IO Store after uploading the new installer. The
agent sends what it found with its heartbeat (record). Nobody has to type version numbers for winget apps.

Per app IT chooses (store_apps.update_rule):
    auto     the laptops update it by themselves. A new version goes to the test laptops at once, and to every
             other laptop wait_days later (Settings, Updates; 3 by standard). When it fails on a test laptop for a
             reason that does not pass by itself (not: the app was open, no network ...), the other laptops do not
             get it (stopped) and IT gets an alert. IT can give a version to everyone at once (release).
    person   the person clicks Update in the IO Store app (no approval needed)
    hold     it stays at the version installed
    self     the app updates itself (Chrome, Edge, Zoom, Teams ...): the IO Store leaves it alone

An automatic update is an ordinary install job (winget install updates an app that is there; an installer file is
run again), with "update" in its payload. It is made while the laptop is online (plan, called with each heartbeat):
at most MAX_OPEN waiting at a time, not again within RETRY_HOURS for the same version, at most MAX_TRIES times for
one version on one laptop. An app installed only in a person's profile is updated by that person's IO Store app,
so only while that person is signed in. Setup after install is not run again for an update.

Settings (key "updates", JSON): wait_days (0 to 30), check_after_utc (IT's "Check all laptops now": laptops that
checked before this time check again at once; it comes with the policy), if_open and close_after_days (an app that is
open when its update comes: like in the Microsoft Store the update waits and runs when the app is closed, or when the
person clicks Close and update. With if_open "close", an app still open close_after_days (1 to 30) after its update
came is closed by the IO Store, with a warning 15 minutes before; "wait", the standard, never closes it).
"""

from __future__ import annotations

import json
import re
from datetime import timedelta

from . import audit
from .db import Database, now_utc, parse_utc

KEY = "updates"
RULES = ("auto", "person", "hold", "self")
RULE_TEXT = {"auto": "updates by itself (test laptops first)", "person": "the person clicks Update",
             "hold": "kept at the installed version", "self": "updates itself"}
WAIT_MAX = 30
CLOSE_DAYS_MAX = 30
DEFAULT = {"wait_days": 3, "check_after_utc": "", "if_open": "wait", "close_after_days": 3}
CHECK_HOURS = 24                  # each laptop checks this often (and when IT asks, and when the person asks)
AUTO_BY = "IO Store (automatic update)"
MAX_OPEN = 3                      # automatic updates waiting on one laptop at a time
RETRY_HOURS = 20                  # an automatic update that did not work is tried again after this long ...
MAX_TRIES = 3                     # ... at most this many times for one version on one laptop
ROWS_MAX = 300
VERSION_MAX = 60
# problems that pass by themselves: a failed test update for one of these does not stop the version for the others
PASSING = {"network", "app_open", "busy", "disk", "memory", "restart_first", "cancelled", "timeout", "person_away",
           "download_failed", "start_failed", "person_no_winget", "auto_off", "metered"}
SID_RE = re.compile(r"^s-1-[0-9-]{3,180}$", re.IGNORECASE)
UTC_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


class UpdatesError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


# --------------------------------------------------------------------------- versions
def vparts(version: str) -> list[int] | None:
    nums = re.findall(r"\d+", str(version or ""))
    return [int(x) for x in nums[:6]] if nums else None


def vkey(version: str) -> tuple:
    p = vparts(version) or []
    return tuple(p + [0] * (6 - len(p))), str(version or "")


def newest(versions) -> str:
    vs = [v for v in versions if v]
    return max(vs, key=vkey) if vs else ""


# --------------------------------------------------------------------------- settings
def _clean(raw) -> dict:
    out = dict(DEFAULT)
    if isinstance(raw, dict):
        w = raw.get("wait_days")
        if isinstance(w, int) and not isinstance(w, bool) and 0 <= w <= WAIT_MAX:
            out["wait_days"] = w
        c = raw.get("check_after_utc")
        if isinstance(c, str) and UTC_RE.match(c):
            out["check_after_utc"] = c
        if raw.get("if_open") in ("wait", "close"):
            out["if_open"] = raw["if_open"]
        d = raw.get("close_after_days")
        if isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= CLOSE_DAYS_MAX:
            out["close_after_days"] = d
    return out


def from_conn(c) -> dict:
    row = c.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    try:
        raw = json.loads(row[0]) if row else None
    except (ValueError, TypeError):
        raw = None
    return _clean(raw)


def get(db: Database) -> dict:
    with db.conn() as c:
        return from_conn(c)


def save(db: Database, data: dict, actor: str) -> tuple[dict, dict]:
    """IT's settings from the panel (Settings, Updates). Raises UpdatesError with a message for IT."""
    if not isinstance(data, dict):
        raise UpdatesError("Send the settings.")
    w = data.get("wait_days")
    if not isinstance(w, int) or isinstance(w, bool) or not 0 <= w <= WAIT_MAX:
        raise UpdatesError(f"The other laptops get an update 0 to {WAIT_MAX} days after the test laptops.")
    old = get(db)
    new = dict(old, wait_days=w)
    if "if_open" in data:                       # an older panel page sends only wait_days: the rest is kept
        if data.get("if_open") not in ("wait", "close"):
            raise UpdatesError("Choose what happens when an app is open: wait until it is closed, or close it.")
        d = data.get("close_after_days", old["close_after_days"])
        if not isinstance(d, int) or isinstance(d, bool) or not 1 <= d <= CLOSE_DAYS_MAX:
            raise UpdatesError(f"An open app is closed 1 to {CLOSE_DAYS_MAX} days after its update came.")
        new["if_open"], new["close_after_days"] = data["if_open"], d
    db.set_setting(KEY, json.dumps(new, sort_keys=True), actor)
    from . import live
    live.LIVE.store_changed()          # the laptops get the new rules at once
    return old, new


def describe(rules: dict) -> str:
    d = rules["wait_days"]
    c = rules.get("close_after_days", 3)
    return ("automatic updates go to the test laptops first, and to the other laptops "
            + ("at the same time" if d == 0 else f"{d} day{'s' if d != 1 else ''} later")
            + ("; an open app is closed for its update after " + f"{c} day{'s' if c != 1 else ''} (with a warning)"
               if rules.get("if_open") == "close" else "; an open app is updated when it is closed"))


def check_now(db: Database, actor: str) -> dict:
    """IT's "Check all laptops now": every laptop that checked before now checks again at its next heartbeat."""
    rules = get(db)
    rules["check_after_utc"] = now_utc()
    db.set_setting(KEY, json.dumps(rules, sort_keys=True), actor)
    audit.record(db, "IT_UPDATES_CHECK", "Every laptop was asked to check for app updates now", actor=actor,
                 details={"check_after_utc": rules["check_after_utc"]})
    from . import live
    live.LIVE.store_changed()          # the laptops get the new policy at once
    return rules


def for_agent(rules: dict | None) -> dict:
    """What the agent needs: how often it checks, and IT's "check now"."""
    rules = rules or dict(DEFAULT)
    return {"check_hours": CHECK_HOURS, "check_after_utc": rules.get("check_after_utc") or "",
            "if_open": rules.get("if_open") if rules.get("if_open") in ("wait", "close") else "wait",
            "close_after_days": int(rules.get("close_after_days") or 3)}


def everyone_utc(first_seen: str, released: str | None, wait_days: int) -> str:
    """When the laptops that are not test laptops get a version."""
    if released:
        return released
    t = parse_utc(first_seen)
    return (t + timedelta(days=wait_days)).strftime("%Y-%m-%dT%H:%M:%SZ") if t else first_seen


# --------------------------------------------------------------------------- what a laptop found
def clean_report(raw) -> dict | None:
    """The agent's update check, checked: {"checked_utc", "ok", "message", "seconds", "rows": [{"app_id", "sid",
    "installed", "available"}]}. None when it is not one."""
    if not isinstance(raw, dict) or not isinstance(raw.get("ok"), bool):
        return None
    rows = []
    for r in (raw.get("rows") if isinstance(raw.get("rows"), list) else [])[:ROWS_MAX]:
        if not isinstance(r, dict):
            continue
        aid = r.get("app_id")
        sid = str(r.get("sid") or "").strip().lower()
        avail = " ".join(str(r.get("available") or "").split())[:VERSION_MAX]
        if not isinstance(aid, int) or isinstance(aid, bool) or not avail or (sid and not SID_RE.match(sid)):
            continue
        rows.append({"app_id": aid, "sid": sid, "available": avail,
                     "installed": " ".join(str(r.get("installed") or "").split())[:VERSION_MAX]})
    when = raw.get("checked_utc")
    secs = raw.get("seconds")
    return {"ok": raw["ok"], "rows": rows, "message": " ".join(str(raw.get("message") or "").split())[:300],
            "checked_utc": when if isinstance(when, str) and UTC_RE.match(when) else now_utc(),
            "seconds": secs if isinstance(secs, int) and not isinstance(secs, bool) and secs >= 0 else None}


def record(db: Database, device_id: int, raw) -> bool:
    """Save what the laptop's update check found (a whole new picture of the laptop). A check that did not work
    keeps the last picture and notes why. True when something was saved."""
    rep = clean_report(raw)
    if rep is None:
        return False
    now = now_utc()
    with db.tx() as c:
        if rep["ok"]:
            apps = {r["id"] for r in c.execute("SELECT id FROM store_apps")}
            c.execute("DELETE FROM app_updates WHERE device_id=?", (device_id,))
            for r in rep["rows"]:
                if r["app_id"] not in apps:
                    continue
                c.execute("INSERT INTO app_updates(device_id, store_app_id, user_sid, installed_version, "
                          "available_version, found_utc) VALUES(?,?,?,?,?,?) "
                          "ON CONFLICT(device_id, store_app_id, user_sid) DO UPDATE SET "
                          "installed_version=excluded.installed_version, available_version=excluded.available_version, "
                          "found_utc=excluded.found_utc",
                          (device_id, r["app_id"], r["sid"], r["installed"], r["available"], rep["checked_utc"]))
                c.execute("INSERT OR IGNORE INTO update_versions(store_app_id, version, first_seen_utc) VALUES(?,?,?)",
                          (r["app_id"], r["available"], now))
        c.execute("UPDATE devices SET updates_checked_utc=?, updates_note=? WHERE id=?",
                  (rep["checked_utc"], "" if rep["ok"] else (rep["message"] or "The check did not work"), device_id))
    return True


# --------------------------------------------------------------------------- automatic updates
def _num(v):
    """A number read from a job's JSON: SQLite gives it as a number, PostgreSQL as text."""
    if isinstance(v, str) and v.lstrip("-").isdigit():
        return int(v)
    return v


def _attempts(c, device_id: int, since: str) -> dict:
    out: dict = {}
    for j in c.execute("SELECT json_extract(payload,'$.app_id') AS app_id, json_extract(payload,'$.update.to') AS ver, "
                       "status, created_utc FROM jobs WHERE device_id=? AND kind='install' AND created_by=? "
                       "AND created_utc > ?", (device_id, AUTO_BY, since)):
        a = out.setdefault((_num(j["app_id"]), j["ver"]), {"fails": 0, "last": ""})
        if j["status"] in ("failed", "cancelled"):
            a["fails"] += 1
        a["last"] = max(a["last"], j["created_utc"])
    return out


def plan(db: Database, device_id: int, signed_sid: str = "") -> list[int]:
    """Make the automatic updates this laptop should do now (called with each heartbeat). Returns the job ids."""
    from . import approvals, store
    now = now_utc()
    nowdt = parse_utc(now)
    with db.conn() as c:
        dev = c.execute("SELECT id, store_tester, status FROM devices WHERE id=?", (device_id,)).fetchone()
        if dev is None or dev["status"] != "active":
            return []
        rows = c.execute(
            "SELECT u.store_app_id, u.user_sid, u.installed_version, u.available_version, v.first_seen_utc, "
            "v.released_utc, v.stopped_utc FROM app_updates u JOIN store_apps a ON a.id=u.store_app_id "
            "LEFT JOIN update_versions v ON v.store_app_id=u.store_app_id AND v.version=u.available_version "
            "WHERE u.device_id=? AND a.update_rule='auto' AND a.active=1 AND a.stage='live' "
            "AND (u.user_sid='' OR a.scope='user') ORDER BY lower(a.name)", (device_id,)).fetchall()
        if not rows:
            return []
        open_apps, open_auto = set(), 0
        for j in c.execute("SELECT payload, created_by FROM jobs WHERE device_id=? AND kind IN ('install','uninstall') "
                           "AND status IN ('queued','sent')", (device_id,)):
            open_apps.add(json.loads(j["payload"] or "{}").get("app_id"))
            open_auto += j["created_by"] == AUTO_BY
        tries = _attempts(c, device_id, (nowdt - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        wait = from_conn(c)["wait_days"]
    tester = bool(dev["store_tester"])
    due = []
    for r in rows:
        if r["store_app_id"] in open_apps or r["stopped_utc"] or not r["first_seen_utc"]:
            continue
        if r["user_sid"] and r["user_sid"].lower() != (signed_sid or "").lower():
            continue                    # only in a person's own profile: their IO Store app updates it, as them
        if not tester and now < everyone_utc(r["first_seen_utc"], r["released_utc"], wait):
            continue
        t = tries.get((r["store_app_id"], r["available_version"]))
        if t and (t["fails"] >= MAX_TRIES or (nowdt - parse_utc(t["last"])) < timedelta(hours=RETRY_HOURS)):
            continue
        due.append(r)
    due = due[:max(0, MAX_OPEN - open_auto)]
    made = []
    for r in due:
        app = store.get_app(db, r["store_app_id"])
        if app is None:
            continue
        payload = store.job_payload(app, r["user_sid"] or None, update=True)
        payload["update"] = {"from": r["installed_version"], "to": r["available_version"], "auto": True}
        with db.tx() as c:
            made.append(approvals._new_job(c, device_id, "install", payload, AUTO_BY))
    return made


def after_job(db: Database, device: dict, payload: dict, ok: bool, message: str, details: dict,
              org: str = "Info Origin") -> None:
    """An update finished (called after the answer is saved). Done: the laptop is up to date for that app. An
    automatic update that failed on a test laptop for a reason that does not pass by itself stops that version for
    the other laptops, and IT gets an alert."""
    upd = payload.get("update") if isinstance(payload.get("update"), dict) else None
    app_id = payload.get("app_id")
    if upd is None or not isinstance(app_id, int):
        return
    sid = str(payload.get("user_sid") or "").lower()
    if ok:
        with db.tx() as c:
            c.execute("DELETE FROM app_updates WHERE device_id=? AND store_app_id=? AND user_sid=?",
                      (device["id"], app_id, sid))
        return
    problem = str(details.get("problem") or details.get("winget_problem") or "")
    version = str(upd.get("to") or "")
    if not upd.get("auto") or problem in PASSING or not version:
        return
    with db.tx() as c:
        dev = c.execute("SELECT name, store_tester FROM devices WHERE id=?", (device["id"],)).fetchone()
        if dev is None or not dev["store_tester"]:
            return
        v = c.execute("SELECT stopped_utc FROM update_versions WHERE store_app_id=? AND version=?",
                      (app_id, version)).fetchone()
        if v is None or v["stopped_utc"]:
            return
        note = f"It did not work on the test laptop {dev['name']}: {message or 'no reason given'}"[:400]
        c.execute("UPDATE update_versions SET stopped_utc=?, stopped_note=? WHERE store_app_id=? AND version=?",
                  (now_utc(), note, app_id, version))
    name = str(payload.get("name") or "an app")
    summary = f"Update of {name} to {version} stopped: it did not work on the test laptop {dev['name']}"
    audit.record(db, "STORE_UPDATE_STOPPED", summary, severity="alert", actor="IO Store",
                 details={"app_id": app_id, "version": version, "laptop": dev["name"], "problem": problem,
                          "message": (message or "")[:300]},
                 teams={"title": summary, "text": "The other laptops keep their version. Look at it in the panel "
                        "(IO Store, History). When it is fine, click Give to everyone now; a newer version is tried "
                        "on the test laptops again by itself.", "facts": [("Laptop", dev["name"])], "org": org})


def release(db: Database, app_id, version, actor: str) -> dict:
    """IT gives a version to every laptop now (sooner than the wait, or after it was stopped)."""
    if not isinstance(app_id, int) or not isinstance(version, str) or not version.strip():
        raise UpdatesError("Choose the app and the version.")
    version = version.strip()[:VERSION_MAX]
    with db.tx() as c:
        a = c.execute("SELECT name, update_rule FROM store_apps WHERE id=?", (app_id,)).fetchone()
        v = c.execute("SELECT * FROM update_versions WHERE store_app_id=? AND version=?", (app_id, version)).fetchone()
        if a is None or v is None:
            raise UpdatesError("No laptop found this version of the app.", 404)
        if a["update_rule"] != "auto":
            raise UpdatesError(f"{a['name']} does not update by itself: change Updates to Automatic first.", 409)
        c.execute("UPDATE update_versions SET released_utc=?, released_by=?, stopped_utc=NULL, stopped_note=NULL "
                  "WHERE store_app_id=? AND version=?", (now_utc(), actor, app_id, version))
    audit.record(db, "STORE_UPDATE_RELEASED", f"{a['name']} {version} given to every laptop now"
                 + (" (it had been stopped)" if v["stopped_utc"] else ""), actor=actor,
                 details={"app_id": app_id, "version": version, "was_stopped": bool(v["stopped_utc"])})
    from . import live
    live.LIVE.store_changed()          # the laptops send a heartbeat now, and get the update with its answer
    return {"ok": True}


# --------------------------------------------------------------------------- what the panel and the app show
def summary(db: Database) -> dict:
    """Per app, for the panel's IO Store page: the newest version the laptops found and how far it went.
    {app_id: {"version", "laptops", "updated", "first_seen_utc", "everyone_utc", "released_by", "stopped_utc",
    "stopped_note"}}"""
    with db.conn() as c:
        wait = from_conn(c)["wait_days"]
        found: dict = {}
        for r in c.execute("SELECT store_app_id, available_version, COUNT(DISTINCT device_id) AS n FROM app_updates "
                           "u JOIN devices d ON d.id=u.device_id WHERE d.status='active' "
                           "GROUP BY store_app_id, available_version"):
            found.setdefault(r["store_app_id"], {})[r["available_version"]] = r["n"]
        versions = {(r["store_app_id"], r["version"]): dict(r) for r in c.execute("SELECT * FROM update_versions")}
        done: dict = {}
        for r in c.execute("SELECT json_extract(payload,'$.app_id') AS app_id, json_extract(payload,'$.update.to') AS ver, "
                           "COUNT(DISTINCT device_id) AS n FROM jobs WHERE kind='install' AND status='done' "
                           "AND json_extract(payload,'$.update.to') IS NOT NULL GROUP BY app_id, ver"):
            done[(_num(r["app_id"]), r["ver"])] = r["n"]
    out = {}
    for aid, vs in found.items():
        ver = newest(vs)
        v = versions.get((aid, ver)) or {}
        out[aid] = {"version": ver, "laptops": sum(vs.values()), "updated": done.get((aid, ver), 0),
                    "first_seen_utc": v.get("first_seen_utc"),
                    "everyone_utc": everyone_utc(v["first_seen_utc"], v.get("released_utc"), wait) if v else None,
                    "released_by": v.get("released_by"), "stopped_utc": v.get("stopped_utc"),
                    "stopped_note": v.get("stopped_note") or ""}
    return out


def for_laptop(db: Database, device_id: int | None) -> dict:
    """Per app, for the IO Store app on one laptop: the version found here and when this laptop gets it by itself.
    {app_id: {"version", "when_utc", "stopped"}}"""
    if not device_id:
        return {}
    with db.conn() as c:
        wait = from_conn(c)["wait_days"]
        dev = c.execute("SELECT store_tester FROM devices WHERE id=?", (device_id,)).fetchone()
        rows = c.execute("SELECT u.store_app_id, u.available_version, v.first_seen_utc, v.released_utc, v.stopped_utc "
                         "FROM app_updates u LEFT JOIN update_versions v ON v.store_app_id=u.store_app_id AND "
                         "v.version=u.available_version WHERE u.device_id=?", (device_id,)).fetchall()
    tester = bool(dev and dev["store_tester"])
    out = {}
    for r in rows:
        if not r["first_seen_utc"]:
            continue
        when = r["first_seen_utc"] if tester else everyone_utc(r["first_seen_utc"], r["released_utc"], wait)
        out[r["store_app_id"]] = {"version": r["available_version"], "when_utc": when, "stopped": bool(r["stopped_utc"])}
    return out


def on_device(db: Database, device_id: int) -> dict:
    """For the panel's laptop page: {"checked_utc", "note", "apps": {app_id: {"installed", "available", "sid"}}}"""
    with db.conn() as c:
        d = c.execute("SELECT updates_checked_utc, updates_note FROM devices WHERE id=?", (device_id,)).fetchone()
        rows = c.execute("SELECT * FROM app_updates WHERE device_id=?", (device_id,)).fetchall()
    return {"checked_utc": d["updates_checked_utc"] if d else None, "note": (d["updates_note"] or "") if d else "",
            "apps": {r["store_app_id"]: {"installed": r["installed_version"], "available": r["available_version"],
                                         "sid": r["user_sid"]} for r in rows}}
