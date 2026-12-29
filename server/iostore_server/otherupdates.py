"""Updates of the apps that are not in the IO Store: everything else winget knows on a laptop.

People install apps in many ways (before the IO Store, from a website, during admin time). With the Microsoft
Store blocked and no admin rights, they could not update them, and asked for admin time just for that. Now each
laptop's agent asks winget once a day, with the IO Store apps' check, which of ALL its installed apps have a newer
version ("winget list --upgrade-available", as SYSTEM: the apps installed for everyone). The IO Store app asks the
same for the apps in the person's own profile, as the person ("--scope user"). The agent sends the list with its
heartbeat (record). IO Store apps are left out: they follow their own rule (updates.py).

IT chooses one rule for all these apps (Settings, App updates; settings key "other_updates"):
    person   the person clicks Update (or Update all) on the IO Store app's Updates page: no approval, no admin
             rights (standard)
    auto     the laptops update them by themselves: test laptops first, the other laptops the days after that
             IT set for IO Store apps (updates.wait_days). A version that fails on a test laptop for a reason that
             does not pass by itself stops for the others, and IT gets an alert. People can still click Update.
    it       only IT updates them, from the panel; people do not see them
and a list of apps that are never updated (hold: winget IDs), for an app that must stay at its version.

An update is a job of kind other_update. The agent runs "winget upgrade --id <id> --exact" as SYSTEM for an app
installed for everyone; for an app in a person's own profile, the person's IO Store app runs it as them (--scope
user), so only while they are signed in. IT can update one app on one laptop, all of a laptop's apps, or one app
on every laptop that has it (from the panel).
"""

from __future__ import annotations

import json
import re
from datetime import timedelta

from . import audit, iconbank, laptopprefs
from .db import Database, now_utc, parse_utc
from .updates import PASSING, everyone_utc, newest, vkey

KEY = "other_updates"
RULES = ("person", "auto", "it")
RULE_TEXT = {"person": "people update them in the IO Store app", "auto": "they update by themselves, test laptops first",
             "it": "only IT updates them, from the panel"}
DEFAULT = {"rule": "person", "hold": []}
HOLD_MAX = 200
ROWS_MAX = 400                 # rows one laptop may report
NAME_MAX = 120
VERSION_MAX = 60
MAX_OPEN = 3                   # automatic updates waiting on one laptop at a time (with the IO Store's own)
RETRY_HOURS = 20
MAX_TRIES = 3
ASK_MAX = 30                   # apps in one Update all
AUTO_BY = "IO Store (automatic update)"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$")
SID_RE = re.compile(r"^s-1-[0-9-]{3,180}$", re.IGNORECASE)
UTC_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
KIND = "other_update"


class OtherUpdatesError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def _words(value, n: int) -> str:
    return " ".join(str(value or "").split())[:n]


# --------------------------------------------------------------------------- settings
def _clean(raw) -> dict:
    out = {"rule": DEFAULT["rule"], "hold": []}
    if isinstance(raw, dict):
        if raw.get("rule") in RULES:
            out["rule"] = raw["rule"]
        seen = set()
        for h in raw.get("hold") if isinstance(raw.get("hold"), list) else []:
            if isinstance(h, str) and ID_RE.match(h.strip()) and h.strip().lower() not in seen:
                seen.add(h.strip().lower())
                out["hold"].append(h.strip())
        out["hold"] = out["hold"][:HOLD_MAX]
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


def _held(rules: dict) -> set[str]:
    return {h.lower() for h in rules["hold"]}


def save_rule(db: Database, rule, actor: str) -> tuple[dict, dict]:
    if rule not in RULES:
        raise OtherUpdatesError("Choose how the apps that are not in the IO Store are updated.")
    old = get(db)
    new = dict(old, rule=rule)
    db.set_setting(KEY, json.dumps(new, sort_keys=True), actor)
    if old != new:
        audit.record(db, "SETTINGS_CHANGED", "Updates of apps that are not in the IO Store: " + RULE_TEXT[rule],
                     actor=actor, details={"was": old["rule"], "now": rule})
        _tell_laptops()
    return old, new


def set_hold(db: Database, winget_id, hold, actor: str) -> dict:
    """IT keeps an app at its version on every laptop (Never update), or lets it update again."""
    wid = str(winget_id or "").strip()
    if not ID_RE.match(wid) or not isinstance(hold, bool):
        raise OtherUpdatesError("Choose the app (its winget ID) and whether it is held.")
    with db.conn() as c:
        rules = from_conn(c)
        name = (c.execute("SELECT name FROM other_updates WHERE wkey=? AND name<>'' LIMIT 1", (wid.lower(),))
                .fetchone() or [wid])[0]
    keep = [h for h in rules["hold"] if h.lower() != wid.lower()]
    if hold:
        if len(keep) >= HOLD_MAX:
            raise OtherUpdatesError(f"At most {HOLD_MAX} apps can be held.")
        keep.append(wid)
    if keep == rules["hold"]:
        return rules
    rules["hold"] = keep
    db.set_setting(KEY, json.dumps(rules, sort_keys=True), actor)
    audit.record(db, "STORE_OTHER_HOLD", (f"{name} is never updated by the IO Store now (held by IT)" if hold
                                          else f"{name} can be updated by the IO Store again"),
                 actor=actor, details={"winget_id": wid, "hold": hold})
    _tell_laptops()
    return rules


def _tell_laptops() -> None:
    from . import live
    live.LIVE.store_changed()          # the laptops and the IO Store apps get the new rules at once


def for_agent(rules: dict | None) -> dict:
    """What the agent and the IO Store app need: the rule and the held apps (lower case IDs)."""
    rules = rules or _clean(None)
    return {"rule": rules["rule"], "hold": sorted(_held(rules))}


# --------------------------------------------------------------------------- what a laptop found
def clean_rows(raw) -> list[dict] | None:
    """The agent's rows: [{"id", "name", "installed", "available", "sid"}]. None when it sent none (an older
    agent: its rows on the server stay as they are)."""
    if not isinstance(raw, list):
        return None
    out, seen = [], set()
    for r in raw[:ROWS_MAX]:
        if not isinstance(r, dict):
            continue
        wid = str(r.get("id") or "").strip()
        sid = str(r.get("sid") or "").strip().lower()
        avail = _words(r.get("available"), VERSION_MAX)
        if not ID_RE.match(wid) or not avail or (sid and not SID_RE.match(sid)) or (wid.lower(), sid) in seen:
            continue
        seen.add((wid.lower(), sid))
        out.append({"id": wid, "sid": sid, "available": avail, "installed": _words(r.get("installed"), VERSION_MAX),
                    "name": _words(r.get("name"), NAME_MAX).rstrip("\u2026").strip() or wid})
    return out


def record(db: Database, device_id: int, raw, checked_utc: str) -> bool:
    """Save the other apps with a newer version on one laptop (a whole new picture). The agent already leaves out
    the IO Store apps the IO Store looks after there; IO Store apps IT holds or that update themselves are left out
    here too (IT said to leave them). True when it changed."""
    rows = clean_rows(raw)
    if rows is None:
        return False
    now = now_utc()
    found = checked_utc if UTC_RE.match(checked_utc or "") else now
    with db.tx() as c:
        store_ids = {str(r[0]).lower() for r in c.execute("SELECT winget_id FROM store_apps WHERE winget_id<>'' AND active=1 "
                                                          "AND update_rule IN ('hold','self')")}
        before = {(r["wkey"], r["user_sid"]): (r["available_version"], r["installed_version"])
                  for r in c.execute("SELECT wkey, user_sid, available_version, installed_version FROM other_updates "
                                     "WHERE device_id=?", (device_id,))}
        keep = [r for r in rows if r["id"].lower() not in store_ids]
        after = {(r["id"].lower(), r["sid"]): (r["available"], r["installed"]) for r in keep}
        if before == after:
            return False
        c.execute("DELETE FROM other_updates WHERE device_id=?", (device_id,))
        for r in keep:
            c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                      "available_version, found_utc) VALUES(?,?,?,?,?,?,?,?)",
                      (device_id, r["id"].lower(), r["id"], r["sid"], r["name"], r["installed"], r["available"],
                       found))
            c.execute("INSERT OR IGNORE INTO other_update_versions(wkey, version, first_seen_utc) VALUES(?,?,?)",
                      (r["id"].lower(), r["available"], now))
    return True


# --------------------------------------------------------------------------- update jobs
def _payload(row, scope_sid: str, actor_kind: str, asked_by: str = "") -> dict:
    return {"winget_id": row["winget_id"], "name": row["name"] or row["winget_id"],
            "scope": "user" if scope_sid else "machine", "user_sid": scope_sid,
            "from": row["installed_version"], "to": row["available_version"], "auto": actor_kind == "auto",
            "asked_by": asked_by[:200], "by": actor_kind}       # by: person, it or auto (rc.30: the laptop's Settings)


def _open(c, device_id: int) -> dict:
    """Updates of other apps waiting or running on a laptop: {(wkey, sid): job id}."""
    out = {}
    for j in c.execute("SELECT id, payload FROM jobs WHERE device_id=? AND kind=? AND status IN ('queued','sent')",
                       (device_id, KIND)):
        p = json.loads(j["payload"] or "{}")
        out[(str(p.get("winget_id") or "").lower(), str(p.get("user_sid") or "").lower())] = j["id"]
    return out


def _new(c, device_id: int, row, actor: str, kind: str = "person", asked_by: str = "") -> int:
    from . import approvals
    return approvals._new_job(c, device_id, KIND, _payload(row, row["user_sid"], kind, asked_by), actor)


def ask_from_person(db: Database, device: dict, data: dict) -> dict:
    """The person clicked Update (or Update all) on the IO Store app's Updates page. An app installed for everyone,
    or one in this person's own profile. No approval: an update changes nothing IT has not allowed.
    data: {"winget_ids": [...], "user": {"upn", "sid", "display_name"}}. Answers which started and which not."""
    from . import approvals, live
    ids = data.get("winget_ids")
    if not isinstance(ids, list) or not ids or len(ids) > ASK_MAX:
        raise OtherUpdatesError(f"Choose 1 to {ASK_MAX} apps to update.")
    with db.tx() as c:
        pid, sid, _acct = approvals._person_for(c, data, device)
        name = (c.execute("SELECT display_name FROM people WHERE id=?", (pid,)).fetchone() or ["the person"])[0]
        rules = from_conn(c)
        # the person turned automatic updates off on this laptop: they decide (IT can't update apps there either)
        mine = laptopprefs.held(laptopprefs.for_device(c, device["id"])) == "auto_off"
        if rules["rule"] == "it" and not mine:
            raise OtherUpdatesError("IT updates these apps itself. Ask IT if you need a newer version now.", 403)
        held = _held(rules)
        tester = bool((c.execute("SELECT store_tester FROM devices WHERE id=?", (device["id"],)).fetchone() or [0])[0])
        busy = _open(c, device["id"])
        made, refused = [], []
        for wid in ids:
            wid = str(wid or "").strip()
            if not ID_RE.match(wid):
                continue
            rows = c.execute("SELECT * FROM other_updates WHERE device_id=? AND wkey=? AND user_sid IN ('', ?) "
                             "ORDER BY user_sid DESC", (device["id"], wid.lower(), sid.lower())).fetchall()
            if not rows:
                refused.append({"winget_id": wid, "why": "It has no newer version on this laptop any more."})
                continue
            row = rows[0]
            if wid.lower() in held:
                refused.append({"winget_id": wid, "why": f"IT keeps {row['name']} at its version."})
                continue
            if (wid.lower(), row["user_sid"]) in busy:
                made.append({"winget_id": wid, "job_id": busy[(wid.lower(), row["user_sid"])], "already": True})
                continue
            v = c.execute("SELECT stopped_utc FROM other_update_versions WHERE wkey=? AND version=?",
                          (row["wkey"], row["available_version"])).fetchone()
            if rules["rule"] == "auto" and v is not None and v["stopped_utc"] and not tester:
                refused.append({"winget_id": wid, "why": f"IT stopped this version of {row['name']} for now: it did "
                                                         "not work on IT's test laptops."})
                continue
            jid = _new(c, device["id"], row, f"{name} (IO Store app)", "person", name)
            busy[(wid.lower(), row["user_sid"])] = jid
            made.append({"winget_id": wid, "job_id": jid, "name": row["name"], "to": row["available_version"]})
    started = [m for m in made if not m.get("already")]
    if started:
        names = ", ".join(f"{m['name']} {m['to']}" for m in started[:10]) + (" ..." if len(started) > 10 else "")
        audit.record(db, "STORE_OTHER_UPDATE_ASKED", f"{name} asked to update {names} on {device['name']} (IO Store app)",
                     actor=f"{name} (IO Store app)", device_id=device["id"], person_id=pid,
                     details={"jobs": [m["job_id"] for m in started], "apps": [m["winget_id"] for m in started]})
        live.LIVE.device(device["id"])
    return {"ok": True, "started": made, "refused": refused}


def update_by_it(db: Database, device_id, winget_ids, actor: str) -> dict:
    """IT updates other apps on one laptop (the laptop's page): the apps named, or every one ("all")."""
    from . import live
    did = device_id if isinstance(device_id, int) and not isinstance(device_id, bool) else None
    with db.tx() as c:
        dev = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (did or 0,)).fetchone()
        if dev is None:
            raise OtherUpdatesError("This laptop does not exist or was removed.", 404)
        if laptopprefs.held(laptopprefs.read(dev["prefs_json"])) == "auto_off":
            raise OtherUpdatesError("The person turned automatic updates off on this laptop (IO Store app, Settings), "
                                    "so IT can't update apps there. They update them on the Updates page.", 409)
        held = _held(from_conn(c))
        rows = c.execute("SELECT * FROM other_updates WHERE device_id=? ORDER BY lower(name)", (dev["id"],)).fetchall()
        if winget_ids != "all":
            if not isinstance(winget_ids, list) or not winget_ids:
                raise OtherUpdatesError("Choose the apps to update.")
            want = {str(w).strip().lower() for w in winget_ids[:ASK_MAX]}
            rows = [r for r in rows if r["wkey"] in want]
        if not rows:
            raise OtherUpdatesError("This laptop has no newer version of these apps (any more).", 404)
        busy = _open(c, dev["id"])
        made, held_names = [], []
        for r in rows:
            if r["wkey"] in held:
                held_names.append(r["name"])
                continue
            if (r["wkey"], r["user_sid"]) in busy:
                continue
            made.append({"job_id": _new(c, dev["id"], r, actor, "it", actor), "name": r["name"],
                         "to": r["available_version"]})
    if made:
        audit.record(db, "STORE_OTHER_UPDATE_ASKED", f"{actor} asked to update "
                     + ", ".join(f"{m['name']} {m['to']}" for m in made[:10]) + (" ..." if len(made) > 10 else "")
                     + f" on {dev['name']}", actor=actor, device_id=dev["id"], person_id=dev["person_id"],
                     details={"jobs": [m["job_id"] for m in made]})
        live.LIVE.device(dev["id"])
    elif held_names:
        raise OtherUpdatesError("IT holds " + ", ".join(held_names[:5]) + ": allow its updates first (IO Store page, "
                                "Other apps).", 409)
    return {"ok": True, "jobs": len(made), "held": held_names}


def update_everywhere(db: Database, winget_id, actor: str) -> dict:
    """IT updates one other app on every laptop that has a newer version of it (IO Store page, Other apps)."""
    from . import live
    wid = str(winget_id or "").strip()
    if not ID_RE.match(wid):
        raise OtherUpdatesError("Choose the app (its winget ID).")
    with db.tx() as c:
        if wid.lower() in _held(from_conn(c)):
            raise OtherUpdatesError("This app is held: allow its updates first.", 409)
        rows = c.execute("SELECT u.*, d.prefs_json AS dev_prefs FROM other_updates u JOIN devices d ON d.id=u.device_id "
                         "WHERE u.wkey=? AND d.status='active'", (wid.lower(),)).fetchall()
        if not rows:
            raise OtherUpdatesError("No laptop has a newer version of this app (any more).", 404)
        made, devices, skipped = 0, set(), set()
        for r in rows:
            if laptopprefs.held(laptopprefs.read(r["dev_prefs"])) == "auto_off":
                skipped.add(r["device_id"])        # the person turned automatic updates off there
                continue
            if (r["wkey"], r["user_sid"]) in _open(c, r["device_id"]):
                continue
            _new(c, r["device_id"], r, actor, "it", actor)
            made += 1
            devices.add(r["device_id"])
    name = rows[0]["name"] or wid
    audit.record(db, "STORE_OTHER_UPDATE_ASKED", f"{actor} asked to update {name} on every laptop that has an older "
                 f"version ({made} update{'s' if made != 1 else ''}"
                 + (f"; {len(skipped)} laptop{'s' if len(skipped) != 1 else ''} with automatic updates turned off by "
                    "their person left out" if skipped else "") + ")", actor=actor,
                 details={"winget_id": wid, "jobs": made, "auto_off": len(skipped)})
    for d in devices:
        live.LIVE.device(d)
    return {"ok": True, "jobs": made, "laptops": len(devices), "auto_off": len(skipped)}


def release(db: Database, winget_id, version, actor: str) -> dict:
    """IT gives a version of an other app to every laptop now (automatic rule: sooner than the wait, or after it
    was stopped)."""
    wid = str(winget_id or "").strip().lower()
    version = str(version or "").strip()[:VERSION_MAX]
    with db.tx() as c:
        v = c.execute("SELECT * FROM other_update_versions WHERE wkey=? AND version=?", (wid, version)).fetchone()
        if v is None:
            raise OtherUpdatesError("No laptop found this version of the app.", 404)
        c.execute("UPDATE other_update_versions SET released_utc=?, released_by=?, stopped_utc=NULL, stopped_note=NULL "
                  "WHERE wkey=? AND version=?", (now_utc(), actor, wid, version))
        name = (c.execute("SELECT name FROM other_updates WHERE wkey=? LIMIT 1", (wid,)).fetchone() or [wid])[0]
    audit.record(db, "STORE_OTHER_UPDATE_RELEASED", f"{name} {version} given to every laptop now"
                 + (" (it had been stopped)" if v["stopped_utc"] else ""), actor=actor,
                 details={"winget_id": wid, "version": version})
    _tell_laptops()
    return {"ok": True}


# --------------------------------------------------------------------------- automatic updates
def _attempts(c, device_id: int, since: str) -> dict:
    out: dict = {}
    for j in c.execute("SELECT json_extract(payload,'$.winget_id') AS wid, json_extract(payload,'$.user_sid') AS sid, "
                       "json_extract(payload,'$.to') AS ver, status, created_utc FROM jobs WHERE device_id=? AND kind=? "
                       "AND created_by=? AND created_utc > ?", (device_id, KIND, AUTO_BY, since)):
        a = out.setdefault((str(j["wid"] or "").lower(), str(j["sid"] or "").lower(), j["ver"]), {"fails": 0, "last": ""})
        if j["status"] in ("failed", "cancelled"):
            a["fails"] += 1
        a["last"] = max(a["last"], j["created_utc"])
    return out


def plan(db: Database, device_id: int, signed_sid: str = "", open_auto: int = 0) -> list[int]:
    """With the automatic rule: make the updates this laptop should do now (called with each heartbeat, after the
    IO Store apps' own). open_auto: automatic updates of IO Store apps already waiting. Returns the job ids."""
    from . import updates
    now = now_utc()
    nowdt = parse_utc(now)
    with db.conn() as c:
        rules = from_conn(c)
        if rules["rule"] != "auto":
            return []
        dev = c.execute("SELECT id, store_tester, status FROM devices WHERE id=?", (device_id,)).fetchone()
        if dev is None or dev["status"] != "active":
            return []
        rows = c.execute("SELECT u.*, v.first_seen_utc, v.released_utc, v.stopped_utc FROM other_updates u "
                         "LEFT JOIN other_update_versions v ON v.wkey=u.wkey AND v.version=u.available_version "
                         "WHERE u.device_id=? ORDER BY lower(u.name)", (device_id,)).fetchall()
        if not rows:
            return []
        busy = _open(c, device_id)
        waiting = c.execute("SELECT COUNT(*) FROM jobs WHERE device_id=? AND created_by=? AND status IN "
                            "('queued','sent')", (device_id, AUTO_BY)).fetchone()[0]
        tries = _attempts(c, device_id, (nowdt - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        wait = updates.from_conn(c)["wait_days"]
    held = _held(rules)
    tester = bool(dev["store_tester"])
    room = MAX_OPEN - max(waiting, open_auto)
    due = []
    for r in rows:
        if room - len(due) <= 0:
            break
        if r["wkey"] in held or (r["wkey"], r["user_sid"]) in busy or r["stopped_utc"] or not r["first_seen_utc"]:
            continue
        if r["user_sid"] and r["user_sid"].lower() != (signed_sid or "").lower():
            continue                    # only in a person's own profile: their IO Store app updates it, as them
        if not tester and now < everyone_utc(r["first_seen_utc"], r["released_utc"], wait):
            continue
        t = tries.get((r["wkey"], r["user_sid"], r["available_version"]))
        if t and (t["fails"] >= MAX_TRIES or (nowdt - parse_utc(t["last"])) < timedelta(hours=RETRY_HOURS)):
            continue
        due.append(r)
    made = []
    for r in due:
        with db.tx() as c:
            made.append(_new(c, device_id, r, AUTO_BY, "auto"))
    return made


def after_job(db: Database, device: dict, payload: dict, ok: bool, message: str, details: dict,
              org: str = "Info Origin") -> None:
    """An update of an other app finished. Done: the laptop is up to date for that app. An automatic update that
    failed on a test laptop for a reason that does not pass by itself stops that version for the other laptops."""
    wkey = str(payload.get("winget_id") or "").lower()
    sid = str(payload.get("user_sid") or "").lower()
    if not wkey:
        return
    if ok:
        old = str(payload.get("from") or "")
        with db.tx() as c:
            c.execute("DELETE FROM other_updates WHERE device_id=? AND wkey=? AND user_sid=?", (device["id"], wkey, sid))
            if old:     # the same install listed twice (for everyone, and in a person's list): both rows go
                c.execute("DELETE FROM other_updates WHERE device_id=? AND wkey=? AND installed_version=? AND "
                          + ("user_sid=''" if sid else "user_sid<>''"), (device["id"], wkey, old))
        return
    problem = str(details.get("problem") or "")
    version = str(payload.get("to") or "")
    if not payload.get("auto") or problem in PASSING or not version:
        return
    with db.tx() as c:
        dev = c.execute("SELECT name, store_tester FROM devices WHERE id=?", (device["id"],)).fetchone()
        if dev is None or not dev["store_tester"]:
            return
        v = c.execute("SELECT stopped_utc FROM other_update_versions WHERE wkey=? AND version=?", (wkey, version)).fetchone()
        if v is None or v["stopped_utc"]:
            return
        note = f"It did not work on the test laptop {dev['name']}: {message or 'no reason given'}"[:400]
        c.execute("UPDATE other_update_versions SET stopped_utc=?, stopped_note=? WHERE wkey=? AND version=?",
                  (now_utc(), note, wkey, version))
    name = str(payload.get("name") or wkey)
    summary = f"Update of {name} to {version} stopped: it did not work on the test laptop {dev['name']}"
    audit.record(db, "STORE_OTHER_UPDATE_STOPPED", summary, severity="alert", actor="IO Store",
                 details={"winget_id": wkey, "version": version, "laptop": dev["name"], "problem": problem,
                          "message": (message or "")[:300]},
                 teams={"title": summary, "text": "The other laptops keep their version. Look at it in the panel "
                        "(IO Store, Other apps). When it is fine, click Give to everyone now.",
                        "facts": [("Laptop", dev["name"])], "org": org})


# --------------------------------------------------------------------------- what the panel and the app show
MAX_LISTED = 300          # laptops listed under each app on the panel's IO Store page


def summary(db: Database) -> dict:
    """For the panel's IO Store page: each other app with a newer version on some laptop.
    {"rule", "hold": [...], "apps": [{"winget_id", "name", "version", "laptops", "updating", "held",
    "first_seen_utc", "everyone_utc", "stopped_utc", "stopped_note", "versions": {installed: laptops},
    "devices": [{"id", "name", "person", "installed"}] (rc.48: which laptops, at most MAX_LISTED)}]}"""
    with db.conn() as c:
        rules = from_conn(c)
        from . import updates
        wait = updates.from_conn(c)["wait_days"]
        rows = c.execute("SELECT u.wkey, u.winget_id, u.name, u.installed_version, u.available_version, u.device_id, "
                         "d.name AS device_name, p.display_name AS person "
                         "FROM other_updates u JOIN devices d ON d.id=u.device_id "
                         "LEFT JOIN people p ON p.id=d.person_id WHERE d.status='active'").fetchall()
        versions = {(r["wkey"], r["version"]): dict(r) for r in c.execute("SELECT * FROM other_update_versions")}
        in_store = {str(r["winget_id"]).lower(): r["name"] for r in c.execute(
            "SELECT name, winget_id FROM store_apps WHERE winget_id<>'' AND active=1")}
        icons = iconbank.for_names(c, [r["name"] for r in rows])
        updating: dict = {}
        for j in c.execute("SELECT payload FROM jobs WHERE kind=? AND status IN ('queued','sent')", (KIND,)):
            k = str(json.loads(j["payload"] or "{}").get("winget_id") or "").lower()
            updating[k] = updating.get(k, 0) + 1
    held = _held(rules)
    apps: dict = {}
    for r in rows:
        a = apps.setdefault(r["wkey"], {"winget_id": r["winget_id"], "name": r["name"] or r["winget_id"],
                                        "found": {}, "devices": set(), "installed": {}, "listed": {}})
        a["found"][r["available_version"]] = a["found"].get(r["available_version"], 0) + 1
        a["devices"].add(r["device_id"])
        seen = a["listed"].setdefault(r["device_id"], {"id": r["device_id"], "name": r["device_name"] or "",
                                                       "person": r["person"] or "", "installed": []})
        if (r["installed_version"] or "?") not in seen["installed"]:
            seen["installed"].append(r["installed_version"] or "?")
        iv = r["installed_version"] or "?"
        a["installed"][iv] = a["installed"].get(iv, 0) + 1
        if len(r["name"] or "") > len(a["name"]) and not r["name"].endswith("\u2026"):
            a["name"] = r["name"]
    out = []
    for k, a in apps.items():
        ver = newest(a["found"])
        v = versions.get((k, ver)) or {}
        out.append({"winget_id": a["winget_id"], "name": a["name"], "version": ver, "laptops": len(a["devices"]),
                    "updating": updating.get(k, 0), "held": k in held, "store_app": in_store.get(k, ""),
                    "icon_sha256": iconbank.icon_of(icons, a["name"]),
                    "installed": dict(sorted(a["installed"].items(), key=lambda x: vkey(x[0]), reverse=True)[:6]),
                    "first_seen_utc": v.get("first_seen_utc"),
                    "everyone_utc": everyone_utc(v["first_seen_utc"], v.get("released_utc"), wait) if v else None,
                    "stopped_utc": v.get("stopped_utc"), "stopped_note": v.get("stopped_note") or "",
                    "devices": [{**d, "installed": ", ".join(sorted(d["installed"], key=vkey, reverse=True))}
                                for d in sorted(a["listed"].values(), key=lambda d: d["name"].lower())][:MAX_LISTED]})
    out.sort(key=lambda x: (-x["laptops"], x["name"].lower()))
    return {"rule": rules["rule"], "hold": rules["hold"], "wait_days": wait, "apps": out}


def on_device(db: Database, device_id: int) -> dict:
    """For the panel's laptop page: the other apps with a newer version there, with updates running and how the
    last one ended. {"rule", "rows": [{"winget_id", "name", "installed", "available", "sid", "held", "busy",
    "last"}]}"""
    with db.conn() as c:
        rules = from_conn(c)
        rows = c.execute("SELECT * FROM other_updates WHERE device_id=? ORDER BY lower(name)", (device_id,)).fetchall()
        icons = iconbank.for_names(c, [r["name"] for r in rows])
        busy, last = {}, {}
        for j in c.execute("SELECT payload, status, result, finished_utc, details FROM jobs WHERE device_id=? "
                           "AND kind=? ORDER BY id", (device_id, KIND)):
            p = json.loads(j["payload"] or "{}")
            k = (str(p.get("winget_id") or "").lower(), str(p.get("user_sid") or "").lower())
            if j["status"] in ("queued", "sent"):
                from .approvals import waits_for_close
                busy[k] = "waiting" if j["status"] == "sent" and waits_for_close(j["details"]) else j["status"]
            elif j["status"] in ("done", "failed", "cancelled"):
                last[k] = {"ok": j["status"] == "done", "result": j["result"] or "", "utc": j["finished_utc"],
                           "to": p.get("to")}
    held = _held(rules)
    return {"rule": rules["rule"], "rows": [{
        "winget_id": r["winget_id"], "name": r["name"] or r["winget_id"], "installed": r["installed_version"],
        "available": r["available_version"], "sid": r["user_sid"], "held": r["wkey"] in held,
        "icon_sha256": iconbank.icon_of(icons, r["name"]),
        "busy": busy.get((r["wkey"], r["user_sid"])), "last": last.get((r["wkey"], r["user_sid"]))}
        for r in rows]}


def for_laptop(db: Database, device_id: int | None) -> dict:
    """For the IO Store app on one laptop (through its agent): the rule, the held apps, and per app with a newer
    version found here: when this laptop gets it by itself (automatic rule) and whether IT stopped it.
    {"rule", "hold": [...], "rows": {"<id lower>|<sid>": {"version", "when_utc", "stopped"}}}"""
    with db.conn() as c:
        rules = from_conn(c)
        out = {"rule": rules["rule"], "hold": sorted(_held(rules)), "rows": {}}
        if not device_id:
            return out
        from . import updates
        wait = updates.from_conn(c)["wait_days"]
        dev = c.execute("SELECT store_tester FROM devices WHERE id=?", (device_id,)).fetchone()
        rows = c.execute("SELECT u.wkey, u.user_sid, u.available_version, v.first_seen_utc, v.released_utc, "
                         "v.stopped_utc FROM other_updates u LEFT JOIN other_update_versions v ON v.wkey=u.wkey AND "
                         "v.version=u.available_version WHERE u.device_id=?", (device_id,)).fetchall()
    tester = bool(dev and dev["store_tester"])
    for r in rows:
        if not r["first_seen_utc"]:
            continue
        when = r["first_seen_utc"] if tester else everyone_utc(r["first_seen_utc"], r["released_utc"], wait)
        out["rows"][f"{r['wkey']}|{r['user_sid']}"] = {"version": r["available_version"], "when_utc": when,
                                                       "stopped": bool(r["stopped_utc"]) and not tester}
    return out
