"""Requests from employees, IT's decisions, the work sent to each laptop's agent, and admin time.

    request (from the employee, through the agent)        kind: app, admin_time, suggestion, uninstall
      (uninstall: an app on the laptop that is not from the IO Store and is installed for all users, so
       removing it needs admin rights; IT approves, then the agent uninstalls it silently as SYSTEM)
      waiting  -> approved by IT -> job for the agent -> done (ok or not)
               -> denied by IT (with a note the person sees)
               -> expired (the laptop did not pick up the job in time)
    an app that needs no approval is approved by the store itself and installs at once.

    uninstall (an IO Store app, from the IO Store app or by IT in the panel): no request and no approval,
      only a job; IT can mark an app as one people may not uninstall themselves.

    job (for one laptop)                                 kind: install, uninstall, admin_on, admin_off, check
      queued -> sent (the agent fetched it) -> done or failed
      a job not fetched before valid_until is cancelled; a fetched job with no answer fails after a while.

    admin time
      admin_on adds the person's Windows account to Administrators for the minutes IT gave (IT can give
      less or more than the person asked for, up to the longest the rules allow: admintime.py).
      The agent ends it by itself when the time is up (also without network) and removes everyone
      who was added during it. IT can change the time left while it runs (admin_change: more time, or
      less) and end it early (admin_off).
"""

from __future__ import annotations

import json
from datetime import timedelta

from . import admintime, audit, otherupdates, requestrules, store, updates
from .db import Database, now_utc, parse_utc, utc_in


def utc_ok(text: str) -> bool:
    try:
        return bool(text) and parse_utc(text) is not None
    except (ValueError, TypeError):
        return False

ADMIN_REQUESTS_MAX_SETTING = admintime.PER_DAY_MAX   # the standard asks a day are in the rules (admintime.py)
JOB_VALID_HOURS = {"install": 24, "uninstall": 24, "admin_on": 4, "admin_off": 24, "admin_change": 4, "check": 1,
                   "winget_check": 1, "other_update": 24}
SENT_TIMEOUT_MINUTES = {"install": 120, "uninstall": 60, "admin_on": 20, "admin_off": 20, "admin_change": 20,
                        "check": 10, "winget_check": 30, "other_update": 120}
JOB_WHAT = {"install": "install", "uninstall": "uninstall", "admin_on": "admin time", "admin_off": "ending admin time",
            "admin_change": "changing admin time", "check": "check", "winget_check": "check of a winget ID",
            "other_update": "update"}
KIND_TEXT = {"app": "App", "admin_time": "Admin time", "suggestion": "Suggested app", "uninstall": "Uninstall"}

WAIT_CLOSE_DAYS = 31     # an update waiting for its app to close (the laptop keeps it): failed after this long
STATUS_TEXT = {"waiting": "Waiting", "approved": "Approved, waiting for the laptop", "denied": "Denied",
               "cancelled": "Cancelled", "expired": "Expired", "done": "Done"}


class RequestError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "bad_request"):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def _text(data: dict, key: str, max_len: int) -> str:
    v = data.get(key, "")
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise RequestError(f"{key} must be text.")
    v = " ".join(v.split())
    return v[:max_len]


def _person_for(c, data: dict, device: dict) -> tuple[int, str, str]:
    """The person asking: the work account the agent says is signed in. Returns (person_id, sid, account)."""
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    upn = str(user.get("upn") or "").strip().lower()[:200]
    sid = str(user.get("sid") or "").strip()[:200]
    account = str(user.get("account") or "").strip()[:200]
    if "@" not in upn:
        raise RequestError("Nobody with a work account is signed in on this laptop.", 400, "no_user")
    p = c.execute("SELECT id FROM people WHERE upn=?", (upn,)).fetchone()
    if p is None:
        now = now_utc()
        name = str(user.get("display_name") or "").strip()[:200] or upn.split("@")[0]
        pid = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                            (upn, name, now, now)).lastrowid)
    else:
        pid = p["id"]
    return pid, sid, account


def _new_job(c, device_id: int, kind: str, payload: dict, actor: str, request_id: int | None = None,
             session_id: int | None = None) -> int:
    return int(c.execute(
        "INSERT INTO jobs(device_id, kind, request_id, admin_session_id, payload, status, created_utc, created_by, "
        "valid_until_utc) VALUES(?,?,?,?,?,'queued',?,?,?)",
        (device_id, kind, request_id, session_id, json.dumps(payload), now_utc(), actor,
         utc_in(hours=JOB_VALID_HOURS[kind]))).lastrowid)


def _local_midnight_utc() -> str:
    """Midnight of today in the server's time zone (the production server is set to India time), as UTC text."""
    from datetime import datetime, timezone
    local = datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def admin_today(c, person) -> dict:
    """How many times the person asked for admin time today, and how many times they may.
    Every request counts (also ones that were cancelled or refused)."""
    limit = person["admin_requests_per_day"] or admintime.from_conn(c)["per_day"]
    used = c.execute("SELECT COUNT(*) FROM requests WHERE person_id=? AND kind='admin_time' AND source='person' "
                     "AND created_utc >= ?", (person["id"], _local_midnight_utc())).fetchone()[0]
    return {"limit": int(limit), "used": int(used), "left": max(0, int(limit) - int(used)),
            "standard": person["admin_requests_per_day"] is None, "allowed": bool(person["admin_time_allowed"])}


def _active_session(c, device_id: int) -> dict | None:
    r = c.execute("SELECT * FROM admin_sessions WHERE device_id=? AND ended_utc IS NULL AND ends_utc > ? "
                  "ORDER BY id DESC LIMIT 1", (device_id, now_utc())).fetchone()
    return dict(r) if r else None


FLAG_TEXT = {"outside_hours": "Sent outside office hours", "health": "Laptop has a security problem",
             "licences": "All licences are in use"}


def _app_needs_approval(c, data: dict) -> bool:
    app_id = data.get("store_app_id")
    if not isinstance(app_id, int) or isinstance(app_id, bool):
        return False
    row = c.execute("SELECT needs_approval FROM store_apps WHERE id=?", (app_id,)).fetchone()
    return bool(row and row["needs_approval"]) or store.licences_full(c, app_id)[0]


def installed_here(c, device_id: int, app_id) -> bool:
    """Whether this IO Store app is on this laptop: the laptop says so (its last report), or it was installed here
    from the IO Store before. An update of an app that is on the laptop needs no new approval."""
    if not isinstance(app_id, int) or isinstance(app_id, bool):
        return False
    d = c.execute("SELECT store_installed_json FROM devices WHERE id=?", (device_id,)).fetchone()
    if any(i["app_id"] == app_id and i.get("present") for i in _store_items(d["store_installed_json"] if d else None)):
        return True
    return c.execute("SELECT 1 FROM requests WHERE kind='app' AND device_id=? AND store_app_id=? AND status='done' "
                     "AND ok=1 LIMIT 1", (device_id, app_id)).fetchone() is not None


def health_off(c, device_id: int) -> list[str]:
    """What is off on the laptop now (Defender, BitLocker, Firewall), from its last health report."""
    from .agentapi import _health_flags
    row = c.execute("SELECT health_json FROM devices WHERE id=?", (device_id,)).fetchone()
    try:
        h = json.loads(row["health_json"] or "{}") if row else {}
    except (ValueError, TypeError):
        h = {}
    return [k for k, v in _health_flags(h if isinstance(h, dict) else {}).items() if v is False]


def _gate(c, rules: dict, device: dict, kind: str, needs_it: bool, data: dict) -> dict:
    """Office hours, ticket number, the rules to accept and the laptop's health, for a request to IT.
    Returns the ticket, the marks for IT and what goes in the log; raises RequestError when it is refused."""
    flags, extra = [], {}
    if rules["hours_on"] and not requestrules.in_hours(rules):
        if rules["outside"] == "block":
            raise RequestError(f"Requests to IT can be sent in office hours: {requestrules.hours_text(rules)}.",
                               403, "outside_hours")
        flags.append("outside_hours")
    try:
        ticket = requestrules.check_ticket(rules, data.get("ticket"))
    except ValueError as exc:
        raise RequestError(str(exc), 400, "ticket_needed") from None
    if rules["conduct"]:
        if data.get("accepted") is not True or data.get("conduct_version") != requestrules.conduct_version(rules):
            raise RequestError("Read and accept IT's rules first. Close and open the IO Store app if you do not see "
                               "them.", 400, "rules_not_accepted")
        extra["rules_accepted"] = requestrules.conduct_version(rules)
    if kind == "admin_time":
        action = admintime.from_conn(c)["health"]
        off = health_off(c, device["id"]) if action != "off" else []
        if off:
            what = ", ".join(off)
            if action == "block":
                raise RequestError(f"Admin time can't be given while {what} {'is' if len(off) == 1 else 'are'} off on "
                                   "this laptop. Contact IT to fix it first.", 403, "health")
            flags.append("health")
            extra["health_off"] = off
    return {"ticket": ticket, "flags": flags, "extra": extra}


def self_request(c, actor_email: str, person_id) -> bool:
    """Is the IT account deciding the person who asked (same work email)? Nobody approves their own request."""
    email = (actor_email or "").strip().lower()
    if not email or not person_id:
        return False
    row = c.execute("SELECT upn FROM people WHERE id=?", (person_id,)).fetchone()
    return bool(row and (row["upn"] or "").strip().lower() == email)


# --------------------------------------------------------------------------- requests from the agent
def create_from_agent(db: Database, device: dict, data: dict, org: str = "Info Origin") -> dict:
    kind = data.get("kind")
    if kind not in KIND_TEXT:
        raise RequestError("kind must be app, admin_time, suggestion or uninstall.")
    reason = _text(data, "reason", 500)
    to_log = []
    with db.tx() as c:
        pid, sid, account = _person_for(c, data, device)
        person = c.execute("SELECT * FROM people WHERE id=?", (pid,)).fetchone()
        now = now_utc()
        rules = requestrules.from_conn(c)
        if rules["paused"]:
            raise RequestError(requestrules.pause_text(rules), 403, "paused")
        # an update of an app that is already on this laptop (the IO Store app's Updates page): no new approval
        update = kind == "app" and data.get("update") is True and installed_here(c, device["id"], data.get("store_app_id"))
        needs_it = kind in ("admin_time", "uninstall") or (kind == "app" and not update and _app_needs_approval(c, data))
        gate = _gate(c, rules, device, kind, needs_it, data) if needs_it else {"ticket": "", "flags": [], "extra": {}}
        if kind == "uninstall":
            key = str(data.get("entry_key") or "").strip().lower()
            entry = _machine_entry(c, device["id"], key)
            if entry is None:
                raise RequestError("This app is not in this laptop's list of apps for all users. Refresh the IO Store "
                                   "app and try again.", 404, "no_entry")
            if c.execute("SELECT 1 FROM requests WHERE kind='uninstall' AND device_id=? AND entry_key=? "
                         "AND status IN ('waiting','approved')", (device["id"], key)).fetchone():
                raise RequestError(f"You already asked IT to uninstall {entry['name']} on this laptop.", 409, "already_asked")
            rid = int(c.execute(
                "INSERT INTO requests(kind, person_id, device_id, app_name, reason, status, created_utc, user_sid, "
                "user_account, entry_key, ticket, flags) VALUES('uninstall',?,?,?,?,'waiting',?,?,?,?,?,?)",
                (pid, device["id"], entry["name"], reason, now, sid, account, key, gate["ticket"],
                 ",".join(gate["flags"]))).lastrowid)
            app = None
            summary = f"{person['display_name']} asked IT to uninstall {entry['name']}"
        elif kind == "app":
            app_id = data.get("store_app_id")
            if not isinstance(app_id, int):
                raise RequestError("store_app_id must be a number.")
            app = c.execute("SELECT * FROM store_apps WHERE id=? AND active=1", (app_id,)).fetchone()
            tester = c.execute("SELECT store_tester FROM devices WHERE id=?", (device["id"],)).fetchone()
            if app is None or not store.visible_to(app, bool(tester and tester["store_tester"])):
                raise RequestError("This app is not in the IO Store.", 404, "no_app")
            if c.execute("SELECT 1 FROM requests WHERE kind='app' AND person_id=? AND device_id=? AND store_app_id=? "
                         "AND status IN ('waiting','approved')", (pid, device["id"], app_id)).fetchone():
                raise RequestError(f"You already asked for {app['name']} on this laptop.", 409, "already_asked")
            full, used, bought = store.licences_full(c, app_id)
            ask_it = (bool(app["needs_approval"]) or full) and not update
            if full and not update:
                gate["flags"] = list(gate["flags"]) + ["licences"]
                if not app["needs_approval"] and len(reason) < 5:
                    reason = (reason + " " if reason else "") + f"(all {bought} licences are in use: {used} laptops)"
            if ask_it and len(reason) < 5:
                raise RequestError(f"{app['name']} needs IT approval. Write why you need it.", 400, "reason_needed")
            if update and not reason:
                reason = f"Update to version {app['version']}" if app["version"] else "Update"
            status = "waiting" if ask_it else "approved"
            rid = int(c.execute(
                "INSERT INTO requests(kind, person_id, device_id, store_app_id, app_name, reason, status, created_utc, "
                "decided_utc, decided_by, user_sid, user_account, ticket, flags) VALUES('app',?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pid, device["id"], app_id, app["name"], reason, status, now,
                 None if ask_it else now,
                 None if ask_it else ("IO Store (update)" if update else "IO Store (no approval needed)"),
                 sid, account, gate["ticket"], ",".join(gate["flags"]))).lastrowid)
            summary = (f"{person['display_name']} asked for {app['name']}" if ask_it
                       else f"{person['display_name']} is updating {app['name']} from the IO Store" if update
                       else f"{person['display_name']} is installing {app['name']} from the IO Store")
        elif kind == "admin_time":
            minutes = data.get("minutes")
            ask = admintime.from_conn(c)["ask"]
            if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes not in ask:
                raise RequestError("You can ask for " + ", ".join(admintime.text(m) for m in ask)
                                   + " of admin time. Close and open the IO Store app to see the lengths IT set.",
                                   400, "bad_minutes")
            if not person["admin_time_allowed"]:
                raise RequestError("Admin time is turned off for you. Ask IT.", 403, "admin_time_off")
            today = admin_today(c, person)
            if today["left"] <= 0:
                raise RequestError(f"You can ask for admin time {today['limit']} times a day, and you have asked "
                                   f"{today['used']} times today. You can ask again tomorrow; if you need it sooner, "
                                   "contact IT.", 403, "daily_limit")
            if len(reason) < 5:
                raise RequestError("Write what you need admin time for.", 400, "reason_needed")
            if _active_session(c, device["id"]):
                raise RequestError("Admin time is already running on this laptop.", 409, "admin_time_running")
            if c.execute("SELECT 1 FROM requests WHERE kind='admin_time' AND device_id=? "
                         "AND status IN ('waiting','approved')", (device["id"],)).fetchone():
                raise RequestError("You already asked for admin time on this laptop.", 409, "already_asked")
            rid = int(c.execute(
                "INSERT INTO requests(kind, person_id, device_id, minutes_asked, reason, status, created_utc, user_sid, "
                "user_account, ticket, flags) VALUES('admin_time',?,?,?,?,'waiting',?,?,?,?,?)",
                (pid, device["id"], minutes, reason, now, sid, account, gate["ticket"],
                 ",".join(gate["flags"]))).lastrowid)
            app = None
            summary = f"{person['display_name']} asked for {admintime.text(minutes)} of admin time"
        else:
            name = _text(data, "app_name", 100)
            if len(name) < 2:
                raise RequestError("Write the name of the app.", 400, "name_needed")
            if c.execute("SELECT 1 FROM requests WHERE kind='suggestion' AND person_id=? AND lower(app_name)=lower(?) "
                         "AND status='waiting'", (pid, name)).fetchone():
                raise RequestError(f"You already suggested {name}.", 409, "already_asked")
            rid = int(c.execute(
                "INSERT INTO requests(kind, person_id, device_id, app_name, reason, status, created_utc, user_sid, "
                "user_account) VALUES('suggestion',?,?,?,?,'waiting',?,?,?)",
                (pid, device["id"], name, reason, now, sid, account)).lastrowid)
            app = None
            summary = f"{person['display_name']} suggested an app for the IO Store: {name}"
    if kind == "app" and app is not None and status == "approved":
        full = store.get_app(db, app["id"])
        payload = store.job_payload(full, sid, update=update)
        with db.tx() as c:
            if update:                    # what the laptop's update check found, for the log and the history
                own = (sid or "").lower() if full.get("scope") == "user" else ""
                f = c.execute("SELECT installed_version, available_version FROM app_updates WHERE device_id=? AND "
                              "store_app_id=? AND user_sid IN (?, '') ORDER BY user_sid DESC LIMIT 1",
                              (device["id"], app["id"], own)).fetchone()
                payload["update"] = {"from": f["installed_version"] if f else "",
                                     "to": (f["available_version"] if f else "") or full.get("version") or "",
                                     "auto": False}
            jid = _new_job(c, device["id"], "install", payload, "IO Store", request_id=rid)
            c.execute("UPDATE requests SET job_id=? WHERE id=?", (jid, rid))
    to_log.append(("REQUEST_SENT", summary))
    teams = None
    if needs_it:
        # Teams only when the request rules say so; an email when email alerts are on for requests (mailer.wanted)
        facts = [("Person", person["display_name"]), ("Laptop", device["name"]), ("Why", reason or "-")]
        if gate["ticket"]:
            facts.append(("Ticket", gate["ticket"]))
        facts += [(FLAG_TEXT[f], "yes") for f in gate["flags"] if f in FLAG_TEXT]
        teams = {"title": summary, "text": "Open the admin panel, Approvals, to decide.", "facts": facts, "org": org,
                 "kind": "request", "to_teams": bool(rules["teams_new"])}
    for type_, text in to_log:
        audit.record(db, type_, text, actor=f"{person['display_name']} (IO Store app)", device_id=device["id"],
                     person_id=pid, details={"request_id": rid, "kind": kind, "reason": reason,
                                             "ticket": gate["ticket"] or None, "flags": gate["flags"] or None,
                                             **gate["extra"]}, teams=teams)
    return {"ok": True, "request": request_public(db, rid)}


def list_for_agent(db: Database, device: dict, data: dict) -> dict:
    """The signed-in person's requests on this laptop in the last 30 days, and how many times they may still
    ask for admin time today (for the employee app)."""
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    upn = str(user.get("upn") or "").strip().lower()
    with db.conn() as c:
        p = c.execute("SELECT * FROM people WHERE upn=?", (upn,)).fetchone() if "@" in upn else None
        today = admin_today(c, p) if p is not None else None
    if p is None:
        return {"ok": True, "rows": [], "admin_today": None}
    rows = [r for r in list_requests(db, "", person_id=p["id"], device_id=device["id"], limit=50)
            if r["created_utc"] >= utc_in(days=-30)]
    keep = ("id", "kind", "kind_text", "store_app_id", "app_name", "minutes_asked", "minutes_given", "reason", "status",
            "status_text", "ok", "result", "created_utc", "decided_utc", "decision_note", "job_status", "entry_key",
            "source", "ticket", "update")
    out = [{k: r[k] for k in keep} for r in rows]
    failed = {r["id"]: r for r in out if r["kind"] == "app" and r["status"] == "done" and r["ok"] is False}
    if failed:                  # why it did not install, for the person, and whether trying again can help
        from . import explain
        with db.conn() as c:
            for j in c.execute(f"SELECT r.id AS rid, j.exit_code, j.details, j.payload, j.finished_utc, "
                               f"s.install_changed_utc FROM requests r JOIN jobs j ON j.id=r.job_id LEFT JOIN store_apps s "
                               f"ON s.id=r.store_app_id WHERE r.id IN ({','.join('?' * len(failed))})", list(failed)):
                if j["install_changed_utc"] and j["finished_utc"] and j["install_changed_utc"] > j["finished_utc"]:
                    failed[j["rid"]]["fixed"] = True      # IT changed how it installs since: install it again
                    continue
                details = _json(j["details"])
                ex = explain.explain(False, j["exit_code"], details, str(_json(j["payload"]).get("winget_id") or ""))
                if ex:
                    failed[j["rid"]]["why"] = ex["person"]
                    failed[j["rid"]]["retry"] = ex["retry"]
    return {"ok": True, "rows": out, "admin_today": today}


def _json(text) -> dict:
    try:
        v = json.loads(text or "{}")
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


LIBRARY_MAX = 200


def library_for_agent(db: Database, device: dict, data: dict) -> dict:
    """My apps (the IO Store app's Installed page): the IO Store apps the signed-in person installed from the IO
    Store before, on any of their laptops, that this laptop can install now. Newest first."""
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    upn = str(user.get("upn") or "").strip().lower()
    with db.conn() as c:
        p = c.execute("SELECT id FROM people WHERE upn=?", (upn,)).fetchone() if "@" in upn else None
        if p is None:
            return {"ok": True, "rows": []}
        rows = c.execute(
            "SELECT r.store_app_id AS app_id, MAX(COALESCE(r.decided_utc, r.created_utc)) AS last_utc, "
            "COUNT(*) AS times FROM requests r WHERE r.person_id=? AND r.kind='app' AND r.status='done' AND r.ok=1 "
            "AND r.store_app_id IS NOT NULL GROUP BY r.store_app_id ORDER BY last_utc DESC LIMIT ?",
            (p["id"], LIBRARY_MAX)).fetchall()
        laptops: dict[int, list[str]] = {}
        for r in c.execute(
                "SELECT DISTINCT r.store_app_id AS app_id, d.name FROM requests r JOIN devices d ON d.id=r.device_id "
                "WHERE r.person_id=? AND r.kind='app' AND r.status='done' AND r.ok=1 AND r.store_app_id IS NOT NULL "
                "ORDER BY d.name", (p["id"],)):
            laptops.setdefault(r["app_id"], []).append(r["name"])
    can = {a["id"] for a in store.catalog_for_agent(db, device["id"])}
    return {"ok": True, "rows": [{"app_id": r["app_id"], "last_utc": r["last_utc"], "times": r["times"],
                                  "laptops": laptops.get(r["app_id"], [])[:10]}
                                 for r in rows if r["app_id"] in can]}


def cancel_from_agent(db: Database, device: dict, rid: int, data: dict) -> dict:
    """The person cancels their own request that IT has not decided yet (from the IO Store app)."""
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    upn = str(user.get("upn") or "").strip().lower()[:200]
    if "@" not in upn:
        raise RequestError("Nobody with a work account is signed in on this laptop.", 400, "no_user")
    with db.tx() as c:
        p = c.execute("SELECT id, display_name FROM people WHERE upn=?", (upn,)).fetchone()
        r = c.execute("SELECT * FROM requests WHERE id=? AND device_id=?", (rid, device["id"])).fetchone()
        if r is None or p is None or r["person_id"] != p["id"]:
            raise RequestError("This request is not one of yours on this laptop.", 404, "no_request")
        if r["status"] != "waiting":
            raise RequestError(f"IT has already handled this request ({STATUS_TEXT.get(r['status'], r['status']).lower()}), "
                               "so it cannot be cancelled.", 409, "not_waiting")
        c.execute("UPDATE requests SET status='cancelled', decided_utc=?, decided_by=?, decision_note=? WHERE id=?",
                  (now_utc(), f"{p['display_name']} (IO Store app)", "Cancelled by the person", rid))
    what = (f"{r['minutes_asked']} min of admin time" if r["kind"] == "admin_time"
            else f"uninstalling {r['app_name']}" if r["kind"] == "uninstall"
            else (("the suggestion " if r["kind"] == "suggestion" else "") + (r["app_name"] or "an app")))
    audit.record(db, "REQUEST_CANCELLED", f"{p['display_name']} cancelled their request for {what}",
                 actor=f"{p['display_name']} (IO Store app)", device_id=device["id"], person_id=p["id"],
                 details={"request_id": rid, "kind": r["kind"]})
    return {"ok": True, "request": request_public(db, rid)}


def file_allowed(db: Database, device_id: int, sha256: str) -> bool:
    """A laptop may download an installer only while it has an install job that uses it."""
    with db.conn() as c:
        for j in c.execute("SELECT payload FROM jobs WHERE device_id=? AND kind='install' AND status IN ('queued','sent')",
                           (device_id,)):
            try:
                if json.loads(j["payload"] or "{}").get("file_sha256") == sha256:
                    return True
            except ValueError:
                continue
    return False


def request_public(db: Database, rid: int) -> dict:
    rows = list_requests(db, ids=[rid])
    return rows[0] if rows else {}


def list_requests(db: Database, status: str = "", person_id: int | None = None, device_id: int | None = None,
                  ids: list[int] | None = None, limit: int = 200) -> list[dict]:
    where, args = [], []
    if status == "open":
        where.append("r.status IN ('waiting','approved')")
    elif status == "recent":
        where.append("r.status NOT IN ('waiting') AND r.created_utc >= ?")
        args.append(utc_in(days=-30))
    elif status:
        where.append("r.status=?")
        args.append(status)
    if person_id is not None:
        where.append("r.person_id=?")
        args.append(person_id)
    if device_id is not None:
        where.append("r.device_id=?")
        args.append(device_id)
    if ids:
        where.append(f"r.id IN ({','.join('?' * len(ids))})")
        args.extend(ids)
    sql = ("SELECT r.*, p.display_name AS person_name, p.upn, p.admin_time_allowed, d.name AS device_name, "
           "d.last_seen_utc, s.needs_approval, s.active AS app_active, s.icon_sha256 AS app_icon, j.status AS job_status, "
           "j.result AS job_result, json_type(j.payload, '$.update') = 'object' AS is_update "
           "FROM requests r LEFT JOIN people p ON p.id=r.person_id LEFT JOIN devices d ON d.id=r.device_id "
           "LEFT JOIN store_apps s ON s.id=r.store_app_id LEFT JOIN jobs j ON j.id=r.job_id"
           + (" WHERE " + " AND ".join(where) if where else "")
           + (" ORDER BY r.created_utc" if status in ("waiting", "open") else " ORDER BY r.id DESC") + " LIMIT ?")
    args.append(max(1, min(int(limit), 500)))
    now = parse_utc(now_utc())
    from . import iconbank
    with db.conn() as c:
        rows = c.execute(sql, args).fetchall()
        icons = iconbank.for_names(c, [r["app_name"] for r in rows if r["app_name"] and not r["app_icon"]])
    out = []
    for r in rows:
        seen = parse_utc(r["last_seen_utc"])
        status_text = STATUS_TEXT.get(r["status"], r["status"])
        if r["status"] == "done":
            status_text = "Done" if r["ok"] else "Did not work"
        if r["source"] == "it" and r["status"] == "approved":
            status_text = "Given by IT, waiting for the laptop"
        out.append({
            "id": r["id"], "kind": r["kind"], "kind_text": KIND_TEXT[r["kind"]],
            "person": {"id": r["person_id"], "name": r["person_name"], "upn": r["upn"],
                       "admin_time_allowed": bool(r["admin_time_allowed"]) if r["admin_time_allowed"] is not None else None},
            "device": {"id": r["device_id"], "name": r["device_name"],
                       "online": bool(seen and (now - seen) < timedelta(minutes=10))},
            "store_app_id": r["store_app_id"], "app_name": r["app_name"], "entry_key": r["entry_key"],
            # the IO Store app's icon, else the icon Windows shows for an app of that name (iconbank.py)
            "app_icon": r["app_icon"] or (iconbank.icon_of(icons, r["app_name"]) if r["app_name"] else None),
            "needs_approval": bool(r["needs_approval"]) if r["needs_approval"] is not None else None,
            "minutes_asked": r["minutes_asked"], "minutes_given": r["minutes_given"], "reason": r["reason"],
            "status": r["status"], "status_text": status_text, "ok": None if r["ok"] is None else bool(r["ok"]),
            "result": r["result"], "created_utc": r["created_utc"], "decided_utc": r["decided_utc"],
            "decided_by": r["decided_by"], "decision_note": r["decision_note"], "job_status": r["job_status"],
            "source": r["source"] or "person", "ticket": r["ticket"] or "",
            "update": bool(r["is_update"]),            # an update of an app already on the laptop (no approval)
            "flags": [f for f in (r["flags"] or "").split(",") if f],
            "flags_text": [FLAG_TEXT[f] for f in (r["flags"] or "").split(",") if f in FLAG_TEXT],
        })
    return out


# --------------------------------------------------------------------------- IT decides
def _refuse_self(db: Database, actor: str, person_id, device_id, what: str) -> None:
    """Nobody approves or gives admin time to themselves; only while an IT owner allows it for testing
    (selfapproval.py, a few days at most) it goes ahead, written in the activity log as a warning."""
    from . import selfapproval
    end = selfapproval.until(db)
    if end:
        audit.record(db, "SELF_APPROVED_TESTING", f"{actor}: {what} for themselves, allowed for testing (until "
                     f"{end})", severity="warn", actor=actor, device_id=device_id, person_id=person_id,
                     details={"what": what, "testing_until": end})
        return
    audit.record(db, "SELF_APPROVAL_BLOCKED", f"{actor} tried to {what} for themselves: refused", severity="warn",
                 actor=actor, device_id=device_id, person_id=person_id, details={"what": what})
    raise RequestError(f"You can't {what} for yourself. Ask another IT person to do it. (While you test the IO "
                       "Store alone, an IT owner can allow it for a few days in Settings, Admin time.)", 403, "self")


def approve(db: Database, rid: int, actor: str, minutes: int | None = None, note: str = "",
            actor_email: str = "") -> dict:
    note = " ".join((note or "").split())[:300]
    with db.conn() as c:
        r0 = c.execute("SELECT person_id, device_id, kind FROM requests WHERE id=?", (rid,)).fetchone()
        mine = bool(r0) and r0["kind"] != "suggestion" and self_request(c, actor_email, r0["person_id"])
    if mine:
        _refuse_self(db, actor, r0["person_id"], r0["device_id"], "approve a request")
    with db.tx() as c:
        r = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        if r is None:
            raise RequestError("This request does not exist.", 404)
        if r["status"] != "waiting":
            raise RequestError(f"This request is already {STATUS_TEXT.get(r['status'], r['status']).lower()}.", 409)
        dev = c.execute("SELECT * FROM devices WHERE id=?", (r["device_id"],)).fetchone()
        person = c.execute("SELECT * FROM people WHERE id=?", (r["person_id"],)).fetchone()
        now = now_utc()
        jid = None
        if r["kind"] == "admin_time":
            minutes = minutes or r["minutes_asked"]
            rules = admintime.from_conn(c)
            if not admintime.minutes_ok(minutes) or minutes > rules["max"]:
                raise RequestError(f"Type a number of minutes from 1 to {rules['max']} (the longest admin time, "
                                   "Settings > Admin time).")
            if not person["admin_time_allowed"]:
                raise RequestError("Admin time is turned off for this person. Turn it on first on their page.", 409)
            if dev is None or dev["status"] != "active":
                raise RequestError("This laptop was removed from the panel.", 409)
            off = health_off(c, dev["id"]) if rules["health"] == "block" else []
            if off:
                raise RequestError(f"{', '.join(off)} {'is' if len(off) == 1 else 'are'} off on {dev['name']}, and the "
                                   "rules refuse admin time until it is fixed (Settings > Admin time).", 409, "health")
            if not r["user_sid"]:
                raise RequestError("The laptop did not say which Windows account asked, so admin time cannot be given.",
                                   409)
            if _active_session(c, dev["id"]):
                raise RequestError("Admin time is already running on this laptop.", 409)
            jid = _new_job(c, dev["id"], "admin_on", {"request_id": rid, "sid": r["user_sid"],
                                                       "account": r["user_account"], "minutes": minutes,
                                                       "approved_by": actor}, actor, request_id=rid)
            c.execute("UPDATE requests SET status='approved', decided_utc=?, decided_by=?, decision_note=?, "
                      "minutes_given=?, job_id=? WHERE id=?", (now, actor, note, minutes, jid, rid))
            summary = (f"{actor} gave {person['display_name']} {admintime.text(minutes)} of admin time on {dev['name']}"
                       + (f" (asked for {admintime.text(r['minutes_asked'])})" if minutes != r["minutes_asked"] else ""))
        elif r["kind"] == "uninstall":
            if dev is None or dev["status"] != "active":
                raise RequestError("This laptop was removed from the panel.", 409)
            entry = _machine_entry(c, dev["id"], r["entry_key"] or "")
            if entry is None:
                raise RequestError(f"{r['app_name']} is no longer in this laptop's list of apps: it may be uninstalled "
                                   "already. Say no with a note, or wait for the laptop's next report.", 409)
            from . import otherapps
            if otherapps._busy(c, dev["id"], entry["app_key"]):
                raise RequestError(f"{entry['name']} is already being uninstalled on this laptop.", 409)
            jid = otherapps._job(c, dev["id"], dict(entry), f"{actor} for {person['display_name']}", r["person_id"],
                                 request_id=rid)
            c.execute("UPDATE requests SET status='approved', decided_utc=?, decided_by=?, decision_note=?, job_id=? "
                      "WHERE id=?", (now, actor, note, jid, rid))
            summary = f"{actor} approved uninstalling {entry['name']} for {person['display_name']} on {dev['name']}"
        elif r["kind"] == "app":
            app = store.get_app(db, r["store_app_id"]) if r["store_app_id"] else None
            if app is None or not app["active"]:
                raise RequestError("This app is no longer in the IO Store.", 409)
            if not store.visible_to(app, bool(dev and dev["store_tester"])):
                raise RequestError(f"{app['name']} is being tested (only test laptops see it). Publish it in the IO "
                                   "Store page first, or say no.", 409)
            if dev is None or dev["status"] != "active":
                raise RequestError("This laptop was removed from the panel.", 409)
            jid = _new_job(c, dev["id"], "install", store.job_payload(app, r["user_sid"]), actor, request_id=rid)
            c.execute("UPDATE requests SET status='approved', decided_utc=?, decided_by=?, decision_note=?, job_id=? "
                      "WHERE id=?", (now, actor, note, jid, rid))
            summary = f"{actor} approved {app['name']} for {person['display_name']} on {dev['name']}"
        else:
            c.execute("UPDATE requests SET status='done', ok=1, decided_utc=?, decided_by=?, decision_note=?, "
                      "result=? WHERE id=?", (now, actor, note, "Taken by IT", rid))
            summary = f"{actor} took the suggestion {r['app_name']} from {person['display_name']}"
    audit.record(db, "REQUEST_APPROVED", summary, actor=actor, device_id=r["device_id"], person_id=r["person_id"],
                 details={"request_id": rid, "job_id": jid, "minutes": minutes if r["kind"] == "admin_time" else None,
                          "note": note})
    return request_public(db, rid)


def deny(db: Database, rid: int, actor: str, note: str) -> dict:
    note = " ".join((note or "").split())[:300]
    if len(note) < 3:
        raise RequestError("Write why, in a few words. The person sees it.")
    with db.tx() as c:
        r = c.execute("SELECT r.*, p.display_name AS person_name FROM requests r LEFT JOIN people p ON p.id=r.person_id "
                      "WHERE r.id=?", (rid,)).fetchone()
        if r is None:
            raise RequestError("This request does not exist.", 404)
        if r["status"] != "waiting":
            raise RequestError(f"This request is already {STATUS_TEXT.get(r['status'], r['status']).lower()}.", 409)
        c.execute("UPDATE requests SET status='denied', ok=0, decided_utc=?, decided_by=?, decision_note=? WHERE id=?",
                  (now_utc(), actor, note, rid))
    what = (f"{r['minutes_asked']} min of admin time" if r["kind"] == "admin_time"
            else f"uninstalling {r['app_name']}" if r["kind"] == "uninstall" else r["app_name"] or "an app")
    audit.record(db, "REQUEST_DENIED", f"{actor} said no to {what} for {r['person_name']}: {note}", actor=actor,
                 device_id=r["device_id"], person_id=r["person_id"], details={"request_id": rid, "note": note})
    return request_public(db, rid)


# --------------------------------------------------------------------------- jobs for the agent
def jobs_for_device(db: Database, device: dict) -> dict:
    """The agent fetches its waiting work. Each job is handed out once."""
    expire_jobs(db)
    now = now_utc()
    out = []
    with db.tx() as c:
        for j in c.execute("SELECT * FROM jobs WHERE device_id=? AND status='queued' AND valid_until_utc > ? "
                           "ORDER BY id LIMIT 10", (device["id"], now)).fetchall():
            c.execute("UPDATE jobs SET status='sent', sent_utc=? WHERE id=?", (now, j["id"]))
            out.append({"id": j["id"], "kind": j["kind"], "payload": json.loads(j["payload"] or "{}"),
                        "created_utc": j["created_utc"]})
    return {"ok": True, "jobs": out}


def queued_count(db: Database, device_id: int) -> int:
    with db.conn() as c:
        return c.execute("SELECT COUNT(*) FROM jobs WHERE device_id=? AND status='queued' AND valid_until_utc > ?",
                         (device_id, now_utc())).fetchone()[0]


def _finish_request(c, rid: int | None, ok: bool, result: str) -> None:
    if rid:
        c.execute("UPDATE requests SET status='done', ok=?, result=? WHERE id=?", (1 if ok else 0, result[:300], rid))


def job_result(db: Database, device: dict, jid: int, data: dict, org: str = "Info Origin") -> dict:
    ok = data.get("ok")
    if not isinstance(ok, bool):
        raise RequestError("ok must be true or false.")
    message = _text(data, "message", 500)
    exit_code = data.get("exit_code") if isinstance(data.get("exit_code"), int) else None
    details = data.get("details") if isinstance(data.get("details"), dict) else {}
    # a winget check brings the app's logo (a picture, up to a few hundred KB): kept in memory for the panel, which
    # fits it into a square icon; only a note of it goes in the job's details and the log
    logo = store.keep_check_logo(jid, data.get("logo")) if isinstance(data.get("logo"), dict) else None
    if logo:
        details = dict(details, logo=logo)
    if len(json.dumps(details)) > 8000:
        details = {"note": "details too long, left out"}
    log_rows = []
    answer: dict = {"ok": True}
    with db.tx() as c:
        j = c.execute("SELECT * FROM jobs WHERE id=? AND device_id=?", (jid, device["id"])).fetchone()
        if j is None:
            raise RequestError("This job is not for this laptop.", 404, "no_job")
        if j["status"] not in ("sent", "queued"):
            return {"ok": True, "already": j["status"]}
        now = now_utc()
        # Cancel in the IO Store app (rc.39): the person stopped an install or update; not a failure
        by = str(details.get("cancelled_by") or "")[:120]
        cancelled = not ok and j["kind"] in ("install", "other_update") and details.get("problem") == "cancelled" \
            and bool(by)
        c.execute("UPDATE jobs SET status=?, finished_utc=?, result=?, exit_code=?, details=? WHERE id=?",
                  ("done" if ok else "cancelled" if cancelled else "failed", now, message, exit_code,
                   json.dumps(details) if details else None, jid))
        payload = json.loads(j["payload"] or "{}")
        dev = c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone()
        r = c.execute("SELECT * FROM requests WHERE id=?", (j["request_id"],)).fetchone() if j["request_id"] else None
        pid = r["person_id"] if r else dev["person_id"]
        if j["kind"] == "uninstall" and isinstance(payload.get("person_id"), int):
            pid = payload["person_id"]
        pname = (c.execute("SELECT display_name FROM people WHERE id=?", (pid,)).fetchone() or [None])[0] if pid else None
        upd = payload.get("update") if isinstance(payload.get("update"), dict) else None
        if cancelled:
            if j["request_id"]:
                c.execute("UPDATE requests SET status='cancelled', ok=0, result=? WHERE id=? AND status='approved'",
                          (message[:300] or "Cancelled", j["request_id"]))
            name = str(payload.get("name") or payload.get("winget_id") or "an app")
            what = "Update" if upd is not None or j["kind"] == "other_update" else "Install"
            log_rows.append(("STORE_CANCELLED", f"{what} of {name} cancelled on {dev['name']} by {by}", "info"))
        elif j["kind"] == "install" and upd is not None:
            how = "automatic update" if upd.get("auto") else (f"asked by {pname}" if pname else "asked in the IO Store app")
            to = str(upd.get("to") or "")
            _finish_request(c, j["request_id"], ok, message or ("Updated" if ok else "Update failed"))
            if ok:
                _mark_store_app(c, dev["id"], payload.get("app_id"), True)
                log_rows.append(("STORE_UPDATED", f"{payload.get('name')} updated" + (f" to {to}" if to else "")
                                 + f" on {dev['name']} ({how})", "info"))
            else:
                log_rows.append(("STORE_UPDATE_FAILED", f"{payload.get('name')} could not be updated" + (f" to {to}" if to else "")
                                 + f" on {dev['name']} ({how}): {message or 'no reason given'}", "warn"))
        elif j["kind"] == "install":
            _finish_request(c, j["request_id"], ok, message or ("Installed" if ok else "Install failed"))
            if ok:
                _mark_store_app(c, dev["id"], payload.get("app_id"), True)
                log_rows.append(("STORE_INSTALLED", f"{payload.get('name')} installed from the IO Store on {dev['name']}"
                                 + (f" for {pname}" if pname else ""), "info"))
            else:
                log_rows.append(("STORE_INSTALL_FAILED", f"{payload.get('name')} could not be installed on {dev['name']}: "
                                 f"{message or 'no reason given'}", "warn"))
        elif j["kind"] == "uninstall":
            asked = str(payload.get("asked_by") or "")[:200]
            _finish_request(c, j["request_id"], ok, message or ("Uninstalled" if ok else "Uninstall failed"))
            if ok:
                _mark_store_app(c, dev["id"], payload.get("app_id"), False)
                log_rows.append(("STORE_UNINSTALLED", f"{payload.get('name')} uninstalled on {dev['name']}"
                                 + (f" (asked by {asked})" if asked else ""), "info"))
            else:
                log_rows.append(("STORE_UNINSTALL_FAILED", f"{payload.get('name')} could not be uninstalled on "
                                 f"{dev['name']}: {message or 'no reason given'}", "warn"))
        elif j["kind"] == "admin_on":
            if ok:
                started = parse_utc(data.get("started_utc")) if isinstance(data.get("started_utc"), str) else None
                nowdt = parse_utc(now)
                if started is None or abs((nowdt - started).total_seconds()) > 600:
                    started = nowdt
                minutes = int(payload.get("minutes") or 15)
                ends = started + timedelta(minutes=minutes)
                sid = c.execute(
                    "INSERT INTO admin_sessions(request_id, device_id, person_id, started_utc, ends_utc, user_sid, "
                    "account, already_admin, approved_by) VALUES(?,?,?,?,?,?,?,?,?)",
                    (j["request_id"], dev["id"], pid, started.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     ends.strftime("%Y-%m-%dT%H:%M:%SZ"), payload.get("sid"), payload.get("account"),
                     1 if details.get("already_admin") else 0, payload.get("approved_by"))).lastrowid
                c.execute("UPDATE jobs SET admin_session_id=? WHERE id=?", (sid, jid))
                answer["session_id"] = sid
                _finish_request(c, j["request_id"], True, f"Admin time started, {minutes} min")
                log_rows.append(("ADMIN_TIME_STARTED", f"Admin time started on {dev['name']} for {pname or 'the user'}: "
                                 f"{minutes} min" + (" (already an administrator)" if details.get("already_admin") else ""),
                                 "info"))
            else:
                _finish_request(c, j["request_id"], False, message or "Admin time could not start")
                log_rows.append(("ADMIN_TIME_FAILED", f"Admin time could not start on {dev['name']}: "
                                 f"{message or 'no reason given'}", "warn"))
        elif j["kind"] == "admin_off":
            if ok:
                text = _end_session(c, j["admin_session_id"], "Ended by IT", details)
                if text:
                    log_rows.append(("ADMIN_TIME_ENDED", f"Admin time ended on {dev['name']} by IT. {text}", "info"))
            else:
                log_rows.append(("ADMIN_TIME_FAILED", f"Admin time could not be ended on {dev['name']}: "
                                 f"{message or 'no reason given'}", "alert"))
        elif j["kind"] == "admin_change":
            sess = c.execute("SELECT * FROM admin_sessions WHERE id=?", (j["admin_session_id"],)).fetchone() \
                if j["admin_session_id"] else None
            new_end = str(payload.get("ends_utc") or "")
            if ok and sess is not None and not sess["ended_utc"] and utc_ok(new_end):
                c.execute("UPDATE admin_sessions SET ends_utc=? WHERE id=?", (new_end, sess["id"]))
                log_rows.append(("ADMIN_TIME_CHANGED", f"Admin time on {dev['name']} now ends at {new_end} "
                                 f"(set by {payload.get('changed_by') or 'IT'})", "info"))
            elif not ok:
                log_rows.append(("ADMIN_TIME_FAILED", f"Admin time on {dev['name']} could not be changed: "
                                 f"{message or 'no reason given'}", "warn"))
        elif j["kind"] == "check":
            log_rows.append(("LAPTOP_CHECKED", f"{dev['name']} answered a check: {message or ('ok' if ok else 'problem')}",
                             "info" if ok else "warn"))
        elif j["kind"] == "winget_check":
            log_rows.append(("STORE_WINGET_CHECKED", f"winget ID checked on {dev['name']}: "
                             f"{message or ('done' if ok else 'it did not work')}", "info"))
        elif j["kind"] == "other_update":
            asked = str(payload.get("asked_by") or "")
            how = ("automatic update" if payload.get("auto") else
                   f"asked by {asked}" if asked else "asked in the IO Store app")
            to = str(payload.get("to") or "")
            name = str(payload.get("name") or payload.get("winget_id") or "an app")
            if ok:
                log_rows.append(("STORE_OTHER_UPDATED", f"{name} updated" + (f" to {to}" if to else "")
                                 + f" on {dev['name']} ({how})", "info"))
            else:
                log_rows.append(("STORE_OTHER_UPDATE_FAILED", f"{name} could not be updated" + (f" to {to}" if to else "")
                                 + f" on {dev['name']} ({how}): {message or 'no reason given'}", "warn"))
    for type_, summary, sev in log_rows:
        audit.record(db, type_, summary, severity=sev, actor="agent", device_id=device["id"], person_id=pid,
                     details={"job_id": jid, "kind": j["kind"], "exit_code": exit_code, "message": message, **details},
                     teams=({"title": summary, "text": "Check the laptop.", "facts": [("Laptop", dev["name"])],
                             "org": org} if sev == "alert" else None))
    if j["kind"] == "install":
        store.after_install(db, payload.get("app_id"), str(payload.get("winget_id") or ""), details, dev["name"], ok,
                            message, org)
    if j["kind"] == "install" and ok:
        store.learn_from_install(db, payload.get("app_id"), details.get("detected_names"), dev["name"])
    if j["kind"] == "install" and isinstance(payload.get("update"), dict):
        updates.after_job(db, device, payload, ok, message, details, org)
    if j["kind"] == "other_update":
        otherupdates.after_job(db, device, payload, ok, message, details, org)
    return answer


def _end_session(c, session_id: int | None, reason: str, details: dict) -> str:
    """Close an admin session. Returns the text for the log ('' when it was already closed)."""
    if not session_id:
        return ""
    s = c.execute("SELECT * FROM admin_sessions WHERE id=?", (session_id,)).fetchone()
    if s is None or s["ended_utc"]:
        return ""
    removed = [str(x)[:200] for x in (details.get("removed") or []) if isinstance(x, str)][:50]
    problems = [str(x)[:300] for x in (details.get("problems") or []) if isinstance(x, str)][:20]
    closed = [str(x)[:100] for x in (details.get("closed") or []) if isinstance(x, str)][:50]
    c.execute("UPDATE admin_sessions SET ended_utc=?, end_reason=?, cleanup_json=? WHERE id=?",
              (now_utc(), reason[:100], json.dumps({"removed": removed, "problems": problems, "closed": closed}),
               session_id))
    text = ("Removed from Administrators: " + ", ".join(removed) + "." if removed else "Nobody to remove.")
    if closed:
        text += " Closed the programs opened with admin rights: " + ", ".join(closed) + "."
    if problems:
        text += " Problems: " + "; ".join(problems)
    return text


def end_now(db: Database, session_id: int, actor: str) -> dict:
    with db.tx() as c:
        s = c.execute("SELECT a.*, d.name AS device_name FROM admin_sessions a JOIN devices d ON d.id=a.device_id "
                      "WHERE a.id=?", (session_id,)).fetchone()
        if s is None:
            raise RequestError("This admin time does not exist.", 404)
        if s["ended_utc"] or parse_utc(s["ends_utc"]) <= parse_utc(now_utc()):
            raise RequestError("This admin time has already ended.", 409)
        if c.execute("SELECT 1 FROM jobs WHERE admin_session_id=? AND kind='admin_off' AND status IN ('queued','sent')",
                     (session_id,)).fetchone():
            raise RequestError("Ending was already asked. The laptop does it at its next check (within a minute "
                               "when it is online).", 409)
        jid = _new_job(c, s["device_id"], "admin_off", {"session_id": session_id, "sid": s["user_sid"],
                                                         "account": s["account"]}, actor, session_id=session_id)
    audit.record(db, "ADMIN_TIME_END_ASKED", f"{actor} asked to end admin time on {s['device_name']} now", actor=actor,
                 device_id=s["device_id"], person_id=s["person_id"], details={"session_id": session_id, "job_id": jid})
    return {"ok": True, "job_id": jid}


def change_time(db: Database, session_id: int, actor: str, minutes_left) -> dict:
    """IT sets how much admin time is left from now: more time, or less. The laptop applies it (admin_change);
    the panel shows the new end once the laptop has done it."""
    if not isinstance(minutes_left, int) or isinstance(minutes_left, bool):
        raise RequestError("Type how many minutes are left.")
    with db.tx() as c:
        rules = admintime.from_conn(c)
        if not admintime.minutes_ok(minutes_left) or minutes_left > rules["max"]:
            raise RequestError(f"Type a number of minutes from 1 to {rules['max']} (the longest admin time, "
                               "Settings > Admin time).")
        s = c.execute("SELECT a.*, d.name AS device_name, d.status AS device_status, p.display_name AS person_name "
                      "FROM admin_sessions a JOIN devices d ON d.id=a.device_id LEFT JOIN people p ON p.id=a.person_id "
                      "WHERE a.id=?", (session_id,)).fetchone()
        if s is None:
            raise RequestError("This admin time does not exist.", 404)
        if s["ended_utc"] or parse_utc(s["ends_utc"]) <= parse_utc(now_utc()):
            raise RequestError("This admin time has already ended.", 409)
        if c.execute("SELECT 1 FROM jobs WHERE admin_session_id=? AND kind='admin_off' AND status IN ('queued','sent')",
                     (session_id,)).fetchone():
            raise RequestError("Ending was already asked, so the time cannot be changed.", 409)
        ends = utc_in(minutes=minutes_left)
        # a change that the laptop has not picked up yet is replaced by this one
        c.execute("UPDATE jobs SET status='cancelled', finished_utc=?, result='Replaced by a newer change' "
                  "WHERE admin_session_id=? AND kind='admin_change' AND status='queued'", (now_utc(), session_id))
        jid = _new_job(c, s["device_id"], "admin_change", {"session_id": session_id, "sid": s["user_sid"],
                                                            "ends_utc": ends, "minutes_left": minutes_left,
                                                            "changed_by": actor}, actor, session_id=session_id)
    more = parse_utc(ends) > parse_utc(s["ends_utc"])
    audit.record(db, "ADMIN_TIME_CHANGE_ASKED",
                 f"{actor} set admin time of {s['person_name'] or 'the user'} on {s['device_name']} to "
                 f"{admintime.text(minutes_left)} from now ({'more' if more else 'less'} time)",
                 actor=actor, device_id=s["device_id"], person_id=s["person_id"],
                 details={"session_id": session_id, "job_id": jid, "ends_utc": ends, "was_ends_utc": s["ends_utc"],
                          "minutes_left": minutes_left})
    from . import live
    live.LIVE.device(s["device_id"])          # the laptop fetches it at once
    return {"ok": True, "job_id": jid, "ends_utc": ends}


def _signed_in(c, device_id: int) -> dict | None:
    """Who the laptop said is signed in at its last report: {upn, display_name, account, sid} or None."""
    row = c.execute("SELECT health_json FROM devices WHERE id=?", (device_id,)).fetchone()
    try:
        h = json.loads(row["health_json"] or "{}") if row else {}
    except (ValueError, TypeError):
        return None
    s = h.get("signed_in") if isinstance(h, dict) else None
    if not isinstance(s, dict) or not str(s.get("sid") or "").startswith("S-1-") or "@" not in str(s.get("upn") or ""):
        return None
    return s


def give_targets(db: Database) -> list[dict]:
    """Laptops where someone with a work account was signed in at the last report (for Give admin time)."""
    now = parse_utc(now_utc())
    out = []
    with db.conn() as c:
        running = {r["device_id"] for r in c.execute(
            "SELECT device_id FROM admin_sessions WHERE ended_utc IS NULL AND ends_utc > ?", (now_utc(),))}
        turning_on = {r["device_id"] for r in c.execute(
            "SELECT device_id FROM jobs WHERE kind='admin_on' AND status IN ('queued','sent') AND valid_until_utc > ?",
            (now_utc(),))}
        for d in c.execute("SELECT id, name, last_seen_utc FROM devices WHERE status='active' ORDER BY name"):
            s = _signed_in(c, d["id"])
            if s is None:
                continue
            p = c.execute("SELECT id, display_name, admin_time_allowed FROM people WHERE upn=?",
                          (str(s["upn"]).lower(),)).fetchone()
            seen = parse_utc(d["last_seen_utc"])
            out.append({"device": {"id": d["id"], "name": d["name"],
                                   "online": bool(seen and (now - seen) < timedelta(minutes=10))},
                        "person": {"id": p["id"] if p else None, "name": (p["display_name"] if p else None)
                                   or s.get("display_name") or s.get("account"), "upn": s.get("upn"),
                                   "admin_time_allowed": bool(p["admin_time_allowed"]) if p else True},
                        "account": s.get("account"), "running": d["id"] in running,
                        "turning_on": d["id"] in turning_on})
    return out


def give(db: Database, device_id: int, actor: str, minutes, note: str, actor_email: str = "",
         org: str = "Info Origin") -> dict:
    """IT gives admin time to the person signed in on a laptop, without a request from them. Works also when
    their admin time switch is off. The reason is required and saved in the log; Teams is told."""
    note = " ".join((note or "").split())
    if not admintime.minutes_ok(minutes):
        raise RequestError("Type the number of minutes (1 to 480).")
    if len(note) < 5 or len(note) > 300:
        raise RequestError("Write why admin time is needed (5 to 300 characters). It is saved in the log.")
    with db.conn() as c:
        s0 = _signed_in(c, device_id)
        p0 = c.execute("SELECT id FROM people WHERE upn=?", (str(s0["upn"]).lower(),)).fetchone() if s0 else None
        mine = bool(p0) and self_request(c, actor_email, p0["id"])
    if mine:
        _refuse_self(db, actor, p0["id"], device_id, "give admin time")
    with db.tx() as c:
        rules = admintime.from_conn(c)
        if minutes > rules["max"]:
            raise RequestError(f"Type a number of minutes from 1 to {rules['max']} (the longest admin time, "
                               "Settings > Admin time).")
        dev = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if dev is None or dev["status"] != "active":
            raise RequestError("This laptop does not exist or was removed.", 404)
        s = _signed_in(c, device_id)
        if s is None:
            raise RequestError(f"Nobody with a work account was signed in on {dev['name']} at its last report. Admin "
                               "time is given to the person signed in.", 409, "nobody")
        upn = str(s["upn"]).lower()[:200]
        p = c.execute("SELECT * FROM people WHERE upn=?", (upn,)).fetchone()
        if p is None:
            now = now_utc()
            pid = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                                (upn, str(s.get("display_name") or upn.split("@")[0])[:200], now, now)).lastrowid)
            p = c.execute("SELECT * FROM people WHERE id=?", (pid,)).fetchone()
        off = health_off(c, device_id) if rules["health"] == "block" else []
        if off:
            raise RequestError(f"{', '.join(off)} {'is' if len(off) == 1 else 'are'} off on {dev['name']}, and the "
                               "rules refuse admin time until it is fixed (Settings > Admin time).", 409, "health")
        if _active_session(c, device_id):
            raise RequestError(f"Admin time is already running on {dev['name']}. Use Change time in Approvals to "
                               "give more.", 409, "running")
        if c.execute("SELECT 1 FROM jobs WHERE device_id=? AND kind='admin_on' AND status IN ('queued','sent') "
                     "AND valid_until_utc > ?", (device_id, now_utc())).fetchone():
            raise RequestError(f"Admin time is already turning on on {dev['name']}.", 409, "turning_on")
        waiting = c.execute("SELECT id FROM requests WHERE kind='admin_time' AND device_id=? AND status='waiting'",
                            (device_id,)).fetchone()
        if waiting:
            raise RequestError(f"{p['display_name']} already asked for admin time on {dev['name']}. Approve that "
                               "request in Approvals (you can type the minutes there).", 409, "waiting")
        now = now_utc()
        rid = int(c.execute(
            "INSERT INTO requests(kind, person_id, device_id, minutes_asked, minutes_given, reason, status, created_utc, "
            "decided_utc, decided_by, decision_note, user_sid, user_account, source) "
            "VALUES('admin_time',?,?,?,?,?,'approved',?,?,?,?,?,?,'it')",
            (p["id"], device_id, minutes, minutes, note, now, now, actor, note, str(s["sid"])[:200],
             str(s.get("account") or "")[:200])).lastrowid)
        jid = _new_job(c, device_id, "admin_on", {"request_id": rid, "sid": str(s["sid"])[:200],
                                                   "account": str(s.get("account") or "")[:200], "minutes": minutes,
                                                   "approved_by": actor, "given_by_it": True}, actor, request_id=rid)
        c.execute("UPDATE requests SET job_id=? WHERE id=?", (jid, rid))
    summary = f"{actor} gave {p['display_name']} {admintime.text(minutes)} of admin time on {dev['name']}: {note}"
    audit.record(db, "ADMIN_TIME_GIVEN", summary, actor=actor, device_id=device_id, person_id=p["id"],
                 details={"request_id": rid, "job_id": jid, "minutes": minutes, "note": note,
                          "switch_off": not p["admin_time_allowed"]},
                 teams={"title": f"Admin time given to {p['display_name']}",
                        "text": f"{actor} gave admin time without a request.",
                        "facts": [("Person", p["display_name"]), ("Laptop", dev["name"]),
                                  ("How long", admintime.text(minutes)), ("Why", note)], "org": org})
    return {"ok": True, "request": request_public(db, rid)}


def end_all(db: Database, actor: str, org: str = "Info Origin") -> dict:
    """Emergency: end every admin time that is running now, on every laptop."""
    ended, already = 0, 0
    for row in running_sessions(db):
        if row["ending"]:
            already += 1
            continue
        try:
            end_now(db, row["id"], actor)
            ended += 1
        except RequestError:
            already += 1
    audit.record(db, "ADMIN_TIME_END_ALL", f"{actor} ended all admin time now ({ended} running)", severity="warn",
                 actor=actor, details={"ended": ended, "already_ending": already},
                 teams=({"title": "All admin time ended", "text": f"{actor} ended all admin time now.",
                         "facts": [("Ended", str(ended))], "org": org} if ended else None))
    return {"ok": True, "ended": ended, "already_ending": already}


def expire_waiting(db: Database) -> int:
    """Admin time requests that nobody decided in time are cancelled (Settings > Requests). Returns how many."""
    rules = requestrules.get(db)
    hours = rules["expire_hours"]
    if not hours:
        return 0
    cutoff = utc_in(hours=-hours)
    with db.tx() as c:
        rows = c.execute("SELECT r.*, p.display_name AS person_name FROM requests r LEFT JOIN people p "
                         "ON p.id=r.person_id WHERE r.kind='admin_time' AND r.status='waiting' AND r.created_utc < ?",
                         (cutoff,)).fetchall()
        for r in rows:
            c.execute("UPDATE requests SET status='expired', ok=0, decided_utc=?, decided_by=?, decision_note=? "
                      "WHERE id=? AND status='waiting'",
                      (now_utc(), "IO Store", f"Nobody decided within {hours} hours. Ask again if you still need it.",
                       r["id"]))
    for r in rows:
        audit.record(db, "REQUEST_EXPIRED", f"Admin time request of {r['person_name']} cancelled: nobody decided "
                     f"within {hours} hours", actor="server", device_id=r["device_id"], person_id=r["person_id"],
                     details={"request_id": r["id"], "hours": hours})
    return len(rows)


def decline_admin_waiting(db: Database, person_id: int, actor: str) -> int:
    """Admin time was turned off for a person: their waiting admin time requests are declined."""
    with db.tx() as c:
        rows = c.execute("SELECT id, device_id FROM requests WHERE person_id=? AND kind='admin_time' "
                         "AND status='waiting'", (person_id,)).fetchall()
        for r in rows:
            c.execute("UPDATE requests SET status='denied', ok=0, decided_utc=?, decided_by=?, decision_note=? "
                      "WHERE id=?", (now_utc(), actor, "Admin time was turned off for you by IT.", r["id"]))
        name = (c.execute("SELECT display_name FROM people WHERE id=?", (person_id,)).fetchone() or [""])[0]
    for r in rows:
        audit.record(db, "REQUEST_DENIED", f"{actor} turned admin time off for {name}: their waiting request was "
                     "declined", actor=actor, device_id=r["device_id"], person_id=person_id,
                     details={"request_id": r["id"], "note": "Admin time was turned off"})
    return len(rows)


def admin_time_report(db: Database, device: dict, data: dict) -> dict:
    """The agent ended admin time by itself (time up, or it found it over after a restart)."""
    sid = data.get("session_id")
    job_id = data.get("job_id")
    reason = {"time_up": "Time was up", "restart": "Ended after the laptop or agent restarted",
              "user_changed": "Another person signed in",
              "employee": "Ended early by the person in the IO Store app",
              "backstop": "Ended by the second clean-up on the laptop (the agent was not running)"}.get(
        data.get("reason"), "Ended by the laptop")
    details = data.get("details") if isinstance(data.get("details"), dict) else {}
    with db.tx() as c:
        if not isinstance(sid, int) and isinstance(job_id, int):
            j = c.execute("SELECT admin_session_id FROM jobs WHERE id=? AND device_id=?", (job_id, device["id"])).fetchone()
            sid = j["admin_session_id"] if j else None
        s = c.execute("SELECT * FROM admin_sessions WHERE id=? AND device_id=?",
                      (sid, device["id"])).fetchone() if isinstance(sid, int) else None
        if s is None:
            raise RequestError("This admin time is not known for this laptop.", 404, "no_session")
        text = _end_session(c, s["id"], reason, details)
        dev = c.execute("SELECT name FROM devices WHERE id=?", (device["id"],)).fetchone()
        # an "End now" that is still waiting is no longer needed
        c.execute("UPDATE jobs SET status='cancelled', finished_utc=?, result='Admin time had already ended' "
                  "WHERE admin_session_id=? AND kind='admin_off' AND status IN ('queued','sent')", (now_utc(), s["id"]))
    if text:
        audit.record(db, "ADMIN_TIME_ENDED", f"Admin time ended on {dev['name']}: {reason.lower()}. {text}",
                     actor="agent", device_id=device["id"], person_id=s["person_id"],
                     details={"session_id": s["id"], "reason": reason, **details})
    return {"ok": True}


def running_sessions(db: Database) -> list[dict]:
    now = now_utc()
    with db.conn() as c:
        rows = c.execute(
            "SELECT a.*, d.name AS device_name, p.display_name AS person_name, r.reason, "
            "(SELECT COUNT(*) FROM jobs j WHERE j.admin_session_id=a.id AND j.kind='admin_off' "
            " AND j.status IN ('queued','sent')) AS ending, "
            "(SELECT j.payload FROM jobs j WHERE j.admin_session_id=a.id AND j.kind='admin_change' "
            " AND j.status IN ('queued','sent') ORDER BY j.id DESC LIMIT 1) AS changing, "
            "r.minutes_asked, r.minutes_given, r.source, r.ticket "
            "FROM admin_sessions a JOIN devices d ON d.id=a.device_id LEFT JOIN people p ON p.id=a.person_id "
            "LEFT JOIN requests r ON r.id=a.request_id WHERE a.ended_utc IS NULL AND a.ends_utc > ? "
            "ORDER BY a.ends_utc", (now,)).fetchall()
    nowdt = parse_utc(now)
    return [{"id": r["id"], "device": {"id": r["device_id"], "name": r["device_name"]},
             "person": {"id": r["person_id"], "name": r["person_name"]}, "account": r["account"],
             "started_utc": r["started_utc"], "ends_utc": r["ends_utc"], "reason": r["reason"],
             "approved_by": r["approved_by"], "already_admin": bool(r["already_admin"]),
             "minutes_left": max(0, int((parse_utc(r["ends_utc"]) - nowdt).total_seconds() // 60) + 1),
             "minutes_asked": r["minutes_asked"], "minutes_given": r["minutes_given"],
             "changing_to_utc": (json.loads(r["changing"]).get("ends_utc") if r["changing"] else None),
             "given_by_it": r["source"] == "it", "ticket": r["ticket"] or "",
             "ending": bool(r["ending"])} for r in rows]


def check_device(db: Database, device_id: int, actor: str) -> dict:
    with db.tx() as c:
        d = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if d is None:
            raise RequestError("This laptop does not exist or was removed.", 404)
        jid = _new_job(c, device_id, "check", {}, actor)
    from . import live
    live.LIVE.device(device_id)          # the laptop fetches it at once
    return {"ok": True, "job_id": jid}


# --------------------------------------------------------------------------- finding out what is wrong (panel)
def check_laptops(db: Database) -> list[dict]:
    """The laptops IT can check a winget ID on (IO Store form, Check): test laptops first, then those online."""
    from .people import _online
    with db.conn() as c:
        rows = c.execute("SELECT id, name, last_seen_utc, store_tester FROM devices WHERE status='active' "
                         "ORDER BY store_tester DESC, last_seen_utc DESC LIMIT 200").fetchall()
    out = [{"id": r["id"], "name": r["name"], "online": _online(r["last_seen_utc"]), "tester": bool(r["store_tester"])}
           for r in rows]
    return sorted(out, key=lambda x: (not x["tester"], not x["online"], x["name"].lower()))


def start_winget_check(db: Database, winget_id, device_id, actor: str) -> dict:
    """IT checks a winget ID on a laptop before the app goes in the IO Store: the laptop asks winget (as SYSTEM,
    how the IO Store installs) whether it knows the ID, and whether it installs for everyone or for one person."""
    wid = str(winget_id or "").strip()
    if not store.WINGET_ID_RE.match(wid):
        raise RequestError("Write the winget package ID first, for example 7zip.7zip or Postman.Postman.")
    did = _int(device_id)
    with db.tx() as c:
        d = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (did,)).fetchone() if did else None
        if d is None:
            raise RequestError("Choose a laptop to check it on.", 404)
        jid = _new_job(c, d["id"], "winget_check", {"winget_id": wid}, actor)
    from . import live
    live.LIVE.device(d["id"])          # the laptop fetches it at once
    return {"ok": True, "job_id": jid, "device": d["name"]}


def job_for_it(db: Database, jid) -> dict:
    """One job as the panel follows it (a winget check): status, the laptop's answer and its details."""
    with db.conn() as c:
        j = c.execute("SELECT j.*, d.name AS device_name, d.last_seen_utc FROM jobs j JOIN devices d ON d.id=j.device_id "
                      "WHERE j.id=?", (_int(jid) or 0,)).fetchone()
    if j is None:
        raise RequestError("This job does not exist.", 404)
    from .people import _online
    details = _json(j["details"])
    logo = None
    if j["kind"] == "winget_check":
        # the installed app's own icon on that laptop; else the Microsoft Store's logo; else the own icon another
        # laptop sent; else the app's website's picture (store.check_logo_best)
        logo = store.check_logo_best(db, j["id"], details) if j["status"] == "done" else store.check_logo(j["id"])
    return {"ok": True, "job": {"id": j["id"], "kind": j["kind"], "status": j["status"], "result": j["result"],
                                "device": {"id": j["device_id"], "name": j["device_name"],
                                           "online": _online(j["last_seen_utc"])},
                                "created_utc": j["created_utc"], "sent_utc": j["sent_utc"],
                                "finished_utc": j["finished_utc"], "details": details,
                                # the app's logo a winget check found (kept in memory for 2 hours), or the app's own
                                # icon from the laptops
                                "logo": logo}}


HISTORY_MAX = 40


def _seconds_between(a, b) -> int | None:
    ta, tb = parse_utc(a), parse_utc(b)
    return max(0, int((tb - ta).total_seconds())) if ta and tb else None


def app_history(db: Database, app_id) -> dict:
    """An IO Store app's last installs and uninstalls on every laptop (panel: IO Store, History): who, where,
    how long it waited and ran, how it ended, and for a failure why and what to do, with the laptop's own
    output (winget's words, exit code, how long each step took)."""
    from . import explain
    app = store.get_app(db, _int(app_id) or 0)
    if app is None:
        raise RequestError("This app is not in the IO Store.", 404)
    with db.conn() as c:
        rows = c.execute(
            "SELECT j.*, d.name AS device_name, p.display_name AS person_name FROM jobs j "
            "JOIN devices d ON d.id=j.device_id LEFT JOIN requests r ON r.id=j.request_id "
            "LEFT JOIN people p ON p.id=r.person_id WHERE j.kind IN ('install','uninstall') "
            "AND json_extract(j.payload,'$.app_id')=? ORDER BY j.id DESC LIMIT ?", (app["id"], HISTORY_MAX)).fetchall()
    out = []
    for j in rows:
        details = _json(j["details"])
        payload = _json(j["payload"])
        ok = j["status"] == "done"
        ex = explain.explain(ok, j["exit_code"], details, str(payload.get("winget_id") or "")) \
            if j["status"] == "failed" else None
        steps = details.get("steps") if isinstance(details.get("steps"), list) else []
        out.append({
            "id": j["id"], "kind": j["kind"], "status": j["status"], "result": j["result"], "exit_code": j["exit_code"],
            "code_hex": details.get("code_hex") or "", "device": j["device_name"],
            "person": j["person_name"] or (payload.get("asked_by") or None), "by": j["created_by"],
            "created_utc": j["created_utc"], "finished_utc": j["finished_utc"],
            "waited": _seconds_between(j["created_utc"], j["sent_utc"]),
            "ran": _seconds_between(j["sent_utc"], j["finished_utc"]),
            "steps": steps[:8], "steps_text": explain.steps_text(steps),
            "scope": details.get("scope") or payload.get("scope") or "machine",
            "command": details.get("command") or "", "output": str(details.get("output") or "")[-1800:],
            "problem": ex, "waiting": details.get("waiting") if j["status"] == "sent" and
            isinstance(details.get("waiting"), dict) else None,
            "cancelled_by": str(details.get("cancelled_by") or "")[:120] or None if j["status"] == "cancelled" else None,
        })
    return {"ok": True, "app": {"id": app["id"], "name": app["name"], "source": app["source"],
                                "winget_id": app["winget_id"], "scope": app["scope"], "stage": app["stage"],
                                "stage_note": app["stage_note"]}, "rows": out}


INTERRUPTED = "Stopped: the IO Store service on the laptop restarted before it finished. Try again."


def fail_interrupted(db: Database, device_id: int, uptime_seconds, busy_job=None, keep_jobs=None) -> int:
    """The laptop's agent restarted: jobs it took before that (and is not doing now) will never be answered.
    They fail at once with a clear reason, instead of showing "Installing" until the no-answer time.
    The agent says how long it has been running, so the laptop's clock does not matter. keep_jobs: updates the
    agent keeps until their app is closed (they are answered later)."""
    if not isinstance(uptime_seconds, (int, float)) or isinstance(uptime_seconds, bool) or uptime_seconds < 0:
        return 0
    started = (parse_utc(now_utc()) - timedelta(seconds=float(uptime_seconds) + 5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    busy = busy_job if isinstance(busy_job, int) and not isinstance(busy_job, bool) else None
    keep = {x for x in (keep_jobs if isinstance(keep_jobs, list) else [])[:200]
            if isinstance(x, int) and not isinstance(x, bool)}
    now = now_utc()
    failed = []
    with db.tx() as c:
        for j in c.execute("SELECT j.*, d.name AS device_name FROM jobs j JOIN devices d ON d.id=j.device_id "
                           "WHERE j.device_id=? AND j.status='sent' AND j.sent_utc < ?", (device_id, started)).fetchall():
            if j["id"] == busy or j["id"] in keep:
                continue
            c.execute("UPDATE jobs SET status='failed', finished_utc=?, result=? WHERE id=?", (now, INTERRUPTED, j["id"]))
            _finish_request(c, j["request_id"], False, INTERRUPTED)
            failed.append(dict(j))
    for j in failed:
        payload = json.loads(j["payload"] or "{}")
        type_ = {"install": "STORE_INSTALL_FAILED", "uninstall": "STORE_UNINSTALL_FAILED", "admin_on": "ADMIN_TIME_FAILED",
                 "admin_off": "ADMIN_TIME_FAILED", "admin_change": "ADMIN_TIME_FAILED"}.get(j["kind"], "LAPTOP_CHECKED")
        if j["kind"] in ("install", "uninstall"):
            what = f"{'Installing' if j['kind'] == 'install' else 'Uninstalling'} {payload.get('name') or 'an app'}"
        else:
            what = {"admin_on": "Admin time", "admin_off": "Ending admin time", "admin_change": "Changing admin time",
                    "check": "The check"}.get(j["kind"], "A job")
        audit.record(db, type_, f"{what} on {j['device_name']}: the IO Store service restarted before it finished",
                     severity="warn", actor="system", device_id=device_id,
                     details={"job_id": j["id"], "kind": j["kind"]})
    return len(failed)


# --------------------------------------------------------------------------- uninstall, and what is installed
def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _store_items(raw) -> list[dict]:
    try:
        items = json.loads(raw or "[]")
    except ValueError:
        return []
    return [i for i in items if isinstance(i, dict) and _int(i.get("app_id"))] if isinstance(items, list) else []


def _mark_store_app(c, device_id: int, app_id, present: bool) -> None:
    """After an install or uninstall the server knows at once; the agent's next heartbeat confirms it."""
    app_id = _int(app_id)
    if app_id is None:
        return
    d = c.execute("SELECT store_installed_json FROM devices WHERE id=?", (device_id,)).fetchone()
    items = [i for i in _store_items(d["store_installed_json"] if d else None) if i["app_id"] != app_id]
    if present:
        items.append({"app_id": app_id, "present": True, "utc": now_utc()})
    c.execute("UPDATE devices SET store_installed_json=? WHERE id=?", (json.dumps(items), device_id))


def clean_store_installed(value) -> list[dict] | None:
    """What the agent says about IO Store apps on its laptop: [{"app_id", "present", "utc"}]. None = not sent."""
    if not isinstance(value, list):
        return None
    out, seen = [], set()
    for i in value[:300]:
        if not isinstance(i, dict) or _int(i.get("app_id")) is None or i["app_id"] in seen:
            continue
        seen.add(i["app_id"])
        utc = i.get("utc") if isinstance(i.get("utc"), str) else ""
        out.append({"app_id": i["app_id"], "present": bool(i.get("present")), "utc": utc[:20]})
    return out


def _uninstall_job(c, dev, app: dict, actor: str, person_id, user_sid: str | None = None) -> int:
    for j in c.execute("SELECT kind, payload FROM jobs WHERE device_id=? AND kind IN ('install','uninstall') "
                       "AND status IN ('queued','sent')", (dev["id"],)).fetchall():
        if json.loads(j["payload"] or "{}").get("app_id") == app["id"]:
            raise RequestError(f"{app['name']} is already being {'installed' if j['kind'] == 'install' else 'uninstalled'} "
                               "on this laptop. Wait until it has finished.", 409, "busy")
    payload = store.uninstall_payload(app)
    payload.update({"person_id": person_id, "asked_by": actor})
    if payload.get("scope") == "user" and user_sid:
        payload["user_sid"] = str(user_sid)[:200]
    return _new_job(c, dev["id"], "uninstall", payload, actor)


def uninstall_from_agent(db: Database, device: dict, data: dict) -> dict:
    """The person uninstalls an IO Store app from their laptop, in the IO Store app. No approval is needed
    (it takes nothing away from IT), unless IT marked the app as one only IT may uninstall."""
    app_id = _int(data.get("app_id"))
    app = store.get_app(db, app_id) if app_id else None
    if app is None:
        raise RequestError("This app is not in the IO Store.", 404, "no_app")
    if not app["user_can_uninstall"]:
        raise RequestError(f"IT keeps {app['name']} on every laptop, so it can't be uninstalled here. Ask IT if you "
                           "need it removed.", 403, "it_only")
    with db.tx() as c:
        pid, sid, _account = _person_for(c, data, device)
        person = c.execute("SELECT display_name FROM people WHERE id=?", (pid,)).fetchone()
        dev = c.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone()
        actor = f"{person['display_name']} (IO Store app)"
        jid = _uninstall_job(c, dev, app, actor, pid, sid)
    audit.record(db, "STORE_UNINSTALL_ASKED", f"{person['display_name']} asked to uninstall {app['name']} on {dev['name']}",
                 actor=actor, device_id=dev["id"], person_id=pid, details={"job_id": jid, "app_id": app["id"]})
    return {"ok": True, "job_id": jid}


def _machine_entry(c, device_id: int, key: str):
    """An installed-apps entry for all users that the laptop reported (device_apps), or None."""
    from .otherapps import ENTRY_KEY_RE
    if not ENTRY_KEY_RE.match(key or ""):
        return None
    return c.execute("SELECT * FROM device_apps WHERE device_id=? AND app_key=? AND scope='machine'",
                     (device_id, key)).fetchone()


def install_by_it(db: Database, device_id, app_id, actor: str) -> dict:
    """rc.52: IT installs an IO Store app on a laptop without the person asking (the laptop page, the quick view,
    ticked laptops). As SYSTEM like every IO Store install; kept as an approved request, so the person's history,
    the app's history and the activity log show it. An app installed only for one person goes to the person signed
    in now (none signed in: refused)."""
    did = device_id if isinstance(device_id, int) and not isinstance(device_id, bool) else 0
    aid = app_id if isinstance(app_id, int) and not isinstance(app_id, bool) else 0
    now = now_utc()
    with db.tx() as c:
        dev = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (did,)).fetchone()
        if dev is None:
            raise RequestError("This laptop does not exist or was removed.", 404)
        app = c.execute("SELECT * FROM store_apps WHERE id=? AND active=1", (aid,)).fetchone()
        if app is None or not store.visible_to(app, bool(dev["store_tester"])):
            raise RequestError("This app is not in the IO Store (or it is still being tested and this is not a "
                               "test laptop).", 404)
        if installed_here(c, did, aid):
            raise RequestError(f"{app['name']} is already on {dev['name']}.", 409)
        if c.execute("SELECT 1 FROM requests WHERE kind='app' AND device_id=? AND store_app_id=? AND status IN "
                     "('waiting','approved')", (did, aid)).fetchone():
            raise RequestError(f"{app['name']} is already being installed on {dev['name']} (or waits for approval: "
                               "Approvals).", 409)
        full, used, bought = store.licences_full(c, aid)
        if bought is not None:            # installs on their way count too (ticked laptops: never more than bought)
            used += c.execute("SELECT COUNT(*) FROM requests WHERE kind='app' AND store_app_id=? AND status='approved'",
                              (aid,)).fetchone()[0]
            full = used >= bought
        if full:
            raise RequestError(f"All {bought} licences of {app['name']} are in use ({used} laptops, with the installs "
                               "on their way). Raise the number in the IO Store (the app's page) first.", 409)
        try:
            health = json.loads(dev["health_json"] or "{}")
        except ValueError:
            health = {}
        signed = health.get("signed_in") if isinstance(health.get("signed_in"), dict) else {}
        sid, account = str(signed.get("sid") or ""), str(signed.get("account") or "")
        if app["scope"] == "user" and not sid:
            raise RequestError(f"{app['name']} installs only for the person signed in, and nobody is signed in on "
                               f"{dev['name']} now. Try again when they are.", 409)
        pid = dev["person_id"]
        rid = int(c.execute(
            "INSERT INTO requests(kind, person_id, device_id, store_app_id, app_name, reason, status, created_utc, "
            "decided_utc, decided_by, user_sid, user_account) VALUES('app',?,?,?,?,?, 'approved', ?,?,?,?,?)",
            (pid, did, aid, app["name"], f"Installed by IT ({actor})", now, now, actor, sid, account)).lastrowid)
    full_app = store.get_app(db, aid)
    with db.tx() as c:
        jid = _new_job(c, did, "install", store.job_payload(full_app, sid or None), actor, request_id=rid)
        c.execute("UPDATE requests SET job_id=? WHERE id=?", (jid, rid))
        pname = (c.execute("SELECT display_name FROM people WHERE id=?", (pid,)).fetchone() or [None])[0] if pid else None
    audit.record(db, "STORE_INSTALL_BY_IT", f"{actor} installs {app['name']} on {dev['name']}"
                 + (f" for {pname}" if pname else ""), actor=actor, device_id=did, person_id=pid,
                 details={"request_id": rid, "job_id": jid, "app_id": aid, "app": app["name"]})
    from . import live
    live.LIVE.device(did)               # the laptop fetches it at once
    return {"ok": True, "job_id": jid, "request_id": rid}


def uninstall_by_it(db: Database, device_id: int, app_id, actor: str) -> dict:
    """IT uninstalls an IO Store app from a laptop (panel, laptop page)."""
    app = store.get_app(db, app_id) if _int(app_id) else None
    if app is None:
        raise RequestError("This app is not in the IO Store.", 404)
    with db.tx() as c:
        dev = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if dev is None:
            raise RequestError("This laptop does not exist or was removed.", 404)
        jid = _uninstall_job(c, dev, app, actor, dev["person_id"])
    audit.record(db, "STORE_UNINSTALL_ASKED", f"{actor} asked to uninstall {app['name']} on {dev['name']}",
                 actor=actor, device_id=device_id, person_id=dev["person_id"],
                 details={"job_id": jid, "app_id": app["id"]})
    return {"ok": True, "job_id": jid}


def store_on_device(db: Database, device_id: int) -> dict:
    """IO Store apps on one laptop (for the panel): what the agent reported, and installs or uninstalls running."""
    with db.conn() as c:
        d = c.execute("SELECT store_installed_json, store_installed_utc FROM devices WHERE id=?", (device_id,)).fetchone()
        if d is None:
            return {"reported": False, "rows": []}
        apps = {r["id"]: dict(r) for r in c.execute("SELECT id, name, icon_sha256, active, user_can_uninstall "
                                                     "FROM store_apps")}
        busy, last = {}, {}
        for j in c.execute("SELECT kind, payload, status, result, finished_utc, details FROM jobs WHERE device_id=? "
                           "AND kind IN ('install','uninstall') ORDER BY id", (device_id,)):
            aid = json.loads(j["payload"] or "{}").get("app_id")
            if j["status"] in ("queued", "sent"):
                busy[aid] = "waiting" if j["status"] == "sent" and waits_for_close(j["details"]) else j["kind"]
            elif j["status"] in ("done", "failed"):
                last[aid] = {"kind": j["kind"], "ok": j["status"] == "done", "result": j["result"],
                             "utc": j["finished_utc"]}
    items = {i["app_id"]: i for i in _store_items(d["store_installed_json"])}
    rows = []
    for aid in sorted(set(items) | set(busy), key=lambda x: (apps.get(x) or {}).get("name", "").lower()):
        a = apps.get(aid)
        if a is None:
            continue
        i = items.get(aid) or {}
        rows.append({"app_id": aid, "name": a["name"], "icon_sha256": a["icon_sha256"], "in_store": bool(a["active"]),
                     "user_can_uninstall": bool(a["user_can_uninstall"]), "present": i.get("present"),
                     "since_utc": i.get("utc") or None, "busy": busy.get(aid), "last": last.get(aid)})
    upd = updates.on_device(db, device_id)
    for r in rows:                         # a newer version the laptop's update check found
        f = upd["apps"].get(r["app_id"])
        r["update"] = {"installed": f["installed"], "available": f["available"]} if f else None
    from . import laptopprefs
    with db.conn() as c:
        auto = laptopprefs.view(laptopprefs.for_device(c, device_id))
    return {"reported": d["store_installed_json"] is not None, "reported_utc": d["store_installed_utc"], "rows": rows,
            "updates_checked_utc": upd["checked_utc"], "updates_note": upd["note"], "auto": auto}


# --------------------------------------------------------------------------- housekeeping
def waits_for_close(details_json) -> dict | None:
    """An update the laptop keeps until its app is closed (job_waiting): {"since", "app", "programs"}, or None."""
    d = _json(details_json)
    w = d.get("waiting") if isinstance(d, dict) else None
    return w if isinstance(w, dict) else None


def job_waiting(db: Database, device: dict, jid: int, data: dict) -> dict:
    """The laptop keeps an update until the app is closed (it is open; like the Microsoft Store, it is updated when
    it is closed, when the person clicks Close and update, or at IT's deadline). The job stays open meanwhile."""
    names = [str(x)[:80] for x in (data.get("programs") or []) if isinstance(x, str)][:5] \
        if isinstance(data.get("programs"), list) else []
    with db.tx() as c:
        j = c.execute("SELECT j.*, d.name AS device_name FROM jobs j JOIN devices d ON d.id=j.device_id "
                      "WHERE j.id=? AND j.device_id=?", (jid, device["id"])).fetchone()
        if j is None:
            raise RequestError("This job is not for this laptop.", 404, "no_job")
        payload = _json(j["payload"])
        if j["kind"] not in ("install", "other_update") or (j["kind"] == "install" and not isinstance(
                payload.get("update"), dict)):
            raise RequestError("Only updates wait for an app to close.", 400)
        if j["status"] != "sent":
            return {"ok": True, "already": j["status"]}
        details = _json(j["details"])
        first = not isinstance(details.get("waiting"), dict)
        if first:
            details["waiting"] = {"since": now_utc(), "app": _text(data, "app", 120) or str(payload.get("name") or ""),
                                  "programs": names, "in_use": data.get("in_use") is True}
        else:
            details["waiting"]["programs"] = names or details["waiting"].get("programs") or []
        c.execute("UPDATE jobs SET details=? WHERE id=?", (json.dumps(details), jid))
    if first:
        name = str(payload.get("name") or payload.get("winget_id") or "An app")
        audit.record(db, "STORE_UPDATE_WAITING",
                     f"Update of {name} on {j['device_name']} waits until it is closed"
                     + (f" ({', '.join(names)} open)" if names else " (winget says it is in use)"),
                     actor="system", device_id=device["id"], details={"job_id": jid, "programs": names})
        from . import live
        live.LIVE.event_recorded()
    return {"ok": True}


def expire_jobs(db: Database) -> int:
    """Jobs never fetched in time are cancelled; fetched jobs with no answer fail (an update the laptop keeps until
    its app is closed: after WAIT_CLOSE_DAYS). Returns how many changed."""
    now = now_utc()
    nowdt = parse_utc(now)
    changed = []
    with db.tx() as c:
        for j in c.execute("SELECT j.*, d.name AS device_name FROM jobs j JOIN devices d ON d.id=j.device_id "
                           "WHERE j.status IN ('queued','sent')").fetchall():
            if j["status"] == "queued" and j["valid_until_utc"] <= now:
                c.execute("UPDATE jobs SET status='cancelled', finished_utc=?, result=? WHERE id=?",
                          (now, "The laptop did not pick it up in time", j["id"]))
                if j["request_id"]:
                    c.execute("UPDATE requests SET status='expired', ok=0, result=? WHERE id=? AND status='approved'",
                              ("The laptop was not online in time", j["request_id"]))
                changed.append((j, "expired"))
            elif j["status"] == "sent" and j["sent_utc"] and \
                    (nowdt - parse_utc(j["sent_utc"])) > (timedelta(days=WAIT_CLOSE_DAYS) if waits_for_close(j["details"])
                                                          else timedelta(minutes=SENT_TIMEOUT_MINUTES[j["kind"]])):
                c.execute("UPDATE jobs SET status='failed', finished_utc=?, result=? WHERE id=?",
                          (now, "No answer from the laptop", j["id"]))
                _finish_request(c, j["request_id"], False, "No answer from the laptop")
                changed.append((j, "no_answer"))
    for j, why in changed:
        what = JOB_WHAT.get(j["kind"], "job")
        if j["kind"] in ("install", "uninstall", "other_update"):
            what += " of " + str(json.loads(j["payload"] or "{}").get("name") or "an app")
        text = (f"{what.capitalize()} on {j['device_name']} expired: the laptop was not online in time"
                if why == "expired" else f"{what.capitalize()} on {j['device_name']}: no answer from the laptop")
        type_ = ("REQUEST_EXPIRED" if j["request_id"] else
                 "STORE_UNINSTALL_FAILED" if j["kind"] == "uninstall" else
                 "STORE_INSTALL_FAILED" if j["kind"] == "install" else
                 "STORE_OTHER_UPDATE_FAILED" if j["kind"] == "other_update" else "LAPTOP_CHECKED")
        audit.record(db, type_, text, severity="warn",
                     actor="system", device_id=j["device_id"], details={"job_id": j["id"], "kind": j["kind"]})
    return len(changed)
