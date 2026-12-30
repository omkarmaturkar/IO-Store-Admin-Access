"""What the admin panel shows about laptops and the whole picture (read only).

People (users) are in people.py; this file has the Devices and Overview pages. A laptop
can come from the agent (it reports itself) and from Intune (read with Microsoft Graph);
both are shown as one laptop when the serial number or the name matches.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from datetime import timedelta

from . import agentapi, audit, knownaccts, people
from .db import ISO, Database, now_utc, parse_utc

# rc.51: health older than this is shown as "at last report" (grey), not as a problem now
FRESH_MINUTES = 60
# rc.51: IO Store silent this long while Intune saw the laptop in the last day: "IO Store not reporting"
NOT_REPORTING_HOURS = 48
INTUNE_SEEN_HOURS = 24


def _flags(h: dict) -> dict:
    def on(part):
        v = h.get(part)
        return None if not isinstance(v, dict) or v.get("on") is None else bool(v["on"])
    return {"defender": on("defender"), "bitlocker": on("bitlocker"), "firewall": on("firewall")}


def _problems(h: dict) -> list[str]:
    """Short words for what is wrong on a laptop (empty when all is well)."""
    out = [k.capitalize() if k != "bitlocker" else "BitLocker" for k, v in _flags(h).items() if v is False]
    out = [x + " off" for x in out]
    if h.get("extra_admins"):
        out.append("extra admin")
    if h.get("local_accounts_new"):
        out.append("new local account")
    return out


COMPLIANCE_TEXT = {"compliant": "Compliant", "noncompliant": "Not compliant", "inGracePeriod": "In grace period",
                   "conflict": "Conflict", "error": "Error", "unknown": "Not checked yet",
                   "configManager": "Managed by Configuration Manager"}


def _windows_from_build(os_version: str | None) -> str:
    m = re.match(r"^10\.0\.(\d+)(?:\.(\d+))?", os_version or "")
    if not m:
        return os_version or ""
    build = int(m.group(1))
    return f"{'11' if build >= 22000 else '10'} (build {build}{'.' + m.group(2) if m.group(2) else ''})"


def _intune_info(i: dict | None) -> dict | None:
    if not i:
        return None
    return {
        "id": i["id"], "name": i["name"], "compliance": i["compliance"],
        "compliance_text": COMPLIANCE_TEXT.get(i["compliance"] or "", i["compliance"] or "Not known"),
        "last_sync_utc": i["last_sync_utc"], "enrolled_utc": i["enrolled_utc"], "ownership": i["ownership"],
        "encrypted": None if i["encrypted"] is None else bool(i["encrypted"]),
        "storage_total_gb": i["storage_total_gb"], "storage_free_gb": i["storage_free_gb"],
        "upn": i["upn"], "user_name": i["user_name"], "entra_device_id": i["entra_device_id"],
        "os_version": i["os_version"], "windows": _windows_from_build(i["os_version"]), "serial": i["serial"],
        "manufacturer": i["manufacturer"], "model": i["model"], "gone_utc": i["gone_utc"],
    }


def _intune_row(i: dict, person: dict | None) -> dict:
    maker = re.sub(r"\s+(Inc\.?|Corporation|Corp\.?)$", "", i["manufacturer"] or "", flags=re.I)
    model = i["model"] or ""
    full = model if not maker or model.lower().startswith(maker.lower()) else f"{maker} {model}"
    return {
        "id": i["id"], "kind": "intune", "name": i["name"], "model": full.strip(), "serial": i["serial"] or "",
        "windows": _windows_from_build(i["os_version"]), "agent_version": "", "status": "no_agent",
        "person": person, "online": False, "offline_text": "Agent not installed", "last_seen_utc": None,
        "registered_utc": None, "flags": {"defender": None, "bitlocker": None, "firewall": None},
        "problems": [], "extra_admins": [], "signed_in": None, "disk_free_gb": i["storage_free_gb"],
        "disk_total_gb": i["storage_total_gb"], "intune": _intune_info(i),
    }


def _age_minutes(utc: str | None) -> float | None:
    when = parse_utc(utc)
    return None if not when else (people._utc_now() - when).total_seconds() / 60


def _device_row(d: dict, person: dict | None) -> dict:
    h = people._health(d.get("health_json"))
    online = people._online(d.get("last_seen_utc"))
    signed = h.get("signed_in") if isinstance(h.get("signed_in"), dict) else None
    age = _age_minutes(d.get("last_seen_utc"))
    fresh = age is not None and age <= FRESH_MINUTES      # rc.51: what it said is still likely true
    found = _problems(h)
    return {
        "id": d["id"], "kind": "agent", "name": d["name"], "model": d.get("model") or h.get("model") or "",
        "serial": d.get("serial") or "", "windows": h.get("windows") or d.get("os_version") or "",
        "agent_version": d.get("agent_version") or "", "status": d["status"],
        "person": person, "online": online if d["status"] == "active" else False,
        "offline_text": None if online else ("Offline " + people._ago_text(d.get("last_seen_utc"))
                                             if d.get("last_seen_utc") else "Never reported"),
        "last_seen_utc": d.get("last_seen_utc"), "registered_utc": d.get("registered_utc"),
        "flags": _flags(h), "problems": found if fresh else [],
        # rc.51: what the laptop said at its last report, more than an hour ago (it may be fixed since): grey
        "old_problems": [] if fresh else found, "fresh": fresh,
        "extra_admins": h.get("extra_admins") or [], "signed_in": signed,
        "disk_free_gb": h.get("disk_free_gb"), "disk_total_gb": h.get("disk_total_gb"),
        # rc.50: how and when a laptop left the list (Devices page, Removed; the laptop's page)
        "removed_utc": d.get("removed_utc") if d["status"] != "active" else None,
        "removed_how": d.get("removed_how") if d["status"] != "active" else None,
        "removed_text": (agentapi.REMOVED_TEXT.get(d.get("removed_how") or "", "Removed")
                         if d["status"] != "active" else None),
        # rc.51: a removed laptop whose IO Store still tries to report (signed with its key): Bring back
        "still_trying_utc": d.get("knock_utc") if d["status"] != "active" and d.get("removed_how") == "it" else None,
        "can_bring_back": d["status"] != "active" and d.get("removed_how") == "it",
        "not_reporting": None,
    }


def _not_reporting(row: dict, intune: dict | None) -> dict | None:
    """rc.51: IO Store has not reported for 2 days although Intune saw the laptop in the last day (the laptop is
    on: IO Store is stopped, removed or broken, or the laptop is away from the office network and the VPN)."""
    if row.get("status") != "active" or not intune:
        return None
    seen, synced = row.get("last_seen_utc"), intune.get("last_sync_utc")
    silent, intune_age = _age_minutes(seen), _age_minutes(synced)
    if silent is None or intune_age is None:
        return None
    if silent >= NOT_REPORTING_HOURS * 60 and intune_age <= INTUNE_SEEN_HOURS * 60 and (synced or "") > (seen or ""):
        return {"since_utc": seen, "intune_utc": synced, "days": int(silent // 1440)}
    return None


# --------------------------------------------------------------------------- Devices page
DEVICE_FILTERS = ("all", "online", "offline", "problems", "admins", "older", "no_agent", "noncompliant", "removed",
                  "not_reporting", "still_trying")
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")


def version_key(v: str) -> tuple | None:
    """5.0.0-rc.36 < 5.0.0-rc.41 < 5.0.0 < 5.0.1-rc.1; None for anything else (a test agent says 'test')."""
    m = _VERSION_RE.match(str(v or "").strip())
    if not m:
        return None
    a, b, c, rc = m.groups()
    return int(a), int(b), int(c), 1 if rc is None else 0, int(rc or 0)


def newest_version(rows: list[dict]) -> str:
    """The newest IO Store version a laptop in use reports (the one the others should get)."""
    best, key = "", None
    for r in rows:
        if r.get("kind") == "agent" and r.get("status") == "active":
            k = version_key(r.get("agent_version") or "")
            if k is not None and (key is None or k > key):
                best, key = r["agent_version"], k
    return best


def _all_devices(c) -> list[dict]:
    persons = {r["id"]: {"id": r["id"], "name": r["display_name"], "upn": r["upn"]}
               for r in c.execute("SELECT id, display_name, upn FROM people")}
    intune = [dict(r) for r in c.execute("SELECT * FROM intune_devices WHERE gone_utc IS NULL")]
    by_device = {i["device_id"]: i for i in intune if i["device_id"]}
    rows = []
    for d in c.execute("SELECT * FROM devices"):
        d = dict(d)
        row = _device_row(d, persons.get(d["person_id"]))
        row["intune"] = _intune_info(by_device.get(d["id"])) if d["status"] == "active" else None
        row["not_reporting"] = _not_reporting(row, row["intune"])
        rows.append(row)
    for i in intune:
        if not i["device_id"]:
            rows.append(_intune_row(i, persons.get(i["person_id"])))
    newest = version_key(newest_version(rows))
    for row in rows:                                 # an older IO Store than the newest one on a laptop in use
        k = version_key(row.get("agent_version") or "") if row.get("kind") == "agent" else None
        row["older"] = bool(newest and k is not None and k < newest)
    return rows


def _is(row: dict, f: str) -> bool:
    live = row["status"] == "active"
    if f == "all":
        return live or row["kind"] == "intune"
    if f == "online":
        return live and row["online"]
    if f == "offline":
        return live and not row["online"]
    if f == "problems":
        return live and bool(row["problems"])
    if f == "admins":
        return live and bool(row["extra_admins"]) and bool(row.get("fresh"))
    if f == "not_reporting":
        return live and bool(row.get("not_reporting"))
    if f == "still_trying":
        return row["kind"] == "agent" and not live and bool(row.get("still_trying_utc"))
    if f == "older":
        return live and bool(row.get("older"))
    if f == "no_agent":
        return row["kind"] == "intune"
    if f == "noncompliant":
        return (live or row["kind"] == "intune") and (row.get("intune") or {}).get("compliance") == "noncompliant"
    if f == "removed":
        return row["kind"] == "agent" and not live
    return False


# rc.51: a click on a column title sorts the list by it (again: the other way)
DEVICE_SORTS = ("name", "person", "status", "health", "intune", "windows", "version", "last")


def _device_sort_key(sort: str):
    if sort == "name":
        return lambda r: r["name"].lower()
    if sort == "person":
        return lambda r: ((r.get("person") or {}).get("name") or "\uffff").lower()
    if sort in ("status", "last"):
        return lambda r: (r.get("last_seen_utc") or "")
    if sort == "health":
        return lambda r: (len(r.get("problems") or []), len(r.get("old_problems") or []))
    if sort == "intune":
        return lambda r: ((r.get("intune") or {}).get("compliance") or "")
    if sort == "windows":
        return lambda r: (r.get("windows") or "")
    if sort == "version":
        return lambda r: version_key(r.get("agent_version") or "") or (-1,)
    return None


def device_rows(db: Database, filter_: str = "all", q: str = "", sort: str = "", desc: bool = False) -> tuple:
    """Every row of the Devices list for this filter, search and sort (also its download), the counts and the
    newest version."""
    filter_ = filter_ if filter_ in DEVICE_FILTERS else "all"
    q = (q or "").strip().lower()[:100]
    with db.conn() as c:
        rows = _all_devices(c)
    counts = {f: sum(1 for r in rows if _is(r, f)) for f in DEVICE_FILTERS}
    newest = newest_version(rows)
    rows = [r for r in rows if _is(r, filter_)]
    if q:
        rows = [r for r in rows if q in r["name"].lower() or q in r["model"].lower() or q in r["serial"].lower()
                or q in (r.get("agent_version") or "").lower()
                or (r["person"] and (q in r["person"]["name"].lower() or q in r["person"]["upn"].lower()))]
    rows.sort(key=lambda r: (not r["problems"], not r["online"], r["kind"] != "agent", r["name"]))
    key = _device_sort_key(sort) if sort in DEVICE_SORTS else None
    if key:
        rows.sort(key=key, reverse=desc)
    return rows, counts, newest


def devices_list(db: Database, filter_: str = "all", q: str = "", limit: int = 100, offset: int = 0,
                 sort: str = "", desc: bool = False) -> dict:
    rows, counts, newest = device_rows(db, filter_, q, sort, desc)
    total = len(rows)
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    return {"total": total, "offset": offset, "limit": limit, "counts": counts, "newest_version": newest,
            "rows": rows[offset:offset + limit]}


def _health_text(r: dict) -> tuple[str, str]:
    now = ", ".join(r.get("problems") or [])
    old = ", ".join(r.get("old_problems") or [])
    return now, old


def devices_csv(db: Database, filter_: str = "all", q: str = "", sort: str = "", desc: bool = False) -> str:
    """rc.51: the Devices list as a CSV file (the filter, search and sort in use; every row, not one page)."""
    import csv
    import io
    rows, _, newest = device_rows(db, filter_, q, sort, desc)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Laptop", "Model", "Serial number", "User", "User email", "Status", "Last report (UTC)",
                "Health now", "Health at the last report", "Intune", "Windows", "IO Store version", "Older version",
                "IO Store not reporting since (UTC)", "Removed", "Removed (UTC)"])
    for r in rows:
        now, old = _health_text(r)
        if r["kind"] == "intune":
            status = "Agent not installed"
        elif r["status"] != "active":
            status = r.get("removed_text") or "Removed"
        else:
            status = "Online" if r["online"] else (r.get("offline_text") or "Offline")
        person = r.get("person") or {}
        w.writerow([people._csv_cell(x) for x in (
            r["name"], r.get("model"), r.get("serial"), person.get("name"), person.get("upn"), status,
            r.get("last_seen_utc"), now, old, (r.get("intune") or {}).get("compliance_text"), r.get("windows"),
            r.get("agent_version"), "yes" if r.get("older") else "", (r.get("not_reporting") or {}).get("since_utc"),
            r.get("removed_text") if r["status"] != "active" and r["kind"] == "agent" else "",
            r.get("removed_utc"))])
    return out.getvalue()


def intune_device_detail(db: Database, intune_row_id: int) -> dict | None:
    with db.conn() as c:
        i = c.execute("SELECT * FROM intune_devices WHERE id=?", (intune_row_id,)).fetchone()
        if not i:
            return None
        i = dict(i)
        p = c.execute("SELECT id, display_name, upn FROM people WHERE id=?", (i["person_id"],)).fetchone() \
            if i["person_id"] else None
    person = {"id": p["id"], "name": p["display_name"], "upn": p["upn"]} if p else None
    row = _intune_row(i, person)
    row["agent_device_id"] = i["device_id"]
    return row


def _member_kind(m: dict, baseline: set, signed_sid: str, extra: set, known: set | None = None,
                 device_name: str = "") -> tuple[str, str]:
    """(kind, words) for one member of the Administrators group."""
    sid, name = m.get("sid", ""), m.get("name", "")
    if sid.startswith("S-1-5-21-") and sid.endswith("-500"):
        return "builtin", "The built-in Administrator account of Windows"
    if sid.startswith("S-1-12-1-") and name == sid:
        return "entra", "An Entra ID role (Global Administrator or Device Administrator)"
    if signed_sid and sid == signed_sid:
        return "user", "The person using this laptop"
    if known and knownaccts.is_known_member(known, name, sid, device_name):
        return "it", "IT's own account (Settings, Security, Known IT accounts)"
    if name in extra or sid not in baseline:
        return "added", "Added after the agent started"
    return "earlier", "Was already there when the agent started"


def device_detail(db: Database, device_id: int) -> dict | None:
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not d:
            return None
        d = dict(d)
        p = c.execute("SELECT id, display_name, upn FROM people WHERE id=?", (d["person_id"],)).fetchone() \
            if d["person_id"] else None
        apps_n = c.execute("SELECT COUNT(*) FROM device_apps WHERE device_id=?", (device_id,)).fetchone()[0]
        intune = c.execute("SELECT * FROM intune_devices WHERE device_id=? AND gone_utc IS NULL", (device_id,)).fetchone()
        session = c.execute("SELECT * FROM admin_sessions WHERE device_id=? AND ended_utc IS NULL AND ends_utc > ? "
                            "ORDER BY started_utc DESC LIMIT 1", (device_id, now_utc())).fetchone()
    person = {"id": p["id"], "name": p["display_name"], "upn": p["upn"]} if p else None
    row = _device_row(d, person)
    known = knownaccts.names_cached(db)
    h = people._health(d["health_json"])
    baseline = json.loads(d.get("baseline_json") or "{}")
    signed = h.get("signed_in") if isinstance(h.get("signed_in"), dict) else {}
    extra = set(h.get("extra_admins") or [])
    admins = []
    for m in h.get("admins") or []:
        if isinstance(m, dict):
            kind, words = _member_kind(m, set(baseline.get("admins", [])), (signed or {}).get("sid", ""), extra,
                                       known, d.get("name") or "")
            admins.append({"name": m.get("name"), "sid": m.get("sid"), "kind": kind, "text": words,
                           "flag": m.get("name") in extra})
    new_accounts = {a.lower() for a in h.get("local_accounts_new") or []}
    accounts = [{"name": a.get("name"), "enabled": a.get("enabled"),
                 "new": str(a.get("name", "")).lower() in new_accounts,
                 "it": str(a.get("name", "")).lower() in known}
                for a in h.get("local_accounts") or [] if isinstance(a, dict)]
    row.update({
        "intune": _intune_info(dict(intune)) if intune else None,
        "health": h, "admins": admins, "accounts": accounts, "last_ip": d.get("last_ip"),
        "os_version": d.get("os_version"), "apps_count": apps_n,
        "baseline_utc": baseline.get("admins_utc"),
        "admin_session": ({"id": session["id"], "started_utc": session["started_utc"], "ends_utc": session["ends_utc"]}
                          if session else None),
        "store_tester": bool(d.get("store_tester")),
    })
    row["not_reporting"] = _not_reporting(row, row["intune"])
    with db.conn() as c:                     # rc.52: the laptop's open alerts, one click from its page
        row["open_alerts"] = c.execute("SELECT COUNT(*) FROM alerts WHERE device_id=? AND status!='resolved'",
                                       (device_id,)).fetchone()[0]
    return row


def check_not_reporting(db: Database) -> int:
    """rc.51 (every 10 minutes): one alert per silence for a laptop whose IO Store stopped reporting while Intune still
    sees it. It closes by itself when the laptop reports again (LAPTOP_ONLINE). Returns how many alerts were made."""
    with db.conn() as c:
        rows = [r for r in _all_devices(c) if r.get("kind") == "agent" and r.get("not_reporting")]
        done = {(r["device_id"]) for r in c.execute(
            "SELECT a.device_id, a.first_utc, d.last_seen_utc FROM alerts a JOIN devices d ON d.id=a.device_id "
            "WHERE a.akey='agent:silent' AND a.first_utc >= COALESCE(d.last_seen_utc, '')")}
    made = 0
    for r in rows:
        if r["id"] in done:
            continue                                   # already told for this silence (open or resolved by IT)
        nr = r["not_reporting"]
        audit.record(db, "LAPTOP_NOT_REPORTING",
                     f"IO Store on {r['name']} has not reported for {nr['days']} days (Intune saw the laptop in the last day)",
                     severity="alert", actor="system", device_id=r["id"], person_id=(r.get("person") or {}).get("id"),
                     # rc.53: the title stays short (lists, Teams); what to check is in the details
                     details={"since_utc": nr["since_utc"], "intune_utc": nr["intune_utc"],
                              "what_to_check": "IO Store may be stopped, removed or broken, or the laptop is away from the office "
                                       "network and the VPN. Open the laptop's page, then Check the agent."})
        made += 1
    return made


def device_apps(db: Database, device_id: int, q: str = "", limit: int = 1000) -> dict:
    q = (q or "").strip()[:100]
    args: list = [device_id]
    where = "device_id=?"
    if q:
        where += " AND (name LIKE ? OR publisher LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    with db.conn() as c:
        total = c.execute(f"SELECT COUNT(*) FROM device_apps WHERE {where}", args).fetchone()[0]
        rows = c.execute(f"SELECT * FROM device_apps WHERE {where} "
                         "ORDER BY COALESCE(install_date, '') DESC, first_seen_utc DESC, name LIMIT ?",
                         args + [max(1, min(int(limit), 2000))]).fetchall()
    from . import iconbank, otherapps
    busy = otherapps.busy_keys(db, device_id)
    last = otherapps.last_tries(db, device_id)
    with db.conn() as c:
        icons = iconbank.for_names(c, [r["name"] for r in rows])
    return {"total": total, "rows": [{
        "key": r["app_key"], "busy": busy.get(r["app_key"]), "icon_sha256": iconbank.icon_of(icons, r["name"]),
        "kept": otherapps.kept(r["app_key"], r["name"]), "last": last.get(r["app_key"]),
        "name": r["name"], "version": r["version"], "publisher": r["publisher"], "install_date": r["install_date"],
        "first_seen_utc": r["first_seen_utc"], "scope": r["scope"], "source": r["source"],
        "source_text": people.SOURCE_TEXT.get(r["source"], r["source"]),
    } for r in rows]}


# --------------------------------------------------------------------------- Overview page
OVERVIEW_PROBLEMS = 6     # laptops listed under "Need a look" (the page links to all of them)
OVERVIEW_RECENT = 30      # events sent; the page shows as many as fit beside the other cards


def _waiting_join(db: Database) -> int:
    from . import joining
    return joining.waiting_count(db)


def overview(db: Database, graph_settings: dict | None = None) -> dict:
    s = people.summary(db)
    with db.conn() as c:
        every = _all_devices(c)
    counts = {f: sum(1 for r in every if _is(r, f)) for f in DEVICE_FILTERS}
    rows = [r for r in every if _is(r, "all")]          # every laptop, not only the first page of the list
    agents = [r for r in rows if r["kind"] == "agent"]
    versions = Counter(r["agent_version"] or "?" for r in agents)
    newest = newest_version(rows)
    problem_rows = sorted((r for r in rows if r["problems"]), key=lambda r: (not r["online"], r["name"]))
    g = graph_settings or {}
    return {
        "summary": s, "device_counts": counts,
        "agent_versions": [{"version": v, "count": n, "older": bool(version_key(newest) and version_key(v)
                                                                     and version_key(v) < version_key(newest))}
                           for v, n in sorted(versions.items(), key=lambda kv: (version_key(kv[0]) or (-1,), kv[1]),
                                              reverse=True)],
        "problem_devices": [{"id": r["id"], "name": r["name"], "problems": r["problems"],
                             "person": r["person"]} for r in problem_rows[:OVERVIEW_PROBLEMS]],
        "intune": {"configured": bool(g.get("configured")), "last_sync_utc": g.get("last_sync_utc"),
                   "last_error": g.get("last_error"), "last_error_utc": g.get("last_error_utc"),
                   "error_since_utc": g.get("error_since_utc"),
                   "next_try_utc": g.get("next_try_utc"),
                   "sync_minutes": g.get("sync_minutes")},
        "recent": audit.list_events(db, limit=OVERVIEW_RECENT, laptops_only=True),
        "waiting_join": _waiting_join(db),               # laptops waiting for IT to allow them (Devices)
    }
