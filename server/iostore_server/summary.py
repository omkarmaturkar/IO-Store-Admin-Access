"""The weekly summary email: every Monday from 09:00 India time, to the email alerts' addresses, when IT ticked
"A weekly summary" on the Email alerts card. Send now (Settings) sends it at once.

One email: laptops (how many, protection off, not seen for 7 days, Intune laptops without the agent), admin time
(how often, how long, who most), requests, red alerts, app updates waiting, backups and the copy off the VM, and
the go-live checks still open.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import timedelta

from . import audit, mailer, views
from .db import ISO, Database, now_utc, parse_utc

log = logging.getLogger("iostore.summary")

SENT_SETTING = "summary_sent_week"
SEND_HOUR_IST = 9
IST = timedelta(hours=5, minutes=30)
LIST_MAX = 12


def _ist_now():
    return parse_utc(now_utc()) + IST


def due(db: Database) -> bool:
    now = _ist_now()
    if now.weekday() != 0 or now.hour < SEND_HOUR_IST:
        return False
    week = now.strftime("%G-W%V")
    return db.get_setting(SENT_SETTING) != week and mailer.get(db).get("summary") and mailer.get(db).get("on")


def _minutes(a: str, b: str) -> int:
    x, y = parse_utc(a), parse_utc(b)
    return max(0, int((y - x).total_seconds() // 60)) if x and y else 0


def facts(db: Database, cfg, golive: dict | None = None, offsite: dict | None = None) -> tuple[str, list]:
    now = parse_utc(now_utc())
    since = (now - timedelta(days=7)).strftime(ISO)
    out: list[tuple[str, str]] = []
    lap = views.devices_list(db, "all", limit=500)
    counts, rows = lap["counts"], lap["rows"]
    agents = [r for r in rows if r.get("kind") == "agent" and r.get("status") == "active"]
    quiet = [r["name"] for r in agents if (r.get("last_seen_utc") or "") < since]
    out.append(("Laptops", f"{counts.get('all', 0)} in all: {len(agents)} with the IO Store agent, "
                f"{counts.get('no_agent', 0)} in Intune without it, {counts.get('noncompliant', 0)} not compliant in Intune"))
    bad = [f"{r['name']}: {', '.join(r.get('problems') or [])}" for r in rows if r.get("problems")]
    out.append(("Protection or health problems", "; ".join(bad[:LIST_MAX]) + (f"; and {len(bad) - LIST_MAX} more"
                                                                                 if len(bad) > LIST_MAX else "")
                if bad else "None"))
    out.append(("Not seen for 7 days", ", ".join(quiet[:LIST_MAX]) + (f" and {len(quiet) - LIST_MAX} more"
                                                                        if len(quiet) > LIST_MAX else "")
                if quiet else "None"))
    with db.conn() as c:
        sessions = [dict(r) for r in c.execute(
            "SELECT a.started_utc, COALESCE(a.ended_utc, a.ends_utc) AS end_utc, p.display_name AS person "
            "FROM admin_sessions a LEFT JOIN people p ON p.id=a.person_id WHERE a.started_utc >= ?", (since,))]
        reqs = [dict(r) for r in c.execute("SELECT kind, status FROM requests WHERE created_utc >= ?", (since,))]
        waiting = c.execute("SELECT COUNT(*) FROM requests WHERE status='waiting'").fetchone()[0]
        upd_apps = c.execute("SELECT COUNT(DISTINCT winget_id), COUNT(DISTINCT device_id) FROM other_updates").fetchone()
        store_upd = c.execute("SELECT COUNT(DISTINCT store_app_id), COUNT(DISTINCT device_id) FROM app_updates").fetchone()
        alerts_new = c.execute("SELECT COUNT(*) FROM alerts WHERE first_utc >= ?", (since,)).fetchone()[0]
        alerts_open = c.execute("SELECT COUNT(*) FROM alerts WHERE status!='resolved'").fetchone()[0]
        kinds = [dict(r) for r in c.execute(
            "SELECT kind, COUNT(*) AS n FROM alerts WHERE first_utc >= ? GROUP BY kind ORDER BY n DESC", (since,))]
    per = defaultdict(lambda: [0, 0])
    for s in sessions:
        p = per[s["person"] or "unknown"]
        p[0] += 1
        p[1] += _minutes(s["started_utc"], s["end_utc"])
    total_min = sum(v[1] for v in per.values())
    top = sorted(per.items(), key=lambda kv: (-kv[1][1], kv[0]))[:5]
    out.append(("Admin time", f"{len(sessions)} times, {total_min} minutes in all"
                + (": " + ", ".join(f"{n} ({c} times, {m} min)" for n, (c, m) in top) if top else "")))
    by = defaultdict(int)
    for r in reqs:
        by[r["status"]] += 1
    out.append(("Requests to IT", f"{len(reqs)} new: " + ", ".join(f"{v} {k}" for k, v in sorted(by.items()))
                + f". Waiting now: {waiting}" if reqs else f"None new. Waiting now: {waiting}"))
    from .alertq import KIND_TEXT
    out.append(("Red alerts", f"{alerts_new} new, {alerts_open} still open"
                + (" (" + ", ".join(f"{KIND_TEXT.get(k['kind'], k['kind'])}: {k['n']}" for k in kinds[:6]) + ")"
                   if kinds else "")))
    out.append(("App updates waiting", f"{store_upd[0]} IO Store app(s) on {store_upd[1]} laptop(s); "
                f"{upd_apps[0]} other app(s) on {upd_apps[1]} laptop(s)"))
    out.append(("Backups", f"last nightly backup {db.get_setting('last_backup_date') or 'none yet'}; copy off the VM: "
                + ((offsite or {}).get("last_ok_utc", "")[:10] or "none yet")))
    if golive:
        open_items = [i["title"] for i in golive["items"] if i["state"] != "done"]
        out.append(("Go-live checks", f"{golive['done']} of {golive['total']} done"
                    + ("; open: " + "; ".join(open_items[:8]) if open_items else "")))
    sl = audit.seal(db)
    if sl:
        out.append(("Activity log seal", f"{sl['text']} (keep this email: Settings, Security, Activity log check "
                                         "uses it later to prove that no row up to this one was rewritten)"))
    start, end = (now + IST - timedelta(days=7)), now + IST
    title = f"Weekly summary, {start.strftime('%d %b')} to {end.strftime('%d %b %Y')}"
    return title, out


def send(db: Database, cfg, actor: str = "system (weekly summary)", golive: dict | None = None,
         offsite: dict | None = None) -> dict:
    s = mailer.get(db)
    if not s.get("on") or not mailer.ready(s):
        return {"ok": False, "message": "Turn on email alerts first."}
    title, rows = facts(db, cfg, golive, offsite)
    text = ("What happened on the laptops with the IO Store in the last 7 days. Open the panel for the details.")
    m = mailer.build("summary", title, text, rows, "info", cfg["base_url"] + "/#/overview", cfg["org_name"])
    week = _ist_now().strftime("%G-W%V")
    with db.tx() as c:
        mailer.enqueue(c, m)
    db.set_setting(SENT_SETTING, week, "system")
    mailer.wake()
    audit.record(db, "SUMMARY_SENT", f"Weekly summary emailed: {title}", actor=actor,
                 details={"to": s.get("to"), "rows": [r[0] for r in rows]})
    return {"ok": True, "message": f"Weekly summary sent to {', '.join(s.get('to') or [])}."}
