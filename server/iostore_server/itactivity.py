"""IT activity (rc.44): who of IT signed in to the panel, when and from where, and what each one did there.

Only IT owners see this page. Everything comes from the activity log (nothing new is written for it): every change
made in the panel is logged with its IT account as "Name (username)", and every sign-in, sign-out, refused sign-in
and lock as its own event. The page lists them per IT account, sign-ins or changes, with a search, a date range and
a CSV download, and shows who is signed in now (from the panel's sign-ins).

IT accounts' own sign-ins and account changes (IT_PRIVATE_TYPES) are left out of the Activity page for IT viewers
and approvers: only IT owners see them, here and on the Activity page.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from . import audit
from .db import Database

USERNAME_RE = re.compile(r"\(([^()\s]{1,64})\)$")
KINDS = ("all", "signins", "changes")


def usernames(db: Database) -> list[str]:
    """Every IT account's username, also an earlier one (renamed: its sign-ins name it)."""
    with db.conn() as c:
        names = {r["username"] for r in c.execute("SELECT username FROM it_users")}
        for r in c.execute("SELECT DISTINCT actor FROM events WHERE type='IT_SIGNIN'"):
            m = USERNAME_RE.search(str(r["actor"] or ""))
            if m:
                names.add(m.group(1))
    return sorted(n for n in names if n)


def accounts(db: Database) -> list[dict]:
    """The IT accounts with their last sign-in (newest first), for the page's list and its 'Who' choice."""
    with db.conn() as c:
        users = [dict(r) for r in c.execute(
            "SELECT id, username, display_name, role, active, created_utc FROM it_users ORDER BY display_name")]
        last = {}
        for r in c.execute("SELECT actor, MAX(ts_utc) AS ts FROM events WHERE type='IT_SIGNIN' GROUP BY actor"):
            m = USERNAME_RE.search(str(r["actor"] or ""))
            if m and (m.group(1) not in last or str(r["ts"]) > last[m.group(1)]):
                last[m.group(1)] = str(r["ts"])
    for u in users:
        u["active"] = bool(u["active"])
        u["last_signin_utc"] = last.get(u["username"])
    users.sort(key=lambda u: (u["last_signin_utc"] or ""), reverse=True)
    return users


def signed_in_now(db: Database, idle_minutes: int) -> list[dict]:
    """The panel's sign-ins that are still open (used within the idle time), newest use first."""
    now = datetime.now(timezone.utc)
    since = (now - timedelta(minutes=max(1, int(idle_minutes)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    from .security import _browser
    with db.conn() as c:
        rows = c.execute(
            "SELECT s.token_hash, s.created_utc, s.last_seen_utc, s.ip, s.user_agent, s.method, u.username, "
            "u.display_name, u.role "
            "FROM sessions s JOIN it_users u ON u.id = s.user_id WHERE s.last_seen_utc >= ? AND s.expires_utc > ? "
            "ORDER BY s.last_seen_utc DESC", (since, stamp)).fetchall()
    return [{"username": r["username"], "name": r["display_name"], "role": r["role"], "since_utc": r["created_utc"],
             "last_seen_utc": r["last_seen_utc"], "address": r["ip"], "browser": _browser(r["user_agent"] or ""),
             "method": r["method"] or "password", "ref": str(r["token_hash"] or "")[:16]} for r in rows]


def filters(db: Database, who: str = "", kind: str = "all", q: str = "", since: str = "", until: str = "") -> dict:
    """The activity log filters for the page (audit.list_events / count_events / iter_events)."""
    names = usernames(db)
    out: dict = {"it_actors": tuple(names)}
    who = (who or "").strip()
    if who:
        if who not in names:
            raise ValueError("No IT account has this username.")
        out["it_who"] = who
    if kind in ("signins", "changes"):
        out["it_kind"] = kind
    if q:
        out["q"] = q.strip()[:100]
    if since:
        out["since"] = since
    if until:
        out["until"] = until
    return out


def page(db: Database, flt: dict, limit: int = 50, before: int | None = None, after: int | None = None) -> dict:
    items = audit.list_events(db, limit, before, after_seq=after, **flt)
    every = {k: v for k, v in flt.items() if k != "it_kind"}
    return {"events": items, "total": audit.count_events(db, **flt),
            "counts": {k: audit.count_events(db, **every, **({"it_kind": k} if k != "all" else {})) for k in KINDS}}
