"""The Activity page for many laptops: a summary per laptop for a period, and counts per kind of event.

The full list of events stays in audit.list_events (paged, newest first); this module answers "which laptops
had what" without sending thousands of rows to the browser.
"""

from __future__ import annotations

from .audit import CATEGORIES, _event_filters
from .db import Database

# what the summary counts per laptop (SQL on the events table "e")
COLUMNS = {
    "admin": "e.type = 'ADMIN_TIME_STARTED'",
    "installed": "e.type IN ('SOFTWARE_INSTALLED','STORE_INSTALLED')",
    "removed": "e.type IN ('SOFTWARE_REMOVED','STORE_UNINSTALLED')",
    "changes": "e.type LIKE 'CHANGE\\_%' ESCAPE '\\'",
    "programs": "e.type LIKE 'PROGRAM\\_%' ESCAPE '\\'",
    "warnings": "e.severity = 'warn'",
    "alerts": "e.severity = 'alert' AND json_extract(e.details,'$.self_test') IS NULL",
}
SORTS = {
    "attention": "alerts DESC, warnings DESC, admin DESC, total DESC, last_utc DESC",
    "recent": "last_utc DESC",
    "most": "total DESC, last_utc DESC",
    "name": "d.name COLLATE NOCASE",
}
_FROM = ("FROM events e JOIN devices d ON d.id = e.device_id LEFT JOIN people p ON p.id = d.person_id ")


def _sum(expr: str) -> str:
    return f"SUM(CASE WHEN {expr} THEN 1 ELSE 0 END)"


def laptops(db: Database, since: str | None, until: str | None, q: str | None = None, page: int = 1,
            per_page: int = 25, sort: str = "attention", hidden: bool = False) -> dict:
    """One row per laptop that had activity in the period: counts of admin time, installs, removals, changes,
    programs opened, warnings and red alerts, and the time of its last activity. Laptops needing attention first."""
    page = max(1, int(page))
    per_page = max(10, min(int(per_page), 100))
    where, args = _event_filters(since=since, until=until, hidden=hidden)
    where.append("e.device_id IS NOT NULL")
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(d.name LIKE ? ESCAPE '\\' OR p.display_name LIKE ? ESCAPE '\\')")
        args.extend([like, like])
    w = " WHERE " + " AND ".join(where)
    cols = ", ".join(f"{_sum(expr)} AS {name}" for name, expr in COLUMNS.items())
    with db.conn() as c:
        total = c.execute("SELECT COUNT(DISTINCT e.device_id) " + _FROM + w, args).fetchone()[0]
        rows = c.execute(f"SELECT e.device_id, d.name AS device_name, d.person_id, p.display_name AS person_name, "
                         f"d.last_seen_utc, {cols}, COUNT(*) AS total, MAX(e.ts_utc) AS last_utc " + _FROM + w +
                         f" GROUP BY e.device_id, d.name, d.person_id, p.display_name, d.last_seen_utc "
                         f"ORDER BY {SORTS.get(sort, SORTS['attention'])} LIMIT ? OFFSET ?",
                         args + [per_page, (page - 1) * per_page]).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total, "page": page, "per_page": per_page,
            "pages": max(1, -(-total // per_page)), "sort": sort if sort in SORTS else "attention"}


def kind_counts(db: Database, **filters) -> dict:
    """How many events of each kind the filters give (for the tabs of the events list). Same filters as
    audit.list_events, without a kind; "all" is the total."""
    filters = {k: v for k, v in filters.items() if k not in ("category", "before_seq", "after_seq")}
    where, args = _event_filters(**filters)
    parts = []
    for name, prefixes in CATEGORIES.items():
        parts.append(_sum(" OR ".join("e.type LIKE ?" for _ in prefixes)) + f" AS {name}")
    # the LIKE arguments come first in the SELECT, then the WHERE arguments
    like_args = [p + "%" for prefixes in CATEGORIES.values() for p in prefixes]
    sql = ("SELECT COUNT(*) AS all_, " + ", ".join(parts) + ", " + _sum(COLUMNS["warnings"] + " OR e.severity='alert'") +
           " AS warnings, " + _sum("e.severity = 'alert'") + " AS alerts "
           "FROM events e LEFT JOIN people p ON p.id = e.person_id LEFT JOIN devices d ON d.id = e.device_id" +
           (" WHERE " + " AND ".join(where) if where else ""))
    with db.conn() as c:
        r = c.execute(sql, like_args + args).fetchone()
    out = {k: int(r[k] or 0) for k in r.keys()}
    out["all"] = out.pop("all_")
    return out
