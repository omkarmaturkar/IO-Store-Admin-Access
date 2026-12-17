"""Testing only: let IT approve their own requests for a few days.

Normally nobody approves a request or gives admin time to themselves (the same work email): the panel refuses it and
writes it in the activity log (approvals.self_request). While the IO Store is being tried by one IT person on their
own laptop, an IT owner can allow it for 1 to 30 days (Settings, Admin time). It turns off by itself at the end, an
IT owner can turn it off at any time, every panel page shows a warning while it is on, and each own approval is in
the activity log as a warning.

Saved in the database (settings key "self_approval_until": the UTC time it ends, '' = off).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

KEY = "self_approval_until"
DAYS_MAX = 30
ISO = "%Y-%m-%dT%H:%M:%SZ"


class SelfApprovalError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _now() -> datetime:
    return datetime.now(timezone.utc)


def until(db) -> str:
    """When it ends (UTC text), or '' when it is off or has ended."""
    value = str(db.get_setting(KEY, "") or "")
    try:
        end = datetime.strptime(value, ISO).replace(tzinfo=timezone.utc)
    except ValueError:
        return ""
    return value if end > _now() else ""


def active(db) -> bool:
    return bool(until(db))


def save(db, days, actor: str) -> tuple[str, str]:
    """Turn it on for days (1 to DAYS_MAX) or off (0). Returns (was, now): the end times ('' = off)."""
    if not isinstance(days, int) or isinstance(days, bool) or not 0 <= days <= DAYS_MAX:
        raise SelfApprovalError(f"Choose 1 to {DAYS_MAX} days, or 0 to turn it off.")
    was = until(db)
    now = (_now() + timedelta(days=days)).strftime(ISO) if days else ""
    db.set_setting(KEY, now, actor)
    return was, now
