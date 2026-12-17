"""Finding changes: compare what the laptop looks like now with the last check.

Pure Python (no Windows calls), so it can be checked anywhere. The first time a
part is seen it is only remembered: changes are reported from the second check on.
Per-user parts (Run keys, user PATH) are only readable while that user is signed
in, so a user who signed out keeps their last known values instead of looking
"removed".
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

ISO = "%Y-%m-%dT%H:%M:%SZ"
QUOTE_OPEN, QUOTE_CLOSE = "\u201c", "\u201d"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime(ISO)


def event(type_: str, summary: str, details: dict | None = None) -> dict:
    return {"uid": secrets.token_hex(16), "type": type_, "summary": summary[:400],
            "details": details or {}, "ts_utc": now_iso()}


def q(text: str) -> str:
    return f"{QUOTE_OPEN}{text}{QUOTE_CLOSE}"


def _path_parts(value: str | None) -> dict[str, str]:
    """PATH text -> {normalised: as written}."""
    out: dict[str, str] = {}
    for part in (value or "").split(";"):
        p = part.strip()
        if p:
            out[p.rstrip("\\").lower()] = p
    return out


def path_changes(old: str | None, new: str | None) -> tuple[list[str], list[str]]:
    a, b = _path_parts(old), _path_parts(new)
    added = [b[k] for k in b if k not in a]
    removed = [a[k] for k in a if k not in b]
    return added, removed


def merge_users(old_users: dict, new_users: dict) -> dict:
    """Users not readable now keep their last known values."""
    merged = dict(old_users or {})
    merged.update(new_users or {})
    return merged


def find_changes(old: dict, new: dict, current_user_sid: str = "") -> list[dict]:
    """old/new: snapshots made by the collectors. Returns events to send."""
    events: list[dict] = []
    if not old:
        return events

    # local accounts -------------------------------------------------------
    if "accounts" in old and "accounts" in new:
        o, n = old["accounts"], new["accounts"]
        for k in n.keys() - o.keys():
            name = n[k]["name"]
            events.append(event("CHANGE_ACCOUNT", f"New local account {q(name)} created",
                                {"action": "added", "account": name, "enabled": n[k].get("enabled")}))
        for k in o.keys() - n.keys():
            name = o[k]["name"]
            events.append(event("CHANGE_ACCOUNT", f"Local account {q(name)} removed",
                                {"action": "removed", "account": name}))
        for k in n.keys() & o.keys():
            was, now = o[k].get("enabled"), n[k].get("enabled")
            if was is not None and now is not None and was != now:
                name = n[k]["name"]
                events.append(event("CHANGE_ACCOUNT",
                                    f"Local account {q(name)} " + ("turned on" if now else "turned off"),
                                    {"action": "enabled" if now else "disabled", "account": name}))

    # Administrators group -------------------------------------------------
    if "admins" in old and "admins" in new:
        o, n = old["admins"], new["admins"]
        for sid in n.keys() - o.keys():
            events.append(event("CHANGE_ADMINS", f"{n[sid]} added to the Administrators group",
                                {"action": "added", "member": n[sid], "sid": sid,
                                 "is_session_user": bool(current_user_sid and sid == current_user_sid)}))
        for sid in o.keys() - n.keys():
            events.append(event("CHANGE_ADMINS", f"{o[sid]} removed from the Administrators group",
                                {"action": "removed", "member": o[sid], "sid": sid}))

    # services and drivers -------------------------------------------------
    for part, type_, word in (("services", "CHANGE_SERVICE", "service"), ("drivers", "CHANGE_DRIVER", "driver")):
        if part in old and part in new:
            o, n = old[part], new[part]
            paths = new.get(part + "_paths", {})
            for k in sorted(n.keys() - o.keys()):
                events.append(event(type_, f"New {word}: {n[k]}",
                                    {"action": "added", "name": k, "display": n[k], "path": paths.get(k, "")}))
            for k in sorted(o.keys() - n.keys()):
                events.append(event(type_, f"{word.capitalize()} removed: {o[k]}",
                                    {"action": "removed", "name": k, "display": o[k]}))

    # scheduled tasks ------------------------------------------------------
    if "tasks" in old and "tasks" in new:
        o, n = set(old["tasks"]), set(new["tasks"])
        now_info, old_info = new.get("task_info") or {}, old.get("task_info") or {}

        def about(info: dict, t: str) -> dict:
            i = info.get(t) if isinstance(info.get(t), dict) else {}
            out = {"runs": str(i.get("runs") or "")}
            if i.get("windows_own"):
                out["windows_own"] = str(i["windows_own"])     # checked on the laptop (winsys.windows_own_task)
            return out
        for t in sorted(n - o):
            events.append(event("CHANGE_TASK", f"New scheduled task: {t}",
                                {"action": "added", "task": t, **about(now_info, t)}))
        for t in sorted(o - n):
            events.append(event("CHANGE_TASK", f"Scheduled task removed: {t}",
                                {"action": "removed", "task": t, **about(old_info, t)}))

    # startup items (Run keys and Startup folders) ------------------------
    def startup_diff(o: dict, n: dict, who: str = "") -> None:
        suffix = f" (for {who})" if who else ""
        for k in sorted(n.keys() - o.keys()):
            events.append(event("CHANGE_STARTUP", f"New startup item: {k.split(chr(92))[-1]}{suffix}",
                                {"action": "added", "where": k, "command": n[k]}))
        for k in sorted(o.keys() - n.keys()):
            events.append(event("CHANGE_STARTUP", f"Startup item removed: {k.split(chr(92))[-1]}{suffix}",
                                {"action": "removed", "where": k, "command": o[k]}))
        for k in sorted(n.keys() & o.keys()):
            if n[k] != o[k]:
                events.append(event("CHANGE_STARTUP", f"Startup item changed: {k.split(chr(92))[-1]}{suffix}",
                                    {"action": "changed", "where": k, "command": n[k], "was": o[k]}))

    if "startup" in old and "startup" in new:
        startup_diff(old["startup"], new["startup"])

    # PATH ------------------------------------------------------------------
    def path_diff(o: str | None, n: str | None, scope: str, who: str = "") -> None:
        added, removed = path_changes(o, n)
        if not added and not removed:
            return
        bits = []
        if added:
            bits.append("added " + ", ".join(added))
        if removed:
            bits.append("removed " + ", ".join(removed))
        label = "PATH changed" if scope == "machine" else f"User PATH of {who} changed"
        events.append(event("CHANGE_PATH", f"{label}: " + "; ".join(bits),
                            {"action": "changed", "scope": scope, "added": added, "removed": removed, "user": who}))

    if "path" in old and "path" in new:
        path_diff(old["path"], new["path"], "machine")

    # per-user parts, only for users readable both times ------------------
    ou, nu = old.get("users") or {}, new.get("users") or {}
    for sid in nu.keys() & ou.keys():
        who = nu[sid].get("account") or sid
        if "run" in ou[sid] and "run" in nu[sid]:
            startup_diff(ou[sid]["run"], nu[sid]["run"], who)
        if "path" in ou[sid] and "path" in nu[sid]:
            path_diff(ou[sid]["path"], nu[sid]["path"], "user", who)

    # Defender exclusions ---------------------------------------------------
    oe, ne = old.get("exclusions"), new.get("exclusions")
    if isinstance(oe, dict) and isinstance(ne, dict) and not oe.get("hidden") and not ne.get("hidden"):
        for kind, word in (("paths", "folder or file"), ("processes", "program"), ("extensions", "file type")):
            a, b = set(oe.get(kind) or []), set(ne.get(kind) or [])
            for x in sorted(b - a):
                events.append(event("CHANGE_DEFENDER", f"Defender exclusion added ({word}): {x}",
                                    {"action": "added", "kind": kind, "value": x}))
            for x in sorted(a - b):
                events.append(event("CHANGE_DEFENDER", f"Defender exclusion removed ({word}): {x}",
                                    {"action": "removed", "kind": kind, "value": x}))
    return events
