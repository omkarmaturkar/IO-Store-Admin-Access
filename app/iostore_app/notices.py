"""Which reminders to show next to the clock, worked out from what the agent says (no Windows parts here).

    compare(memory, status, rows) -> (notices, new memory)

memory is what was seen last time (kept in the person's own app folder), so a reminder is shown once,
also across restarts. The first time requests (or admin time) are seen, they are only remembered, not shown.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

# a notification that an app is installed, updated or uninstalled: Settings, Notifications can turn these off
# (rc.30). Problems, IT's answers, admin time, restarts and IT's deadlines to close an app always show.
APP_DONE = re.compile(r" (is installed|is updated|is uninstalled|updates when you close it)$")


def is_app_done(n: dict) -> bool:
    return bool(APP_DONE.search(str(n.get("title") or "")))

WARN_MINUTES = 5


def parse(text: str | None) -> datetime | None:
    try:
        return datetime.strptime(text or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def clock(text: str | None) -> str:
    """'2026-12-10T10:00:00Z' -> '15:30' in this laptop's time zone."""
    dt = parse(text)
    return dt.astimezone().strftime("%H:%M") if dt else ""


def for_person(message, name: str) -> str:
    """The agent's words for IT, made right for the person: without "IT can add ... in the panel" advice."""
    why = str(message or "")
    if why.startswith(name + ": "):
        why = why[len(name) + 2:]
    why = re.sub(r"[;,]\s*if not, IT can add[^.]*", "", why)
    why = why[:1].upper() + why[1:]
    keep = [x.strip() for x in re.split(r"(?<=[.!?])\s+", why)
            if x.strip() and "panel" not in x and not x.startswith("IT can add")]
    text = " ".join(keep).strip()
    if text and text[-1] not in ".!?":
        text += "."
    return (text + " IT can see what went wrong." if text else "IT can see what went wrong.")[:240]


def _key(r: dict) -> str:
    return f"{r.get('status')}:{r.get('ok')}"


def _what(r: dict) -> str:
    return str(r.get("app_name") or "the app")


def _note(r: dict) -> str:
    note = str(r.get("decision_note") or "").strip()
    return f"IT's note: {note}" if note else ""


def _for_request(r: dict, before: str | None) -> dict | None:
    kind, status, ok = r.get("kind"), r.get("status"), r.get("ok")
    was = (before or "").split(":")[0]
    if kind == "app":
        if status == "approved" and was == "waiting":
            return {"title": f"IT approved {_what(r)}", "text": "It installs in the background. You can keep working.",
                    "page": "requests"}
        if status == "done" and ok and r.get("update"):
            return {"title": f"{_what(r)} is updated", "text": "You have the newest version now.", "page": "updates"}
        if status == "done" and ok:
            return {"title": f"{_what(r)} is installed", "text": "You can find it in the Start menu.", "page": "store"}
        if status == "done" and r.get("update"):
            return {"title": f"{_what(r)} could not be updated",
                    "text": "IT can see what went wrong. You can try again from the Updates page.", "page": "updates"}
        if status == "done":
            return {"title": f"{_what(r)} could not be installed",
                    "text": "IT can see what went wrong. You can try again from the IO Store.", "page": "requests"}
        if status == "denied":
            return {"title": f"IT said no to {_what(r)}", "text": _note(r) or "Open the IO Store to see your requests.",
                    "page": "requests"}
        if status == "expired":
            return {"title": f"Your request for {_what(r)} expired", "text": "You can ask again in the IO Store.",
                    "page": "requests"}
    elif kind == "admin_time":
        given, asked = r.get("minutes_given"), r.get("minutes_asked")
        if status == "approved" and not was and r.get("source") == "it":
            return {"title": "IT gave you admin time",
                    "text": f"{minutes_text(given or asked)}. It starts on this laptop in a moment.", "page": "admin"}
        if status == "approved" and was == "waiting":
            other = isinstance(given, int) and isinstance(asked, int) and given != asked
            return {"title": "IT approved your admin time",
                    "text": (f"IT gave you {minutes_text(given)} (you asked for {minutes_text(asked)})" if other
                             else minutes_text(given or asked)) + ". It starts on this laptop in a moment.",
                    "page": "admin"}
        if status == "done" and not ok:
            return {"title": "Admin time could not start", "text": "Please tell IT. Open the IO Store for details.",
                    "page": "admin"}
        if status == "denied":
            return {"title": "IT said no to admin time", "text": _note(r) or "Open the IO Store to see your requests.",
                    "page": "requests"}
        if status == "expired":
            return {"title": "Your admin time request expired", "text": "You can ask again in the IO Store.",
                    "page": "admin"}
    elif kind == "uninstall":
        if status == "approved" and was == "waiting":
            return {"title": f"IT approved uninstalling {_what(r)}", "text": "It is removed in the background.",
                    "page": "installed"}
        if status == "done" and ok:
            return {"title": f"{_what(r)} is uninstalled", "text": "It is removed from this laptop.", "page": "installed"}
        if status == "done":
            return {"title": f"{_what(r)} could not be uninstalled", "text": "IT can see what went wrong.",
                    "page": "installed"}
        if status == "denied":
            return {"title": f"IT said no to uninstalling {_what(r)}", "text": _note(r) or "", "page": "requests"}
    elif kind == "suggestion":
        if status == "done" and was == "waiting":
            return {"title": f"IT took your suggestion: {_what(r)}",
                    "text": "When IT adds it, you will find it in the IO Store.", "page": "store"}
        if status == "denied":
            return {"title": f"IT said no to your suggestion {_what(r)}", "text": _note(r) or "",
                    "page": "requests"}
    return None


def minutes_text(minutes) -> str:
    """15 minutes, 1 hour, 1 hour 30 minutes."""
    if not isinstance(minutes, int) or minutes <= 0:
        return "admin time"
    if minutes < 60:
        return f"{minutes} minutes"
    h, m = divmod(minutes, 60)
    return f"{h} hour{'s' if h > 1 else ''}" + (f" {m} minutes" if m else "")


def compare(memory: dict, status: dict | None, rows: list[dict] | None, now: datetime | None = None
            ) -> tuple[list[dict], dict]:
    now = now or datetime.now(timezone.utc)
    out: list[dict] = []
    new = {"rows_init": bool(memory.get("rows_init")), "admin_init": bool(memory.get("admin_init")),
           "seen": dict(memory.get("seen") or {}), "admin": dict(memory.get("admin") or {}),
           "un_init": bool(memory.get("un_init")), "un_seen": list(memory.get("un_seen") or []),
           "restart_init": bool(memory.get("restart_init")), "restart": str(memory.get("restart") or ""),
           "wait_init": bool(memory.get("wait_init")), "waits": list(memory.get("waits") or []),
           "upd_init": bool(memory.get("upd_init")), "upd_seen": list(memory.get("upd_seen") or [])}

    # an update that waits because the app is open (once), and IT's deadline to close it (once per time)
    if status is not None and isinstance(status.get("close_waits"), list):
        first = not new["wait_init"]
        new["wait_init"] = True
        for w in status["close_waits"]:
            if not isinstance(w, dict) or not isinstance(w.get("job_id"), int):
                continue
            name = str(w.get("name") or "The app")
            for tag, show in ((f"{w['job_id']}", not w.get("auto")), (f"{w['job_id']}@{w.get('close_at')}", bool(w.get("close_at")))):
                if not show or tag in new["waits"]:
                    continue
                new["waits"] = (new["waits"] + [tag])[-60:]
                if first and "@" not in tag:
                    continue
                if "@" in tag:
                    out.append({"title": f"{name} closes at {clock(w['close_at'])} to update",
                                "text": f"IT set it to be updated now. Save your work in {name}. It opens again after "
                                        "the update.", "page": "updates"})
                else:
                    out.append({"title": f"{name} updates when you close it",
                                "text": f"{name} is open. It updates as soon as you close it, or click Close and update "
                                        "in IO Store.", "page": "updates"})

    if rows is not None:
        first = not new["rows_init"]
        new["rows_init"] = True
        seen = {}
        for r in rows:
            if not isinstance(r, dict) or not isinstance(r.get("id"), int):
                continue
            key = str(r["id"])
            before = new["seen"].get(key)
            seen[key] = _key(r)
            if not first and before != seen[key]:
                n = _for_request(r, before)
                if n:
                    out.append(n)
        new["seen"] = seen

    if status is not None and isinstance(status.get("uninstalls"), list):
        first = not new["un_init"]
        new["un_init"] = True
        for u in status["uninstalls"]:
            if not isinstance(u, dict) or not u.get("id") or u["id"] in new["un_seen"]:
                continue
            new["un_seen"] = (new["un_seen"] + [u["id"]])[-50:]
            if first:
                continue
            name = str(u.get("name") or "The app")
            if u.get("ok"):
                out.append({"title": f"{name} is uninstalled", "text": "It is removed from this laptop.", "page": "store"})
            else:
                out.append({"title": f"{name} could not be uninstalled", "text": for_person(u.get("message"), name),
                            "page": "store"})

    # an app that is not in the IO Store, updated because you pressed Update: how it ended (like the Microsoft Store)
    if status is not None and isinstance(status.get("updates_done"), list):
        first = not new["upd_init"]
        new["upd_init"] = True
        for u in status["updates_done"]:
            if not isinstance(u, dict) or not u.get("id") or u["id"] in new["upd_seen"]:
                continue
            new["upd_seen"] = (new["upd_seen"] + [u["id"]])[-50:]
            if first:
                continue
            name = str(u.get("name") or "The app")
            version = str(u.get("version") or "")
            if u.get("ok"):
                text = (f"It is version {version} now" if version else "It has the newest version now") + \
                       (", installed for everyone on this laptop." if u.get("moved") else ".")
                out.append({"title": f"{name} is updated", "text": text, "page": "updates"})
            else:
                out.append({"title": f"{name} could not be updated", "text": for_person(u.get("message"), name),
                            "page": "updates"})

    if status is not None and isinstance(status.get("restart"), dict):
        first = not new["restart_init"]
        new["restart_init"] = True
        apps = sorted(str(x) for x in (status["restart"].get("apps") or []) if isinstance(x, str))
        key = "|".join(apps)
        if apps and key != new["restart"] and not first:
            names = apps[0] if len(apps) == 1 else ", ".join(apps[:-1]) + " and " + apps[-1]
            out.append({"title": "Restart needed", "text": f"Restart your laptop when you can, to finish installing {names}.",
                        "page": "store"})
        new["restart"] = key

    if status is not None:
        first = not new["admin_init"]
        new["admin_init"] = True
        rules = status.get("rules") if isinstance(status.get("rules"), dict) else {}
        w = rules.get("admin_warn_minutes")
        warn = w if isinstance(w, int) and not isinstance(w, bool) and 1 <= w <= 30 else WARN_MINUTES
        closes = rules.get("admin_close_at_end") is not False
        save_text = ("Save your work in programs you opened as administrator: they are closed at the end." if closes
                     else "Save your work in programs you opened as administrator.")
        a = status.get("admin") if isinstance(status.get("admin"), dict) else None
        mine = a if a and a.get("running") else None
        had = new["admin"].get("ends_utc")
        if mine:
            ends = mine.get("ends_utc")
            if ends != had:
                if not first and had and mine.get("changed_utc"):
                    later = (parse(ends) or now) > (parse(had) or now)
                    out.append({"title": (f"IT gave you more admin time: until {clock(ends)}" if later
                                          else f"IT shortened your admin time: until {clock(ends)}"),
                                "text": save_text,
                                "page": "admin"})
                elif not first:
                    out.append({"title": f"You have admin rights until {clock(ends)}",
                                "text": "When Windows asks for an admin password, sign in with your own work account.",
                                "page": "admin"})
                new["admin"] = {"ends_utc": ends, "warned": False}
            end = parse(ends)
            left = (end - now).total_seconds() / 60 if end else None
            start = parse(mine.get("started_utc"))
            long_enough = not start or not end or (end - start).total_seconds() / 60 > warn + 1
            if left is not None and 0 < left <= warn and long_enough and not new["admin"].get("warned"):
                if not first:
                    n = max(1, round(left))
                    out.append({"title": f"Admin time ends in {n} minute{'s' if n != 1 else ''}",
                                "text": f"At {clock(ends)}. {save_text}", "page": "admin"})
                new["admin"]["warned"] = True
        elif had:
            if not first:
                out.append({"title": "Admin time has ended", "text": "Your account is a standard account again.",
                            "page": "admin"})
            new["admin"] = {}
    return out, new
