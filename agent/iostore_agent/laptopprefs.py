"""The laptop's update choices from the IO Store app's Settings, kept by the agent (5.0.0-rc.30).

    auto_updates   True (standard): apps are updated by themselves (IT's automatic rule). False: nothing is updated
                   by itself here, IT can't update apps here either, and the person updates them on the Updates page
                   (the person decides fully). Any person signed in to this laptop can change it; it is for the
                   whole laptop, like the apps installed for everyone.
    hold_metered   True (standard): automatic updates wait while the laptop is on a metered connection (a mobile
                   hotspot, metered Wi-Fi), as Windows Update does. An update the person starts is not held.
    metered        what the person's IO Store app read from Windows (its connection cost), with when; None: not known.
                   An answer older than METERED_FRESH is not used.

Kept in the agent's state.json ("laptop_prefs", "metered"), sent with every heartbeat ("prefs"). Plain Python.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

METERED_FRESH = 15 * 60          # seconds: the IO Store app reads the connection every 3 minutes
WHY = {"auto_off": "automatic updates are turned off on this laptop (IO Store app, Settings)",
       "metered": "this laptop is on a metered connection, and automatic updates wait there (IO Store app, Settings)"}


def _iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get(state: dict) -> dict:
    p = state.get("laptop_prefs") if isinstance(state.get("laptop_prefs"), dict) else {}
    return {"auto_updates": p.get("auto_updates") is not False, "hold_metered": p.get("hold_metered") is not False,
            "by": str(p.get("by") or "")[:200], "utc": str(p.get("utc") or "")[:20]}


def metered(state: dict, now: float | None = None) -> bool | None:
    m = state.get("metered") if isinstance(state.get("metered"), dict) else {}
    if not isinstance(m.get("value"), bool):
        return None
    if (time.time() if now is None else now) - float(m.get("at") or 0) > METERED_FRESH:
        return None
    return m["value"]


def change(state: dict, data: dict, by: str) -> tuple[dict, list[str]]:
    """The person changed a choice. Returns (the new choices, what changed: e.g. ["auto_updates"])."""
    cur = get(state)
    changed = []
    for k in ("auto_updates", "hold_metered"):
        if isinstance(data.get(k), bool) and data[k] != cur[k]:
            cur[k] = data[k]
            changed.append(k)
    if changed:
        cur["by"], cur["utc"] = str(by or "")[:200], _iso()
        state["laptop_prefs"] = cur
    return cur, changed


def set_metered(state: dict, value, kind: str = "", now: float | None = None) -> bool:
    """What the IO Store app read. Returns True when it changed (the server is told now)."""
    v = value if isinstance(value, bool) else None
    before = metered(state, now)
    state["metered"] = {"value": v, "kind": str(kind or "")[:40], "at": time.time() if now is None else now}
    return v != before


def held(state: dict, now: float | None = None) -> str:
    """Why automatic updates don't run here now: auto_off, metered, or '' (they run)."""
    p = get(state)
    if not p["auto_updates"]:
        return "auto_off"
    if p["hold_metered"] and metered(state, now) is True:
        return "metered"
    return ""


def report(state: dict, now: float | None = None) -> dict:
    """For the heartbeat."""
    p = get(state)
    return {"auto_updates": p["auto_updates"], "hold_metered": p["hold_metered"], "metered": metered(state, now),
            "by": p["by"], "utc": p["utc"]}


def is_auto(job: dict) -> bool:
    """An update the IO Store started by itself (IT's automatic rule), or one IT started (the laptop page, Update on
    every laptop): with automatic updates off neither runs here. An update the person pressed runs."""
    pl = job.get("payload") or {}
    if job.get("kind") == "install" and isinstance(pl.get("update"), dict):
        return bool(pl["update"].get("auto"))
    if job.get("kind") == "other_update":
        return bool(pl.get("auto")) or str(pl.get("by") or "") == "it"
    return False
