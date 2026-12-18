"""What the person chose in the IO Store app's Settings for their laptop (5.0.0-rc.30), as Microsoft Store does.

The agent sends it with every heartbeat ("prefs"), kept in devices.prefs_json:

    auto_updates   True: the IO Store updates apps by itself (IT's rules: automatic updates, test laptops first);
                   False: nothing is updated by itself on this laptop, and IT can't update apps there either (the
                   person decides fully; they update apps themselves on the Updates page)
    hold_metered   True: automatic updates wait while the laptop is on a metered connection (a mobile hotspot,
                   metered Wi-Fi), as Windows Update does
    metered        what the person's IO Store app read from Windows (None: not known)
    by, utc        who changed auto_updates or hold_metered last, and when

An agent older than 5.0.0-rc.30 sends nothing: the laptop has the standard choices (automatic, wait on metered).
"""

from __future__ import annotations

import json

DEFAULT = {"auto_updates": True, "hold_metered": True, "metered": None, "by": "", "utc": ""}
HELD_TEXT = {
    "auto_off": "The person turned automatic updates off on this laptop (IO Store app, Settings): apps are updated "
                "only when they press Update.",
    "metered": "This laptop is on a metered connection (a mobile hotspot or metered Wi-Fi): automatic updates wait "
               "until it is not.",
}


def clean(raw) -> dict | None:
    """The choices a heartbeat carries; None when it carries none (an older agent)."""
    if not isinstance(raw, dict):
        return None
    out = dict(DEFAULT)
    for k in ("auto_updates", "hold_metered"):
        if isinstance(raw.get(k), bool):
            out[k] = raw[k]
    out["metered"] = raw["metered"] if isinstance(raw.get("metered"), bool) else None
    out["by"] = str(raw.get("by") or "")[:200]
    out["utc"] = str(raw.get("utc") or "")[:20]
    return out


def read(text) -> dict:
    """The choices kept for a laptop (devices.prefs_json); the standard ones when none were sent."""
    try:
        data = json.loads(text) if text else None
    except (TypeError, ValueError):
        data = None
    return clean(data) or dict(DEFAULT)


def held(prefs: dict) -> str:
    """Why automatic updates do not run on this laptop now: auto_off, metered, or '' (they run)."""
    if not prefs.get("auto_updates", True):
        return "auto_off"
    if prefs.get("hold_metered", True) and prefs.get("metered") is True:
        return "metered"
    return ""


def for_device(c, device_id: int) -> dict:
    row = c.execute("SELECT prefs_json FROM devices WHERE id=?", (device_id,)).fetchone()
    return read(row["prefs_json"] if row else None)


def view(prefs: dict) -> dict:
    """For the panel's laptop page."""
    why = held(prefs)
    return {"auto_updates": prefs["auto_updates"], "hold_metered": prefs["hold_metered"], "metered": prefs["metered"],
            "by": prefs["by"], "utc": prefs["utc"], "held": why, "held_text": HELD_TEXT.get(why, "")}
