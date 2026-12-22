"""Is the laptop's firewall on? Judged the way Windows Security shows it (rc.37).

Before rc.37 the agent read only the laptop's own Windows Firewall setting for each network type (Domain, Private,
Public). When Intune or a group policy turns the firewall on, that policy is what is in force, while the laptop's own
setting can still be off from before (for example how the laptop came from its maker). Windows Security then shows
the firewall on, and the panel showed "Firewall off": a false alarm. Now, in this order:

  1. Windows Security's own answer for the firewall (the Windows Security Center): good is on; poor or snoozed is
     off. It counts another company's firewall program too, when Windows Security knows it.
  2. When Windows Security gives no answer (its service is not running, or it does not watch the firewall): Windows
     Firewall as it is in force for each network type (a group policy's setting first, then Intune's, then the
     laptop's own). It is on when all three network types are on, or when another firewall program is on.
  3. Nothing could be read at all: not known (no alarm).

Only plain data comes in here, so it can be checked on any computer (selftest_step13).
"""

from __future__ import annotations

PROFILES = ("domain", "private", "public")
WSC_GOOD, WSC_NOT_MONITORED, WSC_POOR, WSC_SNOOZE = 0, 1, 2, 3
WSC_TEXT = {WSC_GOOD: "good", WSC_NOT_MONITORED: "not monitored", WSC_POOR: "poor", WSC_SNOOZE: "snoozed"}


def _flag(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    return None


def in_force(local: dict | None, mdm: dict | None, gpo: dict | None) -> dict:
    """Each network type as it is in force: a group policy's value first, then Intune's, then the laptop's own."""
    out: dict = {}
    for p in PROFILES:
        out[p] = None
        for source in (gpo, mdm, local):
            v = _flag(source.get(p)) if isinstance(source, dict) else None
            if v is not None:
                out[p] = v
                break
    return out


def product_on(state) -> bool:
    """A firewall program's productState from Windows Security (root\\SecurityCenter2, FirewallProduct): it is on
    when the second byte has 0x10 (for example 0x061100 on, 0x060100 off)."""
    try:
        return bool((int(state) >> 8) & 0x10)
    except (TypeError, ValueError):
        return False


def judge(local: dict | None, mdm: dict | None, gpo: dict | None, wsc, products) -> dict:
    """What the agent reports as health["firewall"]. The server and the panel use only "on"."""
    profiles = in_force(local, mdm, gpo)
    others = sorted({str(p.get("name") or "").strip() for p in (products or ())
                     if isinstance(p, dict) and p.get("on") and str(p.get("name") or "").strip()})
    windows_on = all(v is True for v in profiles.values())
    known = any(v is not None for v in profiles.values())
    wsc = wsc if isinstance(wsc, int) and wsc in WSC_TEXT else None
    if wsc == WSC_GOOD:
        on, source = True, "Windows Security"
    elif wsc in (WSC_POOR, WSC_SNOOZE):
        on, source = False, "Windows Security"
    elif known or others:
        on, source = (windows_on or bool(others)), "Windows Firewall as in force"
    else:
        on, source = None, ""
    if on and windows_on:
        by = "Windows Firewall"
    elif on and others:
        by = ", ".join(others)
    else:
        by = ""
    return {"on": on, "profiles": profiles, "local": {p: _flag((local or {}).get(p)) for p in PROFILES},
            "security_center": WSC_TEXT.get(wsc) if wsc is not None else None, "others": others,
            "by": by, "source": source}


def describe(f: dict) -> str:
    """One line for 'collect' and logs, for example: on (Windows Security; domain on, private on, public on)."""
    if not isinstance(f, dict):
        return "not known"
    state = "not known" if f.get("on") is None else ("on" if f.get("on") else "OFF")
    parts = []
    if f.get("source"):
        parts.append(str(f["source"]))
    prof = f.get("profiles") or {}
    if any(v is not None for v in prof.values()):
        parts.append(", ".join(f"{k} {'on' if v else ('off' if v is False else '?')}" for k, v in prof.items()))
    if f.get("others"):
        parts.append("other firewall: " + ", ".join(f["others"]))
    return state + (" (" + "; ".join(parts) + ")" if parts else "")
