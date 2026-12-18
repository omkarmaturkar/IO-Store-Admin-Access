"""Is this laptop on a metered connection now? (5.0.0-rc.30; Settings: Wait on a metered connection)

Windows knows it for the connection to the internet (its connection cost): a mobile hotspot, a phone's data, or a
Wi-Fi network set as metered in Windows' settings. The small icon next to the clock asks every few minutes, as the
person (the agent runs as SYSTEM and has no network profile of its own), and tells the agent.

Windows PowerShell reads it from Windows' own Windows.Networking.Connectivity API. parse() is plain Python
(checked anywhere: tests/selftest_step11.py); read() runs on Windows.
"""

from __future__ import annotations

import subprocess

SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "try{"
    "[void][Windows.Networking.Connectivity.NetworkInformation,Windows,ContentType=WindowsRuntime];"
    "$p=[Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile();"
    "if($null -eq $p){'none'}else{$c=$p.GetConnectionCost();"
    "'cost|'+$c.NetworkCostType+'|'+$c.Roaming+'|'+$c.OverDataLimit+'|'+$c.ApproachingDataLimit}"
    "}catch{'error|'+$_.Exception.Message}"
)
METERED_TYPES = ("fixed", "variable")       # Windows' words for a connection that is paid for by the amount used


def parse(text: str) -> tuple[bool | None, str]:
    """(metered, what Windows said). None: not known (no internet connection, or Windows did not say)."""
    line = next((x.strip() for x in str(text or "").splitlines() if x.strip()), "")
    if line == "none":
        return None, "no internet connection"
    parts = line.split("|")
    if len(parts) >= 5 and parts[0] == "cost":
        kind = parts[1].strip()
        roaming, over = parts[2].strip().lower() == "true", parts[3].strip().lower() == "true"
        if kind.lower() in METERED_TYPES or roaming or over:
            return True, kind + (", roaming" if roaming else "") + (", over its data limit" if over else "")
        if kind.lower() == "unrestricted":
            return False, kind
        return None, kind or "unknown"
    if parts and parts[0] == "error":
        return None, ("error: " + "|".join(parts[1:]))[:120]
    return None, "no answer"


def read(timeout: float = 30) -> tuple[bool | None, str]:
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                           capture_output=True, text=True, timeout=timeout, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"not read ({type(exc).__name__})"
    return parse(r.stdout)
