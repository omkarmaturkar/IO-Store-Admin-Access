"""Fix a problem yourself (the IO Store app, My laptop): a short, fixed list of safe repairs.

    disk       free up disk space: Windows' temporary files older than a day, and the Delivery Optimization
               download cache (Windows downloads it again when it needs it). The IO Store app also empties the
               person's own temporary files (as them).
    network    clear the DNS cache, register this laptop's name again and renew its address (the connection
               drops for a few seconds; the VPN may reconnect).
    printing   restart the print spooler and remove stuck print jobs.
    teams      (done by the IO Store app, as the person: iostore_app/selffix.py) close Microsoft Teams and clear
               its cache.

Nothing else can be run: the action is one of these names, never a command. Each repair is in the activity log
(SELF_FIX), and each can be used again after 5 minutes.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

ACTIONS = ("disk", "network", "printing")
PERSON_ACTIONS = ("teams", "disk")       # the IO Store app's own part, reported to the agent for the log
TEXT = {"disk": "Free up disk space", "network": "Fix the network connection", "printing": "Fix printing",
        "teams": "Fix Microsoft Teams"}
AGAIN_SECONDS = 300
OLD_SECONDS = 24 * 3600


def _windir() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows"))


def remove_old_files(folder: Path, older_than: float = OLD_SECONDS) -> tuple[int, int]:
    """Delete files older than this in a folder (and empty folders left). Files in use are skipped.
    Returns (files removed, bytes freed)."""
    now = time.time()
    count = freed = 0
    if not folder.is_dir():
        return 0, 0
    for root, dirs, files in os.walk(folder, topdown=False):
        for name in files:
            p = Path(root) / name
            try:
                st = p.lstat()
                if now - st.st_mtime < older_than:
                    continue
                p.unlink()
                count += 1
                freed += st.st_size
            except OSError:
                continue
        for name in dirs:
            try:
                (Path(root) / name).rmdir()          # only when empty
            except OSError:
                pass
    return count, freed


def _mb(n: int) -> str:
    return f"{n / 1048576:.0f} MB" if n >= 1048576 else f"{max(n, 0) // 1024} KB"


def run(action: str, runner) -> dict:
    """Do a repair as SYSTEM. runner(cmd, timeout) -> (code, output) (winact.run_as_system)."""
    if action == "disk":
        n, freed = remove_old_files(_windir() / "Temp")
        code, _ = runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                          "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue"], 300)
        return {"ok": True, "freed": freed,
                "message": f"Freed {_mb(freed)} of Windows' temporary files ({n} files)"
                + ("; Windows' download cache cleared." if code == 0 else ".")}
    if action == "network":
        steps = []
        for cmd, what in ((["ipconfig", "/flushdns"], "DNS cache cleared"),
                          (["ipconfig", "/registerdns"], "name registered again"),
                          (["ipconfig", "/renew"], "address renewed")):
            code, _ = runner(cmd, 120)
            steps.append(what if code == 0 else what.split(" ")[0] + " could not be done")
        return {"ok": True, "message": "Network: " + ", ".join(steps) + ". If it still does not work, restart the laptop."}
    if action == "printing":
        code, out = runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "Stop-Service Spooler -Force; Start-Sleep -Seconds 2; "
                            "$n=(Get-ChildItem \"$env:SystemRoot\\System32\\spool\\PRINTERS\" -File "
                            "-ErrorAction SilentlyContinue).Count; "
                            "Remove-Item \"$env:SystemRoot\\System32\\spool\\PRINTERS\\*\" -Force -ErrorAction SilentlyContinue; "
                            "Start-Service Spooler; [int]$n"], 180)
        if code != 0:
            return {"ok": False, "message": "Printing could not be restarted: " + (out or "")[-200:]}
        try:
            n = int((out or "0").strip().splitlines()[-1] or 0)
        except ValueError:
            n = 0
        return {"ok": True, "message": f"Printing restarted; {n} stuck print job(s) removed. Print again."}
    return {"ok": False, "message": "This repair is not known."}
