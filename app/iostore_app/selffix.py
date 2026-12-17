"""Fix a problem yourself: the IO Store app's own part, run as the person (the agent's part, as SYSTEM, is
iostore_agent/selffix.py). Then the agent is told, for the activity log.

    disk    the person's own temporary files older than a day
    teams   close Microsoft Teams (new and classic) and clear its cache; it builds it again when opened
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

OLD_SECONDS = 24 * 3600
CREATE_NO_WINDOW = 0x08000000
TEAMS_PROGRAMS = ("ms-teams.exe", "Teams.exe")
TEAMS_CACHES = (("Packages", "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams"),)   # in %LOCALAPPDATA%
TEAMS_CLASSIC = ("Cache", "blob_storage", "databases", "GPUCache", "IndexedDB", "Local Storage", "tmp")  # %APPDATA%\Microsoft\Teams


def remove_old_files(folder: Path, older_than: float = OLD_SECONDS) -> tuple[int, int]:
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
                (Path(root) / name).rmdir()
            except OSError:
                pass
    return count, freed


def _mb(n: int) -> str:
    return f"{n / 1048576:.0f} MB" if n >= 1048576 else f"{max(n, 0) // 1024} KB"


def _stop_teams() -> None:
    for name in TEAMS_PROGRAMS:          # only this person's own programs (taskkill without /F asks them to close)
        try:
            subprocess.run(["taskkill", "/IM", name, "/FI", "USERNAME eq %s" % os.environ.get("USERNAME", "")],
                           capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        except (OSError, subprocess.SubprocessError):
            pass
    time.sleep(3)
    for name in TEAMS_PROGRAMS:
        try:
            subprocess.run(["taskkill", "/IM", name, "/F", "/FI", "USERNAME eq %s" % os.environ.get("USERNAME", "")],
                           capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        except (OSError, subprocess.SubprocessError):
            pass


def person_part(action: str, stop_teams=None) -> dict:
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    roaming = Path(os.environ.get("APPDATA", ""))
    if action == "disk":
        n, freed = remove_old_files(Path(os.environ.get("TEMP") or str(local / "Temp")))
        return {"ok": True, "freed": freed, "message": f"Freed {_mb(freed)} of your own temporary files ({n} files)."}
    if action == "teams":
        (stop_teams or _stop_teams)()
        freed = 0
        for parts in TEAMS_CACHES:
            p = local.joinpath(*parts)
            if p.is_dir():
                freed += sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
                shutil.rmtree(p, ignore_errors=True)
        classic = roaming / "Microsoft" / "Teams"
        for name in TEAMS_CLASSIC:
            p = classic / name
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
        return {"ok": True, "freed": freed, "message": "Teams was closed and its cache cleared. Open Teams again: "
                "the first start takes a little longer."}
    return {"ok": False, "message": "This repair is not known."}
