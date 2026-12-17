"""The second clean-up of admin time: a Windows scheduled task that ends admin time when the agent cannot.

Admin time is ended by the agent. Someone who has admin rights could stop the agent (and its watchdog) so the
end never comes. So when admin time starts, the agent also sets up a one-time Windows scheduled task, run as
SYSTEM, a little after the end time:

    \\IO Store\\AdminTimeEnd     runs "<the agent's python> -B -m iostore_agent backstop --data <folder>"
                                 at the end time + 2 minutes, again at every start of Windows (in case the
                                 laptop was off), and as soon as possible when the time was missed

The task does nothing while the agent is alive (it ends admin time itself). When the agent has not written its
health.json for a while, the task removes from Administrators everyone added since admin time started (the same
rule as the agent), closes the person's programs that run with admin rights, writes what it did into the agent's
files (the agent tells the server when it runs again: a red alert, "ended by the second clean-up"), and starts
the agent service again.

While admin time runs, the agent checks every minute that the task is still there. A task that was removed is
made again and reported to IT as a red alert. When admin time ends normally, the task is removed.

Task Scheduler XML is used (not schtasks /SC /ST /SD), so the time does not depend on the language of Windows.
"""

from __future__ import annotations

import logging
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

TASK_NAME = "\\IO Store\\AdminTimeEnd"
AFTER_END_MINUTES = 2            # the task runs this long after the end (the agent ends it first)
AGENT_QUIET_SECONDS = 150        # health.json older than this: the agent is not running
ISO = "%Y-%m-%dT%H:%M:%SZ"

log = logging.getLogger("iostore.backstop")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(text) -> datetime | None:
    try:
        return datetime.strptime(text, ISO).replace(tzinfo=timezone.utc) if isinstance(text, str) else None
    except ValueError:
        return None


def agent_dir() -> Path:
    """The folder that holds the iostore_agent package (so -m iostore_agent finds it)."""
    return Path(__file__).resolve().parent.parent


def task_command(data_dir: str | Path) -> tuple[str, str, str]:
    """(program, arguments, working folder) of the task."""
    exe = sys.executable or "python.exe"
    if exe.lower().endswith("pythonw.exe"):
        exe = exe[:-len("pythonw.exe")] + "python.exe"
    args = f'-B -m iostore_agent backstop --data "{data_dir}"'
    return exe, args, str(agent_dir())


def task_xml(run_at_local: datetime, data_dir: str | Path) -> str:
    """The task, as Task Scheduler XML. run_at_local: the laptop's local time, without a time zone."""
    exe, args, workdir = task_command(data_dir)
    start = run_at_local.replace(microsecond=0, tzinfo=None).isoformat()
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>IO Store</Author>
    <Description>Ends admin time given by IT if the IO Store Agent cannot (the second clean-up). Made and removed by the IO Store Agent.</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>{start}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <BootTrigger>
      <Delay>PT2M</Delay>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>{escape(args)}</Arguments>
      <WorkingDirectory>{escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def run_at_for(ends_utc: str) -> datetime | None:
    """The local time the task runs: the end of admin time + 2 minutes."""
    end = _parse(ends_utc)
    if end is None:
        return None
    return (end + timedelta(minutes=AFTER_END_MINUTES)).astimezone().replace(tzinfo=None)


# ---------------------------------------------------------------------- Windows (schtasks)
def _schtasks(args: list[str], timeout: int = 60) -> tuple[int, str]:
    from .winact import _run
    return _run(["schtasks", *args], timeout)


def task_set(name: str, xml: str) -> tuple[bool, str]:
    """Make the task (or replace it). Task Scheduler reads the XML file as UTF-16."""
    fd, path = tempfile.mkstemp(prefix="iostore-task-", suffix=".xml")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(b"\xff\xfe" + xml.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16-le"))
        code, text = _schtasks(["/Create", "/TN", name, "/XML", path, "/F"])
        return code == 0, text.strip()[-300:]
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def task_exists(name: str) -> bool:
    code, _ = _schtasks(["/Query", "/TN", name], 30)
    return code == 0


def task_delete(name: str) -> bool:
    code, _ = _schtasks(["/Delete", "/TN", name, "/F"], 30)
    return code == 0


# ---------------------------------------------------------------------- the task's own run
def agent_alive(files) -> bool:
    health = files.read_health() or {}
    written = _parse(health.get("written_utc"))
    return bool(written and (_now() - written).total_seconds() < AGENT_QUIET_SECONDS)


def cleanup_targets(admin: dict, members: list[dict]) -> list[dict]:
    """Who leaves Administrators: everyone added since admin time started (never blindly: without the list from
    the start, only the person's own account). The same rule as the agent's end of admin time."""
    before = set(admin.get("before") or [])
    if before:
        return [m for m in members if m.get("sid") not in before]
    return [m for m in members if m.get("sid") == admin.get("sid") and not admin.get("already_admin")]


def run(files, sysapi=None, actions=None, start_service=None) -> dict:
    """The task's work. Returns what was done: {"done": bool, "why": text, "removed": [...], ...}.

    files: the agent's AgentFiles; sysapi/actions: winsys/winact (made-up ones in the self-tests)."""
    state = files.state()
    admin = state.get("admin") if isinstance(state.get("admin"), dict) else None
    if not admin:
        return {"done": False, "why": "no admin time is running"}
    ends = _parse(admin.get("ends_utc"))
    if ends is None or _now() < ends:
        return {"done": False, "why": "admin time has not ended yet"}
    if agent_alive(files):
        return {"done": False, "why": "the agent is running and ends admin time itself"}
    if sysapi is None:
        from . import winsys as sysapi          # Windows only
    if actions is None:
        from . import winact as actions         # Windows only
    removed, problems, closed = [], [], []
    try:
        members = sysapi.administrators()
    except Exception as exc:  # noqa: BLE001
        members = []
        problems.append(f"the Administrators group could not be read: {exc}"[:200])
    for m in cleanup_targets(admin, members):
        try:
            actions.admin_remove(m["sid"])
            removed.append(m.get("name") or m["sid"])
        except Exception as exc:  # noqa: BLE001
            problems.append(f"{m.get('name') or m['sid']}: {exc}"[:200])
    sid = admin.get("sid")
    if sid and not admin.get("already_admin"):
        try:
            for pid in list(actions.pids()):
                info = actions.process_info(pid)
                if info and info.get("elevated") and info.get("sid") == sid and pid != os.getpid():
                    if actions.stop_process(pid):
                        closed.append(info.get("name") or str(pid))
        except Exception:  # noqa: BLE001 - removing the rights is what matters
            pass
    from . import changes
    now = _now().strftime(ISO)
    report = {"session_id": admin.get("session_id"), "job_id": admin.get("job_id"), "reason": "backstop",
              "details": {"removed": removed, "problems": problems, "closed": sorted(set(closed))[:50],
                          "backstop": True}}
    state = files.state()                        # read again: as little time as possible between read and write
    state["admin"] = None
    state.pop("admin", None)
    state["admin_last"] = {"session_id": admin.get("session_id"), "job_id": admin.get("job_id"), "sid": sid,
                           "ended_utc": now, "watch_until_utc": now, "removed": removed,
                           "already_admin": bool(admin.get("already_admin"))}
    state["admin_report"] = report               # the agent sends it to the server when it runs again
    if problems:
        state["cleanup_retry"] = {"before": sorted(admin.get("before") or []), "sid": sid,
                                  "already_admin": admin.get("already_admin"), "tries": 0}
    files.save_state(state)
    who = admin.get("account") or sid
    text = (f"Admin time of {who} ended by the second clean-up: the IO Store Agent was not running at the end. "
            + ("Removed from Administrators: " + ", ".join(removed) + "." if removed else "Nobody to remove.")
            + (" Problems: " + "; ".join(problems) if problems else ""))
    files.add_events([changes.event("ADMIN_TIME_BACKSTOP", text,
                                    {"removed": removed, "problems": problems, "closed": sorted(set(closed))[:50],
                                     "account": who, "ends_utc": admin.get("ends_utc")})])
    if start_service is None:
        def start_service():
            from .service import SERVICE_NAME
            from .winact import _run
            _run(["sc.exe", "start", SERVICE_NAME], 60)
    try:
        start_service()
    except Exception:  # noqa: BLE001
        pass
    return {"done": True, "why": "the agent was not running", "removed": removed, "problems": problems,
            "closed": closed}


def cmd_backstop(args) -> int:
    """python -m iostore_agent backstop --data <folder>   (run by the scheduled task, as SYSTEM)"""
    from .local import AgentFiles
    files = AgentFiles(args.data)
    try:
        result = run(files)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL the second clean-up could not run: {exc}")
        return 1
    if not files.state().get("admin"):
        try:                                     # nothing left to do: the task removes itself
            task_delete(TASK_NAME)
        except Exception:  # noqa: BLE001
            pass
    print(("OK " if result.get("done") else "INFO ") + result.get("why", ""))
    return 0
