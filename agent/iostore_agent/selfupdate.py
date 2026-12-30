"""IO Store updates itself from the IO Store server (rc.51), like the Microsoft Store updates itself.

The heartbeat answer can offer a newer IO Store: {version, sha256, size, signature}. Then, in its own thread:

 1. The offer must be NEWER than this IO Store, and signed with the update key of the IO Store installed here
    (package.json "update_key", put there by the build PC). A server that was broken into cannot pass anything else.
 2. The update file is downloaded (POST /api/agent/file; its SHA-256 checked) into C:\\ProgramData\\IOStore\\Update
    (only SYSTEM and Administrators can open it), and unpacked there, every path checked.
 3. The package inside must be that version, with the same update key.
 4. The package's install.ps1 runs as SYSTEM through a one-time Windows task (\\IO Store\\IO Store Update): the same
    install Intune runs. It stops this agent, puts the new files in place and starts the new agent.
 5. The new agent sees selfupdate.json at its start: the update worked, the task and the files are removed. An
    agent that is still the old version 40 minutes later tells the server the install failed (the server offers
    it again 6 hours later, 3 tries in all).

Each step is told to the server (POST /api/agent/self-update: downloading, installing, failed). Nothing happens
while running from the source folder (no package.json: no update key), during admin time (the server does not
offer it then), or while another update is under way.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from . import VERSION

log = logging.getLogger("iostore.selfupdate")

SIG_PREFIX = "IOSTORE-UPDATE-1"
TASK_NAME = "\\IO Store\\IO Store Update"
STATE_FILE = "selfupdate.json"
INSTALL_WAIT_MINUTES = 40          # still the old version this long after the install started: it failed
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILES = 20000
ISO = "%Y-%m-%dT%H:%M:%SZ"


def version_key(v: str):
    m = VERSION_RE.match(str(v or "").strip())
    if not m:
        return None
    a, b, c, rc = m.groups()
    return int(a), int(b), int(c), 1 if rc is None else 0, int(rc or 0)


def signed_text(version: str, sha256: str, size: int) -> bytes:
    return "\n".join([SIG_PREFIX, version, sha256.lower(), str(int(size))]).encode("utf-8")


def signature_ok(public_b64: str, offer: dict) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True))
        key.verify(base64.b64decode(str(offer["signature"]), validate=True),
                   signed_text(str(offer["version"]), str(offer["sha256"]), int(offer["size"])))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def check_offer(offer, installed_version: str, update_key: str | None) -> tuple[bool, str]:
    """(take it, why not). A wrong signature is a reason to tell the server; an older offer is not."""
    if not isinstance(offer, dict):
        return False, ""
    version, sha, size = offer.get("version"), str(offer.get("sha256") or ""), offer.get("size")
    want, have = version_key(version), version_key(installed_version)
    if want is None or not SHA_RE.match(sha) or not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        return False, "the offer is not complete"
    if have is None or want <= have:
        return False, ""                                   # not newer: never an older or the same version
    if not update_key:
        return False, ""                                   # the source folder (building): never updated this way
    if not signature_ok(update_key, offer):
        return False, "the update is not signed with the update key of the IO Store on this laptop"
    return True, ""


def safe_extract(zip_path: Path, dest: Path) -> list[str]:
    """Unpacks the update file into dest; every name must stay inside dest. Returns the names."""
    dest = dest.resolve()
    names = []
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError("the update file has too many files")
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or any(p in ("..", "") for p in name.rstrip("/").split("/")):
                raise ValueError(f"the update file has a name that leaves its folder: {name[:80]}")
            target = (dest / name).resolve()
            if target != dest and dest not in target.parents:
                raise ValueError(f"the update file has a name that leaves its folder: {name[:80]}")
            if name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
            names.append(name)
    return names


def check_package(folder: Path, version: str, update_key: str) -> str:
    """'' when the unpacked package is the offered version with the same update key, else why not."""
    if not (folder / "install.ps1").is_file():
        return "the update has no install.ps1"
    inner = folder / f"IOStore-{version}.zip"
    if not inner.is_file():
        return f"the update has no IOStore-{version}.zip"
    try:
        with zipfile.ZipFile(inner) as z:
            pkg = json.loads(z.read("package.json").decode("utf-8-sig"))
    except (zipfile.BadZipFile, KeyError, ValueError, OSError) as exc:
        return f"the package could not be read: {exc}"[:200]
    if not isinstance(pkg, dict) or pkg.get("version") != version:
        return "the package inside is another version"
    if pkg.get("update_key") != update_key:
        return "the package inside has another update key (a new key comes only from Intune)"
    return ""


def task_xml(command: str, arguments: str, workdir: str) -> str:
    """The one-time task that runs install.ps1 as SYSTEM (started at once with schtasks /Run; no trigger)."""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>IO Store</Author>
    <Description>Installs the IO Store update the IO Store Agent checked (signed by IT's build PC). Made and removed by the IO Store Agent.</Description>
  </RegistrationInfo>
  <Triggers />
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
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(command)}</Command>
      <Arguments>{escape(arguments)}</Arguments>
      <WorkingDirectory>{escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def install_command(folder: Path) -> tuple[str, str, str]:
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                      "powershell.exe")
    return ps, f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{folder / "install.ps1"}"', str(folder)


def _now() -> str:
    return datetime.now(timezone.utc).strftime(ISO)


def _age_minutes(utc: str | None) -> float:
    try:
        when = datetime.strptime(str(utc), ISO).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return 1e9
    return (datetime.now(timezone.utc) - when).total_seconds() / 60


class SelfUpdater:
    """One update at a time. post(path, data) -> answer or None (the agent's _post); client() -> the Client."""

    def __init__(self, files, post, client, update_key=None, version: str = VERSION, run_task=None):
        self.files = files
        self.post = post
        self.client = client
        self.version = version
        self._update_key = update_key
        self._run_task = run_task or _run_task
        self._lock = threading.Lock()
        self._busy = False
        self.root = Path(files.dir).parent / "Update"
        self.state_path = Path(files.dir) / STATE_FILE

    def update_key(self) -> str:
        if self._update_key is not None:
            return self._update_key
        from .local import package_info
        return str(package_info().get("update_key") or "")

    # ------------------------------------------------------------------ the state between the old and the new agent
    def _read_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_state(self, data: dict) -> None:
        tmp = self.state_path.with_name(STATE_FILE + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _clean(self) -> None:
        try:
            from .backstop import task_delete, task_exists
            if task_exists(TASK_NAME):
                task_delete(TASK_NAME)
        except Exception:  # noqa: BLE001 - only tidying
            log.debug("The update task could not be removed", exc_info=True)
        shutil.rmtree(self.root, ignore_errors=True)
        try:
            self.state_path.unlink()
        except OSError:
            pass

    def check_after_start(self) -> str:
        """At every start and every heartbeat: done, failed or waiting ('' when there was no update)."""
        st = self._read_state()
        if not st.get("version"):
            return ""
        have, want = version_key(self.version), version_key(st["version"])
        if have is not None and want is not None and have >= want:
            log.info("IO Store updated itself to %s", self.version)
            self._clean()
            return "done"
        if _age_minutes(st.get("started_utc")) >= INSTALL_WAIT_MINUTES:
            log.error("The IO Store update to %s did not finish", st["version"])
            self.post("/api/agent/self-update", {
                "state": "failed", "version": st["version"],
                "message": "the install did not finish (see C:\\ProgramData\\IOStore\\Package\\install.log)"})
            self._clean()
            return "failed"
        return "waiting"

    # ------------------------------------------------------------------ an offer from the heartbeat
    def consider(self, offer) -> bool:
        """Starts the update in its own thread when the offer is good. True when it started."""
        if self.check_after_start() == "waiting":
            return False                                  # an install is under way
        take, why = check_offer(offer, self.version, self.update_key())
        if not take:
            if why and isinstance(offer, dict) and version_key(offer.get("version")):
                self.post("/api/agent/self-update", {"state": "failed", "version": offer["version"], "message": why})
            return False
        with self._lock:
            if self._busy:
                return False
            self._busy = True
        threading.Thread(target=self._run, args=(dict(offer),), name="self-update", daemon=True).start()
        return True

    def _run(self, offer: dict) -> None:
        version = offer["version"]
        try:
            self.run_now(offer)
        except Exception as exc:  # noqa: BLE001 - every failure is told to the server
            log.exception("The IO Store update to %s failed", version)
            self.post("/api/agent/self-update", {"state": "failed", "version": version,
                                                 "message": f"{type(exc).__name__}: {exc}"[:400]})
            shutil.rmtree(self.root, ignore_errors=True)
        finally:
            with self._lock:
                self._busy = False

    def run_now(self, offer: dict) -> None:
        """Download, check, unpack and start the install (the steps at the top). Raises on a failure."""
        version, sha, size = offer["version"], offer["sha256"].lower(), int(offer["size"])
        key = self.update_key()
        client = self.client() if callable(self.client) else self.client
        if client is None:
            raise RuntimeError("the agent is not connected to the server")
        free = shutil.disk_usage(Path(self.files.dir).anchor or "C:\\").free
        if free < size * 4:
            raise RuntimeError(f"not enough free disk space ({free // 1048576} MB free, {size * 4 // 1048576} MB needed)")
        self.post("/api/agent/self-update", {"state": "downloading", "version": version})
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            from .local import make_private
            make_private(self.root)
        except Exception:  # noqa: BLE001 - only on Windows; the folder is under ProgramData\IOStore anyway
            pass
        zip_path = self.root / f"IOStore-{version}-update.zip"
        client.download("/api/agent/file", {"sha256": sha}, zip_path, sha, size + 1, timeout=1800)
        folder = self.root / version
        safe_extract(zip_path, folder)
        why = check_package(folder, version, key)
        if why:
            raise RuntimeError(why)
        zip_path.unlink(missing_ok=True)
        self.post("/api/agent/self-update", {"state": "installing", "version": version})
        self._write_state({"version": version, "from": self.version, "started_utc": _now()})
        ok, text = self._run_task(task_xml(*install_command(folder)))
        if not ok:
            try:
                self.state_path.unlink()
            except OSError:
                pass
            raise RuntimeError(f"the install task could not start: {text}"[:300])
        log.info("IO Store %s is being installed (the agent stops and the new one starts)", version)
        time.sleep(1)


def _run_task(xml: str) -> tuple[bool, str]:
    """Windows: make the one-time task and start it."""
    from .backstop import _schtasks, task_set
    ok, text = task_set(TASK_NAME, xml)
    if not ok:
        return False, text
    code, out = _schtasks(["/Run", "/TN", TASK_NAME], 60)
    return code == 0, out.strip()[-300:]
