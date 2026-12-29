"""The agent's own files, kept in one private folder.

    agent.json       server address and this laptop's number (after registration)
    device-key.pem   the laptop's private key (made here, never sent anywhere)
    backup\\         a checked copy of agent.json and device-key.pem (put back if one is damaged or missing)
    state.json       what the laptop looked like at the last check (to find changes); state.json.bak is
                     the last good copy (every 10 minutes)
    outbox.jsonl     events waiting to be sent (kept while the server cannot be reached)
    run.json         this run of the agent: did the last one end cleanly?
    health.json      written every 30 seconds while the agent runs (for the watchdog and "doctor")
    watchdog.json    repairs the laptop package's watchdog made (read and removed by the agent)
    enroll.json      only on a laptop package install that could not register yet: the server and the laptop
                     code, until the agent has registered (then it is deleted)
    scan-now         when this file appears, the agent checks the laptop at once
    stop-now         when this file appears, the agent stops cleanly (used by the build scripts)
    server-address.json  the server's last working address, for when its name cannot be looked up (rc.49)
    logs\\agent.log

Only SYSTEM and the Administrators group can open the folder.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

log = logging.getLogger("iostore.local")

DEFAULT_DATA = r"C:\ProgramData\IOStore\Agent"
# The laptop package puts the program in C:\Program Files\IO Store (agent\, app\, python\, package.json).
# While building on the PC this is C:\IOStore\src, which has no package.json.
PACKAGE_ROOT = Path(__file__).resolve().parents[2]
PRIVATE_SIDS = {"S-1-5-18", "S-1-5-32-544"}       # SYSTEM, Administrators
OUTBOX_MAX_LINES = 20000


# The whole permission list is replaced (not only added to): SYSTEM and Administrators, full control, nothing
# inherited from the folder above and no other entry left over (for example one Windows gave the account that
# made the folder). Folders pass it on to what is inside; files get the same two entries.
PRIVATE_FOLDER_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
PRIVATE_FILE_SDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"


def make_private(path: Path) -> None:
    """Allow only SYSTEM and Administrators (on Windows); a folder or a file."""
    path = Path(path)
    if sys.platform != "win32":
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
        return
    import pywintypes
    import win32security

    sddl = PRIVATE_FOLDER_SDDL if path.is_dir() else PRIVATE_FILE_SDDL
    try:
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, win32security.SDDL_REVISION_1)
        protected = getattr(win32security, "PROTECTED_DACL_SECURITY_INFORMATION", 0x80000000)
        win32security.SetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION | protected,
            None, None, sd.GetSecurityDescriptorDacl(), None)
    except pywintypes.error as exc:
        raise OSError(f"Could not limit access to {path}: {exc.strerror}") from None


def package_info() -> dict:
    """package.json of the laptop package: version, server address, the root certificate to trust. Empty while
    building on the PC."""
    try:
        data = json.loads((PACKAGE_ROOT / "package.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, UnicodeDecodeError):
        return {}


def trusted_root() -> str | None:
    """The only certificate the agent trusts for the server, when the package brings one (pinning); else None
    (then the Windows certificate store is used)."""
    rel = package_info().get("root_ca")
    if not rel:
        return None
    path = PACKAGE_ROOT / str(rel)
    return str(path) if path.is_file() else None


def server_addresses(files: "AgentFiles"):
    """The server's last working address (client.ServerAddresses, rc.49): kept in the agent's private folder,
    first filled from the laptop package (package.json "server_addresses", found by the build PC)."""
    from .client import ServerAddresses
    return ServerAddresses(files.dir / "server-address.json", package_info().get("server_addresses") or [])


def folder_is_private(folder: Path) -> bool | None:
    """True when only SYSTEM and Administrators have access (Windows; a folder or a file). None where it cannot
    be checked."""
    if sys.platform != "win32":
        return None
    from . import winact

    try:
        got = winact.file_aces(str(folder))
    except (OSError, ValueError, AttributeError):
        return False
    if got is None or got[1] is None:
        return False
    for ace_type, _flags, _mask, sid in got[1]:
        if ace_type in winact.DENY_TYPES:
            continue
        if sid not in PRIVATE_SIDS:
            return False
    return True


BUSY_TRIES = 20          # a file another program holds (antivirus, backup, search) is tried again ...
BUSY_WAIT = 0.25         # ... every quarter second, for up to about 5 seconds


def _read_text(path: Path) -> str:
    """Read a whole file. Just after a file was written, another program (antivirus, backup, search) can hold it
    for a moment on Windows: that is not damage, so reading is tried again for up to about 5 seconds."""
    for attempt in range(BUSY_TRIES):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if attempt == BUSY_TRIES - 1:
                raise
            time.sleep(BUSY_WAIT)
    raise AssertionError("not reached")


def _read_bytes(path: Path) -> bytes:
    for attempt in range(BUSY_TRIES):
        try:
            return path.read_bytes()
        except PermissionError:
            if attempt == BUSY_TRIES - 1:
                raise
            time.sleep(BUSY_WAIT)
    raise AssertionError("not reached")


def _replace(src: Path, dst: Path) -> None:
    """os.replace, tried again for a moment while another program holds one of the files."""
    for attempt in range(BUSY_TRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == BUSY_TRIES - 1:
                raise
            time.sleep(BUSY_WAIT)


def _identity_state(cfg_path: Path, key_path: Path) -> str:
    """"ok", "absent" (neither file), "bad" (one missing, or damaged) or "busy" (another program holds it)."""
    if not cfg_path.exists() and not key_path.exists():
        return "absent"
    try:
        cfg = json.loads(_read_text(cfg_path))
        if not (isinstance(cfg, dict) and cfg.get("device_id") and cfg.get("server_url")):
            return "bad"
        key = serialization.load_pem_private_key(_read_bytes(key_path), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            return "bad"
    except PermissionError:
        return "busy"
    except (OSError, ValueError, TypeError, UnicodeDecodeError):
        return "bad"
    return "ok"


def _write_atomic(path: Path, text: str) -> None:
    """Write a whole file so that a reader never sees half of it.

    On Windows the replace can fail for a moment while another program (antivirus, backup, search)
    has the file open, so it is tried again for up to about 5 seconds.
    """
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    _replace(tmp, path)


class AgentFiles:
    def __init__(self, data_dir: str | Path | None = None):
        self.dir = Path(data_dir or DEFAULT_DATA)
        self.config_path = self.dir / "agent.json"
        self.key_path = self.dir / "device-key.pem"
        self.state_path = self.dir / "state.json"
        self.outbox_path = self.dir / "outbox.jsonl"
        self.flag_path = self.dir / "scan-now"
        self.stop_path = self.dir / "stop-now"
        self.backup_dir = self.dir / "backup"
        self.run_path = self.dir / "run.json"
        self.health_path = self.dir / "health.json"
        self.watchdog_path = self.dir / "watchdog.json"
        self.enroll_path = self.dir / "enroll.json"
        self.log_dir = self.dir / "logs"
        self._outbox_lock = threading.Lock()
        self.new_events = threading.Event()      # set when events are queued: the agent sends them at once

    def ensure(self) -> "AgentFiles":
        new = not self.dir.exists()
        self.dir.mkdir(parents=True, exist_ok=True)
        if new or not (self.dir / ".private").exists():
            make_private(self.dir)
            (self.dir / ".private").write_text("folder access set to SYSTEM and Administrators\n", encoding="utf-8")
        self.log_dir.mkdir(exist_ok=True)
        return self

    # ------------------------------------------------------------------ settings
    def config(self) -> dict:
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (ValueError, UnicodeDecodeError, OSError):
            log.error("agent.json is damaged; the agent puts back its copy at the next start")
            return {}

    def save_config(self, data: dict) -> None:
        _write_atomic(self.config_path, json.dumps(data, indent=2, sort_keys=True) + "\n")

    def registered(self) -> bool:
        cfg = self.config()
        return bool(cfg.get("device_id") and cfg.get("server_url") and self.key_path.exists())

    # ------------------------------------------------------------------ self-repair of the files
    def identity_backup_ok(self) -> bool:
        return _identity_state(self.backup_dir / "agent.json", self.backup_dir / "device-key.pem") == "ok"

    def backup_identity(self) -> None:
        """Copy agent.json and device-key.pem into backup\\ (after registration, and when they differ)."""
        self.backup_dir.mkdir(exist_ok=True)
        for src in (self.config_path, self.key_path):
            dst = self.backup_dir / src.name
            data = src.read_bytes()
            if not dst.exists() or dst.read_bytes() != data:
                tmp = dst.with_name(dst.name + ".tmp")
                tmp.write_bytes(data)
                os.replace(tmp, dst)

    def check_and_repair(self) -> list[tuple[str, str, str]]:
        """Look at the agent's own files and repair what can be repaired.

        Returns [(kind, what, text)], kind "repaired" or "failed". Nothing is returned when all is well."""
        out: list[tuple[str, str, str]] = []
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(exist_ok=True)

        private = folder_is_private(self.dir)
        if private is False:
            try:
                make_private(self.dir)
                if folder_is_private(self.dir) is False:
                    raise OSError("the folder is still open to others after the reset")
                out.append(("repaired", "folder_access", f"Access to {self.dir} was opened to others; it was set "
                            "back to SYSTEM and Administrators only"))
            except OSError as exc:
                out.append(("failed", "folder_access", f"Access to {self.dir} is open to others and could not be "
                            f"set back: {exc}"[:300]))

        main = _identity_state(self.config_path, self.key_path)
        copy = _identity_state(self.backup_dir / "agent.json", self.backup_dir / "device-key.pem")
        if main == "ok":
            try:
                self.backup_identity()
            except OSError as exc:
                log.warning("The copy of the identity could not be made: %s", exc)
        elif main == "busy" or (main == "bad" and copy == "busy"):
            log.warning("The identity files are held by another program; they are checked again at the next start")
        elif copy == "ok":
            word = "missing" if main == "absent" else "damaged"
            try:
                for p in (self.config_path, self.key_path):
                    if p.exists():
                        _replace(p, p.with_name(p.name + ".bad"))
                    shutil.copyfile(self.backup_dir / p.name, p)
                out.append(("repaired", "identity", f"The laptop's identity files (agent.json, device-key.pem) were "
                            f"{word}; they were put back from the checked copy"))
            except OSError as exc:
                out.append(("failed", "identity", f"The laptop's identity files (agent.json, device-key.pem) were "
                            f"{word} and could not be put back from the checked copy: {exc}"[:300]))
        elif main == "bad":
            out.append(("failed", "identity", "The laptop's identity files (agent.json, device-key.pem) are damaged and "
                        "there is no good copy. The laptop must be registered again (reinstall the IO Store package)."))

        if self.state_path.exists():
            damaged = False
            try:
                data = json.loads(_read_text(self.state_path))
                if not isinstance(data, dict):
                    raise ValueError("not an object")
            except FileNotFoundError:
                pass
            except PermissionError as exc:
                log.warning("state.json is held by another program (%s); it is read again in a moment", exc)
            except (ValueError, OSError):       # UnicodeDecodeError is a ValueError
                damaged = True
            if damaged:
                try:
                    _replace(self.state_path, self.state_path.with_name("state.json.bad"))
                except OSError as exc:
                    out.append(("failed", "state", f"state.json is damaged and could not be put aside: {exc}"[:300]))
                    damaged = False
            if damaged:
                bak = self.state_path.with_name("state.json.bak")
                try:
                    good = json.loads(bak.read_text(encoding="utf-8"))
                    if not isinstance(good, dict):
                        raise ValueError("not an object")
                    shutil.copyfile(bak, self.state_path)
                    out.append(("repaired", "state", "state.json was damaged; the last good copy (at most 10 minutes "
                                "old) is used"))
                except (FileNotFoundError, ValueError, UnicodeDecodeError, OSError):
                    out.append(("repaired", "state", "state.json was damaged and had no good copy; the agent started "
                                "with a fresh one (the next check of the laptop is its new starting point)"))

        # the key and the registration (and their copies) inherit the folder's access; one that was given its
        # own, wider access is closed again
        opened = []
        for f in (self.key_path, self.config_path, self.backup_dir / "device-key.pem", self.backup_dir / "agent.json"):
            if f.exists() and folder_is_private(f) is False:
                try:
                    make_private(f)
                    if folder_is_private(f) is False:
                        raise OSError("still open to others after the reset")
                    opened.append(f.name)
                except OSError as exc:
                    out.append(("failed", "file_access", f"Access to {f} is open to others and could not be set "
                                f"back: {exc}"[:300]))
        if opened:
            out.append(("repaired", "file_access", "Access to " + ", ".join(sorted(set(opened))) + " was opened to "
                        "others; it was set back to SYSTEM and Administrators only"))

        if self.outbox_path.exists():
            try:
                _read_text(self.outbox_path)
            except FileNotFoundError:
                pass
            except PermissionError as exc:
                log.warning("The list of events waiting to be sent is held by another program (%s)", exc)
            except (UnicodeDecodeError, OSError):
                try:
                    _replace(self.outbox_path, self.outbox_path.with_name("outbox.jsonl.bad"))
                    out.append(("repaired", "outbox", "The list of events waiting to be sent was damaged; it was put "
                                "aside (outbox.jsonl.bad) and a new one started"))
                except OSError as exc:
                    out.append(("failed", "outbox", "The list of events waiting to be sent is damaged and could not "
                                f"be put aside: {exc}"[:300]))
        return out

    def backup_state(self) -> None:
        """Keep the last good state.json as state.json.bak."""
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, UnicodeDecodeError, OSError):
            return
        if isinstance(data, dict):
            shutil.copyfile(self.state_path, self.state_path.with_name("state.json.bak"))

    def _read_json(self, path: Path) -> dict | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (FileNotFoundError, ValueError, UnicodeDecodeError, OSError):
            return None

    def read_run(self) -> dict | None:
        return self._read_json(self.run_path)

    def write_run(self, data: dict) -> None:
        _write_atomic(self.run_path, json.dumps(data, sort_keys=True) + "\n")

    def read_health(self) -> dict | None:
        return self._read_json(self.health_path)

    def write_health(self, data: dict) -> None:
        _write_atomic(self.health_path, json.dumps(data, sort_keys=True, indent=1) + "\n")

    def read_enroll(self) -> dict | None:
        """The server install.ps1 left for joining (None when there is none). The laptop joins by its Windows device
        proof; a laptop code is in it only on the PC where IO Store is built (test copies)."""
        data = self._read_json(self.enroll_path)
        return data if data and data.get("server") else None

    def read_join(self) -> dict | None:
        """How joining stands, for the IO Store app: waiting for IT, refused, or why it could not join yet."""
        return self._read_json(self.dir / "join.json")

    def write_join(self, data: dict | None) -> None:
        path = self.dir / "join.json"
        if data is None:
            path.unlink(missing_ok=True)
        else:
            _write_atomic(path, json.dumps(data, sort_keys=True) + "\n")

    def clear_enroll(self) -> None:
        try:
            self.enroll_path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("Could not delete enroll.json: %s", exc)

    def take_watchdog_notes(self) -> list[dict]:
        data = self._read_json(self.watchdog_path)
        if data is None:
            if self.watchdog_path.exists():
                self.watchdog_path.unlink(missing_ok=True)
            return []
        self.watchdog_path.unlink(missing_ok=True)
        notes = data.get("repairs")
        return [n for n in notes if isinstance(n, dict)][:20] if isinstance(notes, list) else []

    # ------------------------------------------------------------------ key
    def key(self, create: bool = False) -> Ed25519PrivateKey:
        if self.key_path.exists():
            return serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
        if not create:
            raise FileNotFoundError(f"No device key in {self.dir}")
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        tmp = self.key_path.with_name(self.key_path.name + ".tmp")
        tmp.write_bytes(pem)
        os.replace(tmp, self.key_path)
        return key

    @staticmethod
    def public_key_b64(key: Ed25519PrivateKey) -> str:
        import base64
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode("ascii")

    # ------------------------------------------------------------------ state
    def state(self) -> dict:
        try:
            data = json.loads(_read_text(self.state_path))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    def save_state(self, state: dict) -> None:
        for attempt in range(3):
            try:
                text = json.dumps(state, sort_keys=True) + "\n"
                break
            except RuntimeError:                 # another thread changed the state while it was written out
                if attempt == 2:
                    raise
                time.sleep(0.05)
        _write_atomic(self.state_path, text)

    # ------------------------------------------------------------------ outbox
    def add_events(self, events: list[dict]) -> None:
        if not events:
            return
        with self._outbox_lock:
            lines = self._outbox_lines()
            lines.extend(json.dumps(e, sort_keys=True) for e in events)
            if len(lines) > OUTBOX_MAX_LINES:
                lines = lines[-OUTBOX_MAX_LINES:]
            _write_atomic(self.outbox_path, "".join(line + "\n" for line in lines))
        self.new_events.set()

    def _outbox_lines(self) -> list[str]:
        try:
            return [x for x in self.outbox_path.read_text(encoding="utf-8").splitlines() if x.strip()]
        except FileNotFoundError:
            return []
        except UnicodeDecodeError:
            os.replace(self.outbox_path, self.outbox_path.with_name("outbox.jsonl.bad"))
            log.error("outbox.jsonl was damaged; it was put aside and a new one started")
            return []

    def pending_events(self, limit: int = 100) -> list[dict]:
        with self._outbox_lock:
            out = []
            for line in self._outbox_lines()[:limit]:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
            return out

    def outbox_count(self) -> int:
        with self._outbox_lock:
            return len(self._outbox_lines())

    def drop_events(self, uids: set[str]) -> None:
        with self._outbox_lock:
            keep = []
            for line in self._outbox_lines():
                try:
                    if json.loads(line).get("uid") in uids:
                        continue
                except ValueError:
                    continue
                keep.append(line)
            _write_atomic(self.outbox_path, "".join(line + "\n" for line in keep))

    # ------------------------------------------------------------------ scan-now flag
    def take_flag(self) -> bool:
        if self.flag_path.exists():
            try:
                self.flag_path.unlink()
            except OSError:
                pass
            return True
        return False

    def set_flag(self) -> None:
        self.flag_path.write_text("scan\n", encoding="utf-8")

    def take_stop(self) -> bool:
        if self.stop_path.exists():
            for _ in range(BUSY_TRIES):
                try:
                    self.stop_path.unlink()
                    break
                except FileNotFoundError:
                    break
                except OSError:
                    time.sleep(BUSY_WAIT)
            return True
        return False

    def clear_old_stop(self, started: float) -> bool:
        """A stop-now written before this agent started was for an agent that has ended (its removal failed):
        it must not stop this one. True when one was removed."""
        try:
            if self.stop_path.stat().st_mtime < started:
                self.stop_path.unlink()
                return True
        except OSError:
            pass
        return False
