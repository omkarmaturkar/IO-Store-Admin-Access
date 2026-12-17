"""Settings and secrets of the server.

Everything the server keeps lives in one data folder:

    config.json   normal settings (port, address, times, which database). Safe to read.
    secrets.json  secrets (session key, Teams link, database password). Only the
                  server account and administrators can read it.
    database      PostgreSQL, named in config.json ("database"); before Step 8
                  (and while it is not moved yet) iostore.db (SQLite)
    backups/      copies of the database, made every night
    logs/         server.log
    store/        installer files of the IO Store (added in a later step)
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
import threading
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("iostore.config")

DEFAULTS: dict = {
    "bind": "127.0.0.1",
    "port": 8600,
    "base_url": "http://127.0.0.1:8600",
    "behind_proxy": False,
    "org_name": "Info Origin",
    "support_email": "",
    "support_phone": "",
    "support_url": "",
    "offline_message": "",          # empty: the IO Store app shows the standard "connect to the VPN" message
    "session_idle_minutes": 30,
    "session_max_hours": 12,
    "login_max_failures": 5,
    "login_lock_minutes": 15,
    "backup_time": "02:30",
    "backup_keep": 14,
    "max_request_kb": 1024,
    "max_upload_mb": 2048,          # largest installer file IT can upload to the IO Store
    # the database: postgresql://user@host:port/name (the password, if one is needed, is db_password in
    # secrets.json). Empty: SQLite in iostore.db (a data folder from before Step 8 that is not moved yet)
    "database": "",
    "pg_bin": "",                   # the folder of pg_dump and pg_restore when they are not on PATH (Windows)
}


class ConfigError(Exception):
    pass


def _write_json_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _current_user_sid() -> str | None:
    """The SID of the Windows account running the server (for file permissions)."""
    try:
        out = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=15, check=False,
        ).stdout.strip()
        # "domain\user","S-1-..."
        parts = [p.strip().strip('"') for p in out.split('","')]
        sid = parts[-1].strip('"') if parts else ""
        return sid if sid.startswith("S-1-") else None
    except Exception:
        return None


def restrict_file(path: Path) -> bool:
    """Let only the server account, SYSTEM and Administrators read a secret file."""
    try:
        if os.name == "nt":
            grants = ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
            sid = _current_user_sid()
            if sid:
                grants.insert(0, f"*{sid}:(F)")
            cmd = ["icacls", str(path), "/inheritance:r"]
            for g in grants:
                cmd += ["/grant:r", g]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            if res.returncode != 0:
                log.warning("Could not limit access to %s: %s", path, (res.stdout + res.stderr).strip()[:300])
                return False
        else:
            os.chmod(path, 0o600)
        return True
    except Exception as exc:  # pragma: no cover - only logs
        log.warning("Could not limit access to %s: %s", path, exc)
        return False


class Config:
    """Settings (config.json) plus secrets (secrets.json) of one data folder."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir).resolve()
        self.config_path = self.data_dir / "config.json"
        self.secrets_path = self.data_dir / "secrets.json"
        self.db_path = self.data_dir / "iostore.db"
        self.backup_dir = self.data_dir / "backups"
        self.log_dir = self.data_dir / "logs"
        self.store_dir = self.data_dir / "store"
        self.values: dict = dict(DEFAULTS)
        self._secrets: dict = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ setup
    def ensure(self) -> "Config":
        """Create the folders and files if they are missing, then load them."""
        for d in (self.data_dir, self.backup_dir, self.log_dir, self.store_dir):
            d.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass

        if self.config_path.exists():
            try:
                loaded = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ConfigError(f"{self.config_path} is not valid JSON: {exc}") from exc
            if not isinstance(loaded, dict):
                raise ConfigError(f"{self.config_path} must hold a JSON object")
            merged = dict(DEFAULTS)
            merged.update(loaded)
            self.values = merged
            if set(DEFAULTS) - set(loaded):
                _write_json_atomic(self.config_path, self.values)  # add new settings after an update
        else:
            self.values = dict(DEFAULTS)
            _write_json_atomic(self.config_path, self.values)
        self._validate()

        if self.secrets_path.exists():
            try:
                self._secrets = json.loads(self.secrets_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ConfigError(f"{self.secrets_path} is not valid JSON: {exc}") from exc
        else:
            self._secrets = {}
        changed = False
        if not self._secrets.get("session_key"):
            self._secrets["session_key"] = secrets.token_hex(32)
            changed = True
        self._secrets.setdefault("teams_webhook_url", "")
        if changed or not self.secrets_path.exists():
            self._save_secrets()
        return self

    def _validate(self) -> None:
        v = self.values
        try:
            v["port"] = int(v["port"])
        except Exception as exc:
            raise ConfigError("port must be a number") from exc
        if not 1 <= v["port"] <= 65535:
            raise ConfigError("port must be between 1 and 65535")
        parts = urlsplit(str(v["base_url"]))
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ConfigError("base_url must look like https://name or http://127.0.0.1:8600")
        v["base_url"] = str(v["base_url"]).rstrip("/")
        hh, _, mm = str(v["backup_time"]).partition(":")
        if not (hh.isdigit() and mm.isdigit() and 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59):
            raise ConfigError("backup_time must look like 02:30")
        for key in ("session_idle_minutes", "session_max_hours", "login_max_failures",
                    "login_lock_minutes", "backup_keep", "max_request_kb", "max_upload_mb"):
            try:
                v[key] = int(v[key])
            except Exception as exc:
                raise ConfigError(f"{key} must be a number") from exc
            if v[key] < 1:
                raise ConfigError(f"{key} must be 1 or more")

    # ------------------------------------------------------------------ values
    def __getitem__(self, key: str):
        return self.values[key]

    def db_target(self):
        """Where this data folder's database is: a pg.PgTarget (PostgreSQL) or the path of iostore.db (SQLite).

        While testing on the build PC (IOSTORE_PG set), a new data folder with no database named gets a PostgreSQL
        database of its own, named in its config.json from then on; a folder that has an iostore.db keeps it."""
        from . import pg
        url = str(self.values.get("database") or "").strip()
        if url:
            return pg.PgTarget(url, self.secret("db_password"))
        if not self.db_path.exists():
            auto = pg.auto_target(self.data_dir)
            if auto is not None:
                # a new test folder: a database left from an earlier folder of the same name is made new
                pg.drop_database(auto)
                pg.create_database(auto)
                self.use_database(auto.url, auto.password)
                return auto
        return self.db_path

    def use_database(self, url: str, password: str = "") -> None:
        """Name the PostgreSQL database of this data folder in config.json (its password in secrets.json)."""
        with self._lock:
            self.values["database"] = url
            _write_json_atomic(self.config_path, self.values)
        if password or self.secret("db_password"):
            self.set_secret("db_password", password)

    @property
    def uses_postgres(self) -> bool:
        return bool(str(self.values.get("database") or "").strip())

    # settings an IT owner changes in the panel: saved in the database, applied over config.json
    PANEL_KEYS = {"org_name": str, "support_email": str, "support_phone": str, "support_url": str,
                  "offline_message": str, "backup_time": str, "backup_keep": int}

    def apply_panel_settings(self, values: dict) -> None:
        with self._lock:
            for key, value in values.items():
                if key in self.PANEL_KEYS and value is not None:
                    self.values[key] = self.PANEL_KEYS[key](value)

    @property
    def https(self) -> bool:
        return str(self.values["base_url"]).lower().startswith("https://")

    @property
    def origin(self) -> str:
        """scheme://host[:port] of the address people use to open the panel."""
        p = urlsplit(self.values["base_url"])
        return f"{p.scheme}://{p.netloc}".lower()

    # ------------------------------------------------------------------ secrets
    def secret(self, name: str, default: str = "") -> str:
        with self._lock:
            return str(self._secrets.get(name, default) or default)

    def set_secret(self, name: str, value: str) -> None:
        with self._lock:
            self._secrets[name] = value
            self._save_secrets()

    def _save_secrets(self) -> None:
        _write_json_atomic(self.secrets_path, self._secrets)
        restrict_file(self.secrets_path)


def load(data_dir: str | Path) -> Config:
    return Config(data_dir).ensure()
