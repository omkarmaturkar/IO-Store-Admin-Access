"""The server looks after itself.

Every minute
    background jobs   Teams sender, backups, housekeeping, Intune sync: one that stopped is started again
Every hour (and 2 minutes after the server starts)
    disk space        the disk of the data folder: under 10 % or under 2 GB free is a problem
    backups           no backup, or the newest one older than 26 hours, is a problem
    Teams             messages waiting for more than an hour are a problem; messages given up in the last day
                      are sent again once Teams works again
    certificate       the server certificate (on the VM) ending within 30 days is a problem
    left-over files   unfinished uploads and backups (*.part) older than a day are removed
    database file     a large write-ahead file (over 64 MB) is folded back into the database
Every night at 04:00 (server time), after the backup
    database          PRAGMA quick_check
    activity log      the whole hash chain is checked

A problem is written to the activity log once, as a red alert (SERVER_PROBLEM: alert list + Teams). When the
check passes again, SERVER_OK closes the alert. Repairs are logged as SERVER_REPAIRED.
"""

from __future__ import annotations

import logging
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import alerts, audit, mailer, pgschema
from .db import Database, now_utc

log = logging.getLogger("iostore.selfcheck")

DISK_MIN_FREE_GB = 2.0
DISK_MIN_FREE_PART = 0.10
BACKUP_MAX_HOURS = 26
TEAMS_MAX_WAIT_MINUTES = 60
CERT_WARN_DAYS = 30
PART_MAX_HOURS = 24
WAL_MAX_MB = 64
NIGHT_HOUR = 4
# the server certificate, readable by the server account (the setup puts a copy here on the VM)
CERT_PATHS = (Path("/opt/iostore/public/ioadminaccess-server.crt"),)

CHECK_TEXT = {
    "disk": "Disk space",
    "backup": "Backups",
    "teams": "Teams messages",
    "mail": "Email alerts",
    "certificate": "Server certificate",
    "database": "Database",
}


class SelfCheck(threading.Thread):
    def __init__(self, db: Database, cfg, workers: list | None = None, factories: dict | None = None):
        super().__init__(name="selfcheck", daemon=True)
        self.db, self.cfg = db, cfg
        self.workers = workers if workers is not None else []
        self.factories = factories or {}     # worker name -> function that makes a new one
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    # ------------------------------------------------------------------ the loop
    def run(self):
        next_hourly = time.monotonic() + 120
        while not self._stop_event.wait(60):
            try:
                self.restart_stopped_workers()
            except Exception:  # noqa: BLE001 - the guard itself never stops
                log.exception("Could not check the background jobs")
            if time.monotonic() >= next_hourly:
                next_hourly = time.monotonic() + 3600
                self.safe(self.hourly)
            self.safe(self.nightly_if_due)

    def safe(self, fn) -> None:
        try:
            fn()
        except Exception:  # noqa: BLE001
            log.exception("Self-check %s failed", getattr(fn, "__name__", fn))

    # ------------------------------------------------------------------ background jobs
    def restart_stopped_workers(self) -> list[str]:
        restarted = []
        for i, w in enumerate(list(self.workers)):
            if w is self or w.is_alive():
                continue
            name = getattr(w, "name", "") or type(w).__name__
            make = self.factories.get(name)
            if make is None:
                continue
            new = make()
            new.start()
            self.workers[i] = new
            restarted.append(name)
            log.error("Background job %s had stopped; started again", name)
            audit.record(self.db, "SERVER_REPAIRED", f"Background job '{name}' had stopped and was started again",
                         details={"repair": "worker_restarted", "worker": name})
        return restarted

    # ------------------------------------------------------------------ problems: once, then solved
    def _state(self, check: str) -> str:
        return self.db.get_setting(f"selfcheck:{check}", "ok") or "ok"

    def report(self, check: str, problem: str | None, facts: dict | None = None) -> None:
        """problem=None: the check passed. Writes SERVER_PROBLEM / SERVER_OK only when the state changes."""
        was = self._state(check)
        name = CHECK_TEXT.get(check, check)
        if problem and was != "problem":
            self.db.set_setting(f"selfcheck:{check}", "problem", "self-check")
            summary = f"{name}: {problem}"
            audit.record(self.db, "SERVER_PROBLEM", summary, severity="alert",
                         details={"check": check, "problem": problem, **(facts or {})},
                         teams={"title": f"IO Store server: {summary}",
                                "text": "The server found this problem in its own check. It looks again every hour.",
                                "facts": [("Server", self.cfg["base_url"])], "org": self.cfg["org_name"]})
            log.error("Self-check problem: %s", summary)
        elif not problem and was == "problem":
            self.db.set_setting(f"selfcheck:{check}", "ok", "self-check")
            audit.record(self.db, "SERVER_OK", f"{name}: fine again", details={"check": check, **(facts or {})})
            log.info("Self-check solved: %s", name)

    # ------------------------------------------------------------------ hourly
    def hourly(self) -> None:
        self.safe(self.check_disk)
        self.safe(self.check_backup)
        self.safe(self.check_teams)
        self.safe(self.check_mail)
        self.safe(self.check_certificate)
        self.safe(self.remove_left_overs)
        self.safe(self.fold_wal)

    def check_disk(self) -> dict:
        du = shutil.disk_usage(self.cfg.data_dir)
        free_gb = du.free / 1024 ** 3
        part = du.free / du.total if du.total else 1.0
        facts = {"free_gb": round(free_gb, 1), "total_gb": round(du.total / 1024 ** 3, 1)}
        problem = None
        if free_gb < DISK_MIN_FREE_GB or part < DISK_MIN_FREE_PART:
            problem = f"only {free_gb:.1f} GB free ({part:.0%}) on the disk of {self.cfg.data_dir}"
        self.report("disk", problem, facts)
        return facts

    def check_backup(self) -> str | None:
        files = sorted(Path(self.cfg.backup_dir).glob("iostore-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        problem = None
        if not files:
            started = self.db.get_setting("selfcheck:first_seen_utc")
            if not started:
                self.db.set_setting("selfcheck:first_seen_utc", now_utc(), "self-check")
            elif _age_hours(started) > BACKUP_MAX_HOURS:
                problem = "no backup has been made"
        else:
            hours = (time.time() - files[0].stat().st_mtime) / 3600
            if hours > BACKUP_MAX_HOURS:
                problem = f"the newest backup ({files[0].name}) is {hours:.0f} hours old"
        self.report("backup", problem)
        return problem

    def check_teams(self) -> str | None:
        return self._check_outbox("teams", "Teams message(s)", alerts.wake)

    def check_mail(self) -> str | None:
        return self._check_outbox("mail", "email(s)", mailer.wake)

    def _check_outbox(self, channel: str, what: str, wake) -> str | None:
        limit = (datetime.now(timezone.utc) - timedelta(minutes=TEAMS_MAX_WAIT_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")
        day = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.db.conn() as c:
            old = c.execute("SELECT COUNT(*), MAX(last_error) FROM alerts_outbox WHERE channel=? AND sent_utc IS NULL "
                            "AND gave_up=0 AND created_utc < ?", (channel, limit)).fetchone()
            sent_lately = c.execute("SELECT 1 FROM alerts_outbox WHERE channel=? AND sent_utc >= ? LIMIT 1",
                                    (channel, limit)).fetchone()
            given_up = c.execute("SELECT COUNT(*) FROM alerts_outbox WHERE channel=? AND gave_up=1 AND sent_utc IS NULL "
                                 "AND created_utc >= ? AND COALESCE(last_error, '') <> ?", (channel, day, mailer.OFF_TEXT)).fetchone()[0]
        if given_up and sent_lately:
            # sending works again: the messages given up during the outage of the last day are sent after all
            with self.db.tx() as c:
                n = c.execute("UPDATE alerts_outbox SET gave_up=0, tries=0, next_try_utc=? WHERE channel=? AND gave_up=1 "
                              "AND sent_utc IS NULL AND created_utc >= ? AND COALESCE(last_error, '') <> ?",
                              (now_utc(), channel, day, mailer.OFF_TEXT)).rowcount
            wake()
            audit.record(self.db, "SERVER_REPAIRED", f"{n} {what} that could not be sent earlier are sent again",
                         details={"repair": channel + "_requeued", "count": n})
        problem = None
        if old[0]:
            problem = f"{old[0]} message(s) waiting for more than an hour" + (f" ({old[1]})" if old[1] else "")
        self.report(channel, problem)
        return problem

    def check_certificate(self) -> str | None:
        path = next((p for p in CERT_PATHS if p.is_file()), None)
        if path is None:
            return None
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(path.read_bytes())
        ends = cert.not_valid_after_utc
        days = (ends - datetime.now(timezone.utc)).days
        problem = None
        if days < CERT_WARN_DAYS:
            problem = (f"it ended on {ends:%Y-%m-%d}" if days < 0 else f"it ends in {days} days ({ends:%Y-%m-%d})")
        self.report("certificate", problem, {"ends_utc": ends.strftime("%Y-%m-%dT%H:%M:%SZ")})
        return problem

    def remove_left_overs(self) -> int:
        removed = 0
        cutoff = time.time() - PART_MAX_HOURS * 3600
        for folder in (Path(self.cfg.store_dir), Path(self.cfg.backup_dir)):
            for p in folder.glob("*.part"):
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink()
                        removed += 1
                except OSError:
                    pass
        if removed:
            audit.record(self.db, "SERVER_REPAIRED", f"{removed} unfinished file(s) older than a day removed",
                         details={"repair": "left_overs_removed", "count": removed})
        return removed

    def fold_wal(self) -> bool:
        if self.db.is_pg:
            return False                          # PostgreSQL looks after its own write-ahead log
        wal = Path(str(self.db.path) + "-wal")
        try:
            size_mb = wal.stat().st_size / 1024 ** 2
        except FileNotFoundError:
            return False
        if size_mb < WAL_MAX_MB:
            return False
        with self.db.conn() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        log.info("Database write-ahead file folded back (was %.0f MB)", size_mb)
        return True

    # ------------------------------------------------------------------ nightly
    def nightly_if_due(self) -> None:
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        if now.hour != NIGHT_HOUR or self.db.get_setting("selfcheck:night_date") == today:
            return
        self.db.set_setting("selfcheck:night_date", today, "self-check")
        self.nightly()
        self.safe(self.keep_log)

    def keep_log(self) -> None:
        """Rows of the activity log older than the set months go to an archive file (retention.py), only while the
        chain is whole."""
        from . import retention
        if audit.verify(self.db)["ok"]:
            retention.archive_old(self.db, self.cfg)

    def nightly(self) -> None:
        with self.db.conn() as c:
            if self.db.is_pg:
                # every table can be read to its end (a damaged page stops the read with an error)
                try:
                    for table in pgschema.TABLE_ORDER:
                        c.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()
                    result = "ok"
                except Exception as exc:  # noqa: BLE001 - the report says what failed
                    result = str(exc)
            else:
                result = c.execute("PRAGMA quick_check").fetchone()[0]
        self.report("database", None if result == "ok" else f"the database check found a problem: {str(result)[:200]}")
        chain = audit.verify(self.db)
        was = self._state("log")
        if not chain["ok"] and was != "problem":
            self.db.set_setting("selfcheck:log", "problem", "self-check")
            audit.record(self.db, "LOG_BROKEN", f"Activity log damaged: {chain['problem']}", severity="alert",
                         details={"first_bad_seq": chain.get("first_bad_seq"), "found_by": "nightly check"},
                         teams={"title": "IO Store: the activity log was changed", "text": chain["problem"],
                                "facts": [("Server", self.cfg["base_url"])], "org": self.cfg["org_name"]})
        elif chain["ok"] and was == "problem":
            self.db.set_setting("selfcheck:log", "ok", "self-check")
        log.info("Nightly check: database %s, activity log %s (%s events)", result,
                 "whole" if chain["ok"] else "damaged", chain.get("checked"))


def _age_hours(iso: str) -> float:
    try:
        then = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return 0.0
    return (datetime.now(timezone.utc) - then).total_seconds() / 3600


def db_answers(db: Database) -> None:
    """A quick read, used by the systemd watchdog (sdnotify.py)."""
    with db.conn() as c:
        c.execute("SELECT 1 FROM meta LIMIT 1").fetchone()
