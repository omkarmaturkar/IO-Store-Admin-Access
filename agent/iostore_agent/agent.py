"""The agent's work loop.

Every 2 seconds it looks at what is due:

    heartbeat        every 60 s     who is signed in + the latest health + which IO Store apps are installed
                                    (at once when the health or the installed IO Store apps changed)
    health           every 30 s     Defender, BitLocker, firewall, disk, Administrators, local accounts
    quick check      every 5 s      Administrators and local accounts only (cheap); a difference starts the
                                    change check at once, so those alerts are seconds, not a minute, late
    change check     every 60 s     accounts, Administrators, services, drivers, tasks, startup, PATH,
                                    Defender exclusions -> events
    installed apps   every 30 s     sent only when the list changed (and once a day); a change also tells the
                                    IO Store app, so an app removed in Settings shows "Install" again; the
                                    list of IO Store apps (for knowing what is installed) is read once an hour
    Store apps       every 30 min   in a side thread (it uses PowerShell)
    outbox           at once        events are sent as soon as they are queued (tried again every 15 s)

When the file scan-now appears in the data folder, everything runs at once.

Live: a side thread keeps one request open to the server (/api/agent/wait). The server answers it as soon as
something changes for this laptop (IT approved, a job, the IO Store changed), so jobs start at once and the
IO Store app hears about it within a second.

Side threads: jobs from IT (work.py), programs opened (watch.py), Microsoft Store apps, the local
pipe the IO Store app talks to (pipe.py, answered by appapi.py) and the network watch (netcheck.py).
Each runs under the guard of selfcare.py, which also watches that the agent is not stuck.

Connection: when the server cannot be reached, netcheck.py finds out why (not on the office network, no
network, server down, certificate). The IO Store app shows it, with the VPN message for "not on the office
network". While the server is away, regular reports pause for 30 seconds at a time instead of each waiting
for its own time-out; a network change (VPN connected) tries again at once.
"""

from __future__ import annotations

import hashlib
import json
import logging
import logging.handlers
import random
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from . import VERSION, changes, laptopprefs, netcheck, selfupdate, sizes
from .client import Client, ServerError
from .local import AgentFiles, server_addresses, trusted_root
from .registration import Enroller
from .selfcare import Care

log = logging.getLogger("iostore.agent")

HEARTBEAT_SECONDS = 60
HEALTH_SECONDS = 30
QUICK_SECONDS = 5
LIVE_TIMEOUT = 40              # the server holds the live request for up to 25 s
SCAN_SECONDS = 60
APPS_SECONDS = 30
STORE_SECONDS = 1800
FLUSH_SECONDS = 15
INVENTORY_FORCE_HOURS = 24
BLOCKED_RETRY_SECONDS = 600
MAX_DETAIL_LOOKUPS = 50
SLOW_SECONDS = 20  # a check that takes longer is written to the log
AWAY_PAUSE_SECONDS = 30   # while the server cannot be reached, regular reports wait this long between tries
AWAY_JITTER_SECONDS = 60  # rc.47: plus a random 0-60 s, so laptops don't all call at the same second when it is back
DIAGNOSE_SECONDS = 20     # how often the reason for "cannot be reached" is looked up again

NET_TEXT = {"ok": "connected", "office": "not on the office network (VPN needed)", "offline": "no network",
            "down": "the server does not answer", "tls": "the server's certificate is not trusted"}


def setup_logging(files: AgentFiles, console: bool) -> None:
    root = logging.getLogger("iostore")
    root.setLevel(logging.INFO)
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s")
    fh = logging.handlers.RotatingFileHandler(files.log_dir / "agent.log", maxBytes=2 * 1024 * 1024,
                                              backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    if console:
        from .console import QueuedConsole
        ch = QueuedConsole()            # written by its own thread: a held window never stops the agent
        ch.setFormatter(fmt)
        root.addHandler(ch)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _now()).strftime(changes.ISO)


class Collector:
    """Runs the Windows readers. Each part may fail alone; problems are listed, not fatal."""

    def __init__(self):
        from . import winsys  # Windows only
        self.w = winsys
        self.problems: dict[str, str] = {}

    def _part(self, name: str, fn, *args):
        try:
            value = fn(*args)
            self.problems.pop(name, None)
            return value
        except Exception as exc:  # noqa: BLE001 - every reader failure is reported, never fatal
            self.problems[name] = f"{type(exc).__name__}: {exc}"[:300]
            return None

    def device(self) -> dict:
        return self.w.device_info()

    def user(self) -> dict | None:
        return self._part("signed-in user", self.w.signed_in_user)

    def health(self, model: str = "") -> dict:
        h: dict = {}
        wv = self._part("windows", self.w.windows_version)
        if wv:
            h["windows"], h["build"] = wv["short"], wv["build"]
        if model:
            h["model"] = model
        for key, name, fn in (("defender", "defender", self.w.defender_status),
                              ("bitlocker", "bitlocker", self.w.bitlocker_status),
                              ("firewall", "firewall", self.w.firewall_status)):
            value = self._part(name, fn)
            if value is not None:
                h[key] = value
        disk = self._part("disk", self.w.disk_space)
        if disk:
            h["disk_free_gb"], h["disk_total_gb"] = disk["free_gb"], disk["total_gb"]
        boot = self._part("last restart", self.w.last_boot_utc)
        if boot:
            h["last_boot_utc"] = boot
        admins = self._part("administrators", self.w.administrators)
        if admins is not None:
            h["admins"] = admins
        accounts = self._part("local accounts", self.w.local_accounts)
        if accounts is not None:
            h["local_accounts"] = accounts
        h["problems"] = [f"{k}: {v}" for k, v in sorted(self.problems.items())]
        return h

    def snapshot(self, old: dict) -> dict:
        """The parts used to find changes. A part that could not be read is left out."""
        snap: dict = {}
        accounts = self._part("local accounts", self.w.local_accounts)
        if accounts is not None:
            snap["accounts"] = {a["name"].lower(): a for a in accounts}
        admins = self._part("administrators", self.w.administrators)
        if admins is not None:
            snap["admins"] = {m["sid"]: m["name"] for m in admins}
        for part, drivers in (("services", False), ("drivers", True)):
            items = self._part(part, self.w.services, drivers)
            if items is not None:
                snap[part] = items
                new_names = [n for n in items if n not in (old.get(part) or {})] if part in old else []
                snap[part + "_paths"] = {n: (self._part(part + " details", self.w.service_path, n) or "")
                                         for n in new_names[:MAX_DETAIL_LOOKUPS]}
        tasks = self._part("scheduled tasks", self.w.scheduled_tasks)
        if tasks is not None:
            snap["tasks"] = tasks
            # what each task starts is remembered, so a removed task can still be described (and Windows' own
            # tasks hidden); new tasks are read first, the others a few at a time
            known = old.get("task_info") or {}
            info = {t: known[t] for t in tasks if isinstance(known.get(t), dict)}
            seen = set(old.get("tasks") or [])
            todo = sorted((t for t in tasks if t not in info), key=lambda t: t in seen)
            for t in todo[:MAX_DETAIL_LOOKUPS]:
                d = self._part("task details", self.w.task_details, t)
                info[t] = d if isinstance(d, dict) else {"runs": "", "programs": [], "windows_own": ""}
            snap["task_info"] = info
        startup = self._part("startup items", self.w.machine_startup)
        if startup is not None:
            snap["startup"] = startup
        path = self._part("PATH", self.w.machine_path)
        if path is not None:
            snap["path"] = path
        users = {}
        for sid in self._part("signed-in users", self.w.loaded_user_sids) or []:
            parts = self._part("user settings", self.w.user_parts, sid)
            if parts is not None:
                users[sid] = parts
        snap["users"] = users
        excl = self._part("defender exclusions", self.w.defender_exclusions)
        if excl is not None:
            snap["exclusions"] = excl
        return snap

    def apps(self, state: dict) -> tuple[list[dict], list[str]]:
        """Machine apps + each user's own apps (last known for users not signed in) + Store apps.

        Also returns the keys seen for the first time in a new place (a user's first sign-in,
        the first Store list): those apps were already there, not installed now.
        """
        apps = self._part("installed apps", self.w.machine_apps)
        if apps is None:
            raise RuntimeError("the list of installed apps could not be read")
        cache = state.setdefault("user_apps", {})
        pcache = state.setdefault("user_packages", {})
        packages = getattr(self.w, "user_packages", None)
        for sid in self._part("signed-in users", self.w.loaded_user_sids) or []:
            mine = self._part("user apps", self.w.user_apps, sid)
            if mine is not None:
                cache[sid] = mine
            if packages is not None:                 # their Microsoft Store-type apps (app packages, MSIX)
                pk = self._part("user app packages", packages, sid)
                if pk is not None:
                    pcache[sid] = pk
        known = set(state.get("user_apps_known") or [])
        baseline: list[str] = []
        for sid, mine in cache.items():
            apps.extend(mine)
            if sid not in known:
                baseline.extend(a["key"] for a in mine)
        pknown = set(state.get("packages_known") or [])
        for sid, pk in pcache.items():
            apps.extend(pk)
            if sid not in pknown:                    # read for the first time: they were already there
                baseline.extend(a["key"] for a in pk)
        everyone = getattr(self.w, "provisioned_packages", None)
        if everyone is not None:                     # app packages installed for everyone (not sent: see Work)
            got = self._part("app packages for everyone", everyone)
            if got is not None:
                state["provisioned"] = got
        store = state.get("store_apps") or []
        apps.extend(store)
        if store and not state.get("store_baselined"):
            baseline.extend(a["key"] for a in store)
        unique = {a["key"]: a for a in apps}
        return [unique[k] for k in sorted(unique)], baseline


INVENTORY_FIELDS = ("key", "name", "version", "publisher", "install_date", "scope")


def inventory_list(apps: list[dict]) -> list[dict]:
    """The apps as the server keeps them. A person's app package that the Microsoft Store list (store:<family>, for
    every user) already has is sent once, as that; one with no app in the Start menu is not sent."""
    store = {str(a.get("key") or "")[len("store:"):] for a in apps if str(a.get("key") or "").startswith("store:")}
    return [{k: a.get(k, "") for k in INVENTORY_FIELDS} for a in apps
            if not (a.get("kind") == "package" and (str(a.get("family") or "") in store or a.get("listed") is False))]


class Agent:
    def __init__(self, files: AgentFiles, care: Care | None = None):
        self.files = files
        self.repairs = files.check_and_repair()   # before any file is read; reported when the agent starts
        self.care = care or Care(files)
        self.care.attach(self)
        self.collector = Collector()
        self.client: Client | None = None
        self.config_mtime = None
        self.device: dict = {}
        self.health: dict = {}
        self.state = files.state()
        self.state_lock = threading.Lock()
        self.blocked_until = 0.0
        self.last_network_log: float | None = None
        self.next = {"heartbeat": 0.0, "health": 0.0, "quick": 0.0, "scan": 0.0, "apps": 0.0, "flush": 0.0}
        self.started_mono = time.monotonic()
        self.work = None       # jobs from IT and admin time (work.py), made in run()
        self.app = None        # answers for the IO Store app (appapi.py), made in run()
        self.store_sent = None  # the IO Store apps last told to the server (heartbeat)
        self.away_until = 0.0  # while the server cannot be reached, regular reports wait until then
        self.measurer = sizes.Measurer()
        # rc.51: IO Store updates itself from the server (signed by IT's build PC; selfupdate.py)
        self.updater = selfupdate.SelfUpdater(files, self._post, lambda: self.client)
        self.last_diagnose = 0.0
        self.net_lock = threading.Lock()
        self.kick = threading.Event()   # wakes the live link at once (network change, "Try again" in the app)
        self.keeper = None     # keeps the IO Store app running for people signed in (service of the package only)
        self.enroller = Enroller(files)   # registers with the code the laptop package left (enroll.json)

    # ------------------------------------------------------------------ setup
    def _load_client(self) -> bool:
        try:
            mtime = self.files.config_path.stat().st_mtime
        except FileNotFoundError:
            self.client = None
            return False
        if self.client and mtime == self.config_mtime:
            return True
        cfg = self.files.config()
        if not self.files.registered():
            self.client = None
            return False
        self.client = Client(cfg["server_url"], int(cfg["device_id"]), self.files.key(), ca_file=trusted_root(),
                             addresses=server_addresses(self.files))
        self.config_mtime = mtime
        self.blocked_until = 0.0
        log.info("Reporting to %s as laptop %s", cfg["server_url"], cfg.get("name"))
        return True

    def _save_state(self) -> None:
        with self.state_lock:
            self.files.save_state(self.state)

    # ------------------------------------------------------------------ sending
    # ------------------------------------------------------------------ connection state
    def net(self) -> dict:
        n = self.state.get("net")
        return dict(n) if isinstance(n, dict) else {"state": "unknown"}

    def note_net(self, state: str) -> None:
        with self.net_lock:
            old = self.state.get("net") if isinstance(self.state.get("net"), dict) else {}
            changed = old.get("state") != state
            new = {"state": state, "since_utc": _iso() if changed else old.get("since_utc"), "checked_utc": _iso()}
            self.state["net"] = new
            if state == "ok":
                self.away_until = 0.0
        if changed:
            log.info("Connection to the server: %s", NET_TEXT.get(state, state))
            if state == "ok" and old.get("state"):
                self.send_now()                  # the server answers again: what waited goes now, not a minute later
            if self.app is not None:
                self.app.bump()

    def send_now(self) -> None:
        """Send everything that waits (the heartbeat with its reports, the events) and fetch the jobs, at once."""
        self.next["heartbeat"] = 0.0
        self.next["flush"] = 0.0
        work = getattr(self, "work", None)
        if work is not None:
            work.next_poll = 0.0
        kick = getattr(self, "kick", None)
        if kick is not None:
            kick.set()

    def note_failure(self, exc: ServerError, force: bool = False) -> str:
        """After a failed request: work out why (rate-limited) and remember it."""
        if exc.code not in ("network", "tls"):
            state = "down" if exc.status >= 500 else "ok"     # the server (or nginx in front of it) answered
        elif not force and time.monotonic() - self.last_diagnose < DIAGNOSE_SECONDS:
            return self.net().get("state", "unknown")
        else:
            self.last_diagnose = time.monotonic()
            client = self.client
            url = client.base if client is not None else str(self.files.config().get("server_url") or "")
            try:
                known = client.addresses.get if client is not None and client.addresses else None
                state = netcheck.diagnose(url, exc.code, known=known)
            except Exception:  # noqa: BLE001
                log.exception("Could not work out why the server cannot be reached")
                state = "office"
        if state != "ok":
            self.away_until = time.monotonic() + AWAY_PAUSE_SECONDS + random.uniform(0, AWAY_JITTER_SECONDS)
        self.note_net(state)
        return state

    def probe(self) -> dict:
        """Try the server now ("Try again" in the app, a network change). Returns the connection state."""
        client = self.client
        if client is None:
            return self.net()
        try:
            client.ping()
            self.note_net("ok")
            self.send_now()
        except ServerError as exc:
            self.note_failure(exc, force=True)
        return self.net()

    def network_changed(self) -> None:
        log.info("The network changed; trying the server again")
        self.enroller.wake()
        self.probe()

    def _pause(self, stop: threading.Event, seconds: float) -> None:
        """Wait, but wake at once when kicked (network change, "Try again")."""
        end = time.monotonic() + seconds
        while not stop.is_set():
            left = end - time.monotonic()
            if left <= 0:
                return
            if self.kick.wait(min(1.0, left)):
                self.kick.clear()
                return

    def _post(self, path: str, data: dict) -> dict | None:
        if not self.client or time.monotonic() < self.blocked_until:
            return None
        if time.monotonic() < self.away_until:
            return None                           # the server was away a moment ago: wait (see AWAY_PAUSE_SECONDS)
        try:
            result = self.client.post(path, data)
            self.state["last_ok_utc"] = _iso()
            self.state.pop("last_error", None)
            self.note_net("ok")
            return result
        except ServerError as exc:
            self.state["last_error"] = f"{_iso()} {exc.code}: {exc.message}"
            self.note_failure(exc)
            if exc.code in ("removed", "unknown_device", "bad_signature"):
                log.error("The server does not accept this laptop (%s): %s Trying again in 10 minutes.",
                          exc.code, exc.message)
                self.blocked_until = time.monotonic() + BLOCKED_RETRY_SECONDS
            elif exc.code in ("network", "tls"):
                if self.last_network_log is None or time.monotonic() - self.last_network_log > 600:
                    log.warning("%s (events are kept and sent later)", exc.message)
                    self.last_network_log = time.monotonic()
            else:
                log.warning("Server answered %s for %s: %s", exc.status, path, exc.message)
            return None

    def heartbeat(self) -> None:
        user = self.collector.user()
        if user:
            user = {k: user[k] for k in ("account", "sid", "upn", "display_name")}
        data = {"agent_version": VERSION, "os_version": self.device.get("os_version", ""), "user": user,
                "health": self.health, "uptime_seconds": int(time.monotonic() - self.started_mono),
                "busy_job": (self.work.current or {}).get("id") if self.work is not None else None,
                # updates kept here until their app is closed: the server does not fail them when the agent restarts
                "keep_jobs": self.work.close_wait_ids() if self.work is not None else []}
        store_now = self.work.store_state() if self.work is not None else None
        if store_now is not None:
            data["store_installed"] = store_now       # which IO Store apps are installed (panel, laptop page)
            self.store_sent = store_now
        found = self.work.update_report() if self.work is not None else None
        if found is not None:
            data["updates"] = found                   # the IO Store apps with a newer version (work.check_updates)
        if self.work is not None:                     # the person's update choices for this laptop (Settings)
            data["prefs"] = laptopprefs.report(self.work.state)
        answer = self._post("/api/agent/heartbeat", data)
        if answer is not None:
            if found is not None:
                self.work.update_report_sent(found)
            self.state["last_heartbeat_utc"] = _iso()
            if isinstance(answer.get("notice"), dict):
                self.state["notice"] = answer["notice"]     # kept: the app needs it when the server is away
            if self.work is not None:
                self.work.on_heartbeat(answer)
            try:                                      # rc.51: a newer IO Store offered (or one being installed)
                if answer.get("self_update"):
                    self.updater.consider(answer["self_update"])
                else:
                    self.updater.check_after_start()
            except Exception:  # noqa: BLE001 - never a reason for the heartbeat to fail
                log.exception("The IO Store update could not be looked at")
            measure = answer.get("measure")
            if isinstance(measure, list) and measure and self.work is not None:
                # rc.47: winget apps whose download size the server wants (sizes.py); in its own thread
                self.measurer.start(measure[:sizes.MAX_IDS], self.work.x, lambda d: self._post("/api/agent/sizes", d))

    def flush(self) -> None:
        for _ in range(20):
            batch = self.files.pending_events(100)
            if not batch:
                return
            result = self._post("/api/agent/events", {"events": batch})
            if result is None:
                return
            self.files.drop_events({e["uid"] for e in batch})

    # ------------------------------------------------------------------ checks
    @staticmethod
    def _health_key(h: dict) -> tuple:
        """The parts of health that make alerts: when one changes, the heartbeat goes at once."""
        def on(part):
            v = h.get(part)
            return v.get("on") if isinstance(v, dict) else None
        return (on("defender"), on("bitlocker"), on("firewall"),
                tuple(sorted(m.get("sid", "") for m in h.get("admins") or [] if isinstance(m, dict))),
                tuple(sorted((a.get("name", ""), a.get("enabled")) for a in h.get("local_accounts") or []
                             if isinstance(a, dict))))

    def check_health(self) -> None:
        old = self.health
        self.health = self.collector.health(self.device.get("model", ""))
        if old and self._health_key(old) != self._health_key(self.health):
            self.next["heartbeat"] = 0.0

    def quick_check(self) -> None:
        """Administrators and local accounts only. A difference from the last change check starts it now."""
        snap = self.state.get("snap") or {}
        if "admins" not in snap or "accounts" not in snap:
            return
        try:
            sids = getattr(self.collector.w, "administrator_sids", None)
            admins = set(sids()) if sids else {m["sid"] for m in self.collector.w.administrators()}
            accounts = {(a["name"].lower(), bool(a["enabled"])) for a in self.collector.w.local_accounts()}
        except Exception:  # noqa: BLE001 - the full check reports problems
            return
        known = {(k, bool(v.get("enabled"))) for k, v in (snap.get("accounts") or {}).items() if isinstance(v, dict)}
        if admins != set(snap.get("admins") or {}) or accounts != known:
            self.next["scan"] = 0.0
            self.next["health"] = 0.0

    def live_loop(self, stop: threading.Event) -> None:
        """Keep one request open to the server; it answers as soon as something changes for this laptop."""
        since, epoch, store, pause = 0, "", None, 0.0
        while not stop.is_set():
            self.care.beat("live")
            client = self.client
            if client is None or time.monotonic() < self.blocked_until:
                self._pause(stop, 5)
                continue
            try:
                answer = client.post("/api/agent/wait", {"since": since, "epoch": epoch}, timeout=LIVE_TIMEOUT)
                pause = 0.0
                self.note_net("ok")
            except ServerError as exc:
                if exc.status == 404:            # a server without live answers: the regular checks still run
                    self._pause(stop, 300)
                    continue
                self.note_failure(exc)
                pause = min(60.0, (pause or 2.5) * 2)
                # rc.47: spread out (half to one and a half times), so the laptops that lost the server at the same
                # moment don't all come back in the same second when it is there again
                self._pause(stop, pause * random.uniform(0.5, 1.5))
                continue
            except Exception:  # noqa: BLE001
                log.exception("Live connection problem")
                self._pause(stop, 10)
                continue
            if not answer.get("changed"):
                continue
            first = not epoch
            store_changed = store is not None and answer.get("store") != store
            since, epoch, store = int(answer.get("version") or 0), str(answer.get("epoch") or ""), answer.get("store")
            if first:
                continue                         # just connected (or the server restarted): nothing to do yet
            if store_changed:
                self.refresh_catalog()           # a new or changed IO Store app: the agent knows it at once
                self.next["heartbeat"] = 0.0     # IT changed the store or the rules: the new policy comes with it
            try:
                self.work.poll()                 # jobs from IT, at once
            except Exception:  # noqa: BLE001
                log.exception("Could not fetch jobs")
            if self.app is not None:
                self.app.server_changed(store=store_changed)

    def refresh_catalog(self) -> None:
        """Read the IO Store apps again now (IT added or changed one): what is installed, and the update check, know
        it without waiting for the hourly read or for the IO Store window to be opened."""
        if self.work is None:
            return
        try:
            catalog = self._post("/api/agent/store", {})
            if catalog is not None and isinstance(catalog.get("apps"), list):
                self.work.set_catalog(catalog["apps"])
        except Exception:  # noqa: BLE001 - the hourly read tries again
            log.exception("Could not read the IO Store apps")

    def check_changes(self) -> None:
        with self.state_lock:
            old = self.state.get("snap") or {}
        user = self.collector.user()
        new = self.collector.snapshot(old)
        events = changes.find_changes(old, new, (user or {}).get("sid", ""))
        if events:
            # Queue the events first. If that fails (for example the file is held by antivirus), the old
            # snapshot is kept, so the same changes are found again at the next check and nothing is lost.
            self.files.add_events(events)
            log.info("%d change(s) found: %s", len(events), "; ".join(e["summary"] for e in events[:5]))
        merged = dict(old)
        merged.update({k: v for k, v in new.items() if k != "users"})
        merged["users"] = changes.merge_users(old.get("users") or {}, new.get("users") or {})
        for k in ("services_paths", "drivers_paths", "task_actions"):
            merged.pop(k, None)
        if "task_info" in merged:              # only the tasks that are still there
            merged["task_info"] = {t: v for t, v in merged["task_info"].items() if t in set(merged.get("tasks") or [])}
        with self.state_lock:
            self.state["snap"] = merged
            self.state["last_scan_utc"] = _iso()
        self._save_state()

    def check_apps(self) -> None:
        with self.state_lock:
            apps, baseline = self.collector.apps(self.state)
            has_store = bool(self.state.get("store_apps"))
        digest = hashlib.sha256(json.dumps(apps, sort_keys=True).encode("utf-8")).hexdigest()
        if self.work is not None:
            self.work.set_machine_apps(apps)
            setp = getattr(self.work, "set_provisioned", None)
            if setp is not None:
                setp(self.state.get("provisioned") or [])
            if self.work.catalog_stale():
                catalog = self._post("/api/agent/store", {})
                if catalog is not None and isinstance(catalog.get("apps"), list):
                    self.work.set_catalog(catalog["apps"])
            if self.work.store_state() != self.store_sent:
                self.next["heartbeat"] = 0.0   # the panel shows at once which IO Store apps are installed
        if self.app is not None and self.state.get("apps_seen_hash") not in (None, digest):
            self.app.bump(store=True)          # installed or removed: the IO Store app shows it at once
        self.state["apps_seen_hash"] = digest
        sent = self.state.get("apps_sent_utc")
        stale = not sent or (_now() - datetime.strptime(sent, changes.ISO).replace(tzinfo=timezone.utc)
                             > timedelta(hours=INVENTORY_FORCE_HOURS))
        if digest != self.state.get("apps_sent_hash") or stale:
            result = self._post("/api/agent/inventory", {"apps": inventory_list(apps), "baseline_keys": baseline})
            if result is not None:
                self.state["apps_sent_hash"] = digest
                self.state["apps_sent_utc"] = _iso()
                self.state["user_apps_known"] = sorted(self.state.get("user_apps", {}).keys())
                self.state["packages_known"] = sorted(self.state.get("user_packages", {}).keys())
                if has_store:
                    self.state["store_baselined"] = True
                log.info("App list sent: %d apps (%s installed, %s removed, %s updated)", len(apps),
                         result.get("added"), result.get("removed"), result.get("updated"))
        self._save_state()

    def start_app_keeper(self, stop: threading.Event) -> None:
        """In the laptop package's service: start the IO Store app for people whose app is not running."""
        from pathlib import Path

        from .local import PACKAGE_ROOT, package_info
        launcher = PACKAGE_ROOT / "app" / "IOStore.pyw"
        pythonw = Path(sys.executable).with_name("IOStore.exe")     # the app's own name in Task Manager (rc.39)
        if not pythonw.is_file():
            pythonw = Path(sys.executable).with_name("pythonw.exe")   # a package from before rc.39
        if not package_info() or not launcher.is_file() or not pythonw.is_file():
            return
        from .appkeeper import AppKeeper
        self.keeper = AppKeeper(self.care, launcher, pythonw)
        self.care.guard("app-keeper", self.keeper.run, stop)

    def store_apps_loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                apps = self.collector.w.store_apps()
                with self.state_lock:
                    self.state["store_apps"] = apps
                    self.state["store_apps_utc"] = _iso()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not list Microsoft Store apps: %s", str(exc)[:300])
            stop.wait(STORE_SECONDS)

    # ------------------------------------------------------------------ the loop
    def run(self, stop: threading.Event) -> None:
        from .winsys import com
        log.info("IO Store agent %s starting (data folder %s)", VERSION, self.files.dir)
        self.care.on_start(self.repairs)
        care = self.care
        care.guard("self-care", care.monitor, stop)
        care.guard("store-apps", self.store_apps_loop, stop)
        from .watch import Watcher
        from .work import Work
        self.work = Work(self)
        try:
            self.work.on_start()      # admin time that ended while the agent was not running ends now
        except Exception:  # noqa: BLE001
            log.exception("Problem ending admin time at start")
        watcher = Watcher(self, self.work)
        care.guard("jobs", self.work.worker, stop)
        care.guard("programs", watcher.run, stop)
        from .appapi import AppApi
        self.app = AppApi(self, self.work)
        care.guard("live", self.live_loop, stop)
        care.guard("network-watch", netcheck.AddressWatch(self.network_changed).run, stop)
        if sys.platform == "win32" and care.self_restart:
            self.start_app_keeper(stop)
        if sys.platform == "win32":
            try:
                from .pipe import PipeServer
                pipe = PipeServer(self.app.handle, self)
                care.guard("app-pipe", pipe.run, stop)
            except Exception:  # noqa: BLE001 - the agent keeps working without the app connection
                log.exception("The connection for the IO Store app could not start")
        with com():
            try:
                self.device = self.collector.device()
            except Exception as exc:  # noqa: BLE001
                log.error("Could not read the laptop's name and model: %s", exc)
                self.device = {}
            if self.state.get("agent_version_started") != VERSION:
                self.files.add_events([changes.event("AGENT_STARTED", f"Agent {VERSION} started",
                                                     {"version": VERSION,
                                                      "was": self.state.get("agent_version_started")})])
                self.state["agent_version_started"] = VERSION
                self._save_state()
            waiting_logged = False
            while not stop.is_set():
                care.beat("main")
                if self.files.take_stop():
                    log.info("Stop requested (stop-now)")
                    stop.set()
                    break
                try:
                    loaded = self._load_client()
                except Exception:  # noqa: BLE001 - a damaged agent.json is repaired at the next start
                    log.exception("Could not read the registration")
                    loaded = False
                if not loaded and self.files.read_enroll():
                    try:
                        loaded = self.enroller.step() and self._load_client()
                    except Exception:  # noqa: BLE001
                        log.exception("Problem registering")
                if not loaded:
                    if not waiting_logged:
                        log.info("Not registered yet. %s", "Joining the server the package named (Windows device "
                                 "proof, or IT allows it in the panel)." if self.files.read_enroll() else
                                 "Waiting for the IO Store package (install.ps1) or: python -m iostore_agent register.")
                        waiting_logged = True
                    stop.wait(5)
                    continue
                waiting_logged = False
                now = time.monotonic()
                if self.files.take_flag():
                    log.info("Check requested (scan-now)")
                    for k in self.next:
                        self.next[k] = 0.0
                    self.work.next_poll = 0.0
                for name, every, work in (("quick", QUICK_SECONDS, self.quick_check),
                                          ("health", HEALTH_SECONDS, self.check_health),
                                          ("heartbeat", HEARTBEAT_SECONDS, self.heartbeat),
                                          ("scan", SCAN_SECONDS, self.check_changes),
                                          ("apps", APPS_SECONDS, self.check_apps),
                                          ("flush", FLUSH_SECONDS, self.flush)):
                    if stop.is_set():
                        break
                    if now >= self.next[name]:
                        self.next[name] = now + every
                        began = time.monotonic()
                        try:
                            work()
                        except Exception:  # noqa: BLE001 - keep running whatever happens
                            log.exception("Problem in %s", name)
                        took = time.monotonic() - began
                        if took >= SLOW_SECONDS:
                            log.info("The %s check took %d seconds", name, took)
                try:
                    self.work.tick()      # admin time end, jobs from IT, answers to send again
                except Exception:  # noqa: BLE001
                    log.exception("Problem with jobs or admin time")
                # wait 2 seconds, or less when events were queued: they are sent at once
                if self.files.new_events.wait(2):
                    self.files.new_events.clear()
                    self.next["flush"] = 0.0
        self._save_state()
        self.care.on_clean_stop()
        log.info("IO Store agent stopped")
