"""Work that IT sends to this laptop, and admin time.

Jobs (fetched from the server, run one at a time in their own thread, so a long install never
holds up the heartbeat or the end of admin time):
    install     install an app from the IO Store (winget, or an installer file downloaded from the server), then
                run IT's "setup after install" commands if the app has them; what the install added to the
                installed-apps list is remembered, so the IO Store app knows whether the app is still installed
    uninstall   run IT's "before uninstall" commands, then uninstall silently as SYSTEM: IT's uninstall command,
                else winget, else what Windows knows (msiexec /x, or the app's own silent uninstaller, only when
                nobody without admin rights could have changed it); then check that it is really gone.
                With entry_key (an app that is not from the IO Store, installed for all users): that installed-apps
                entry is uninstalled the same way.

Which IO Store apps are installed: what the IO Store installed (remembered), else the installed-apps entries
whose name is how Windows lists the app (IT sets it in the panel, for example "Google Chrome"; else the app's
name or winget ID). Both apps for all users and the apps in each person's own profile count; an app in a
person's profile is uninstalled by the IO Store app as that person (Windows needs no admin rights for it).
    admin_on    add the person's account to Administrators for the minutes IT gave
    admin_change  IT set the time left on the admin time that is running (more time, or less)
    admin_off   end admin time now (IT pressed "End now")
    check       answer with the agent's state (version, account, winget)
    winget_check  what winget knows about a package ID (IT pressed Check in the IO Store form): found or not,
                the exact ID, name, version, publisher, description, release notes, tags, whether it installs for
                everyone or only for one person, the name Windows lists it by when it is installed here, and the
                app's logo (its own icon when installed here, else the picture its website gives: logos.py)
    other_update  update an app that is not in the IO Store to winget's newest version (winget upgrade): as
                SYSTEM for an app installed for everyone, by the person's IO Store app as them for an app in their
                own profile

An app IT set to "Only the person who asks" (winget --scope user: apps like Postman that install into a person's
own profile) is installed by the IO Store app of that person, as them, never by this agent as SYSTEM: winget
installs such apps for the account that runs it. The agent hands the job to that person's IO Store app (the
small icon next to the clock asks for it), follows it, and answers the server.

Updates: once a day (first about 10 minutes after the agent starts, at once when IT asks for it in the panel, a
minute after IT added or changed an IO Store app, and when the person presses Check now on the Updates page, at most
every 2 minutes) the agent asks winget which of
the IO Store apps installed here have a newer version (winact.check_updates; for an app from an installer file the
newer version is the version IT put in the IO Store). What it found goes to the server with the next heartbeat.
The server decides what happens (updates.py): an automatic update comes back as an install job marked "update".
The same check also reads every other app winget lists with a newer version (installed for everyone); each person's
IO Store app does the same for the apps in their own profile, as them (person_updates_in). These "other apps" go to
the server with the report too (otherupdates.py), and the IO Store app's Updates page offers them.

While an install runs, the IO Store app shows what is happening (Getting ready, Downloading 45 MB of 150 MB,
Installing), and the answer says how long each step took, so IT sees where the time went.

No IO Store install, update or uninstall shows Windows' admin window. Everything for everyone runs here, as SYSTEM
(no window possible). An app in one person's own profile is installed or updated for everyone instead whenever winget
has an installer for everyone (for_person: Microsoft notes that even "for one person" installers may ask for admin
rights), and the person's own older copy is removed, as them; only an app winget installs solely for one person is
installed by their IO Store app, as them. An installer that still asks for admin rights there is remembered and not
run for a person again.

An update of an app that is open waits, like in the Microsoft Store (openapps.py): the installer would have to write
over files Windows keeps locked while the app runs. The job is kept on this laptop (state "close_waits", the server
is told it waits), and runs the moment the app is closed, when the person clicks Close and update (their IO Store
app closes the app the normal way, so it can ask to save work, and opens it again after the update), or at IT's
deadline (Settings, App updates: close it after a number of days, with a warning 15 minutes before). When winget
says the app is in use although no program of it is open, it is tried again every 30 minutes, 6 times.

Admin time is ended by this agent when the time is up, also without network: the end time is kept in
the agent's state file. At the end, the person's account and anyone else who was added to Administrators
during admin time are removed again. If Windows refuses a removal, it is tried again every minute and
reported as a red alert.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import logging
import os
import queue
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from . import changes, jobstop, laptopprefs, logos, openapps, wingettext
from .apptext import core_key, detect_keys, name_matches, same_app  # noqa: F401  (name_matches: tests)
from .client import ServerError
from .wingettext import (same_version, clean_output, full_id, hex_code, install_answer, parse_export, parse_upgrades, problem_of,
                         upgrade_answer, version_newer)

log = logging.getLogger("iostore.work")

POLL_SECONDS = 20                 # how often the agent asks for jobs (sooner when the heartbeat says there are some)
RETRY_SECONDS = 60
BACKSTOP_CHECK_SECONDS = 60          # the second clean-up of admin time is checked this often
MAX_PENDING = 50
DEFAULT_POLICY = {"version": 0, "reset_tools": ["systemreset.exe", "sysprep.exe"],
                  "bitlocker_off": [r"manage-bde(\.exe)?[\"']?\s.*-(off|pause)\b", r"\b(disable|suspend)-bitlocker\b"],
                  "watch_after_minutes": 10, "admin_minutes": [15, 30], "admin_max_minutes": 60,
                  "admin_warn_minutes": 5, "admin_close_at_end": True}
SAFE_NAME = re.compile(r"[^A-Za-z0-9 ._()+-]")
RUNTIMES = re.compile(r"visual c\+\+|redistributable|\.net (desktop )?runtime|\.net framework|webview2|directx|"
                      r"vc_?redist|windows app runtime", re.IGNORECASE)
INTERRUPTED = "Stopped: the IO Store service on this laptop restarted before it finished. Try again."
# installer answers that mean "done, but Windows needs a restart to finish" (msiexec, winget)
RESTART_CODES = {3010, 1641, 0x8A150109 - (1 << 32), 0x8A15010B - (1 << 32)}
RESTART_WORDS = re.compile(r"needs a restart|restarts to finish|restarting to finish|a restart may finish", re.I)
SID_RE = re.compile(r"^s-1-[0-9-]{3,180}$", re.IGNORECASE)
PERSON_PICKUP_SECONDS = 180       # the person's IO Store app must start an install for them within this time
PERSON_RUN_SECONDS = 3660         # and finish it within this time (the app stops winget after 60 minutes)
PROGRESS_TELL_SECONDS = 2.0       # the IO Store app hears a new progress text at most this often
WARM_FIRST_SECONDS = 180          # winget's package list is brought up to date this long after the agent starts,
WARM_EVERY_SECONDS = 6 * 3600     # then this often, and when the IO Store window opens (at most every 12 minutes,
                                  # appapi.WARM_APP_SECONDS), so an install does not wait for it
UPDATE_FIRST_SECONDS = 600        # the update check runs this long after the agent starts,
UPDATE_HOURS = 24                 # then this often (the server's policy can change it),
UPDATE_ASK_SECONDS = 2 * 60       # when the person presses Check now (at most this often), and when IT asks;
UPDATE_SOON_SECONDS = 60          # IT added or changed an IO Store app: checked this soon after the agent hears it;
UPDATE_RETRY_SECONDS = 15 * 60    # a check that could not run yet (a job was running) is tried again this soon
UPDATE_RULES = ("auto", "person", "hold", "self")


def needs_restart(result: dict) -> bool:
    """Whether an install or uninstall answer says Windows needs a restart to finish it."""
    if not isinstance(result, dict) or not result.get("ok"):
        return False
    return result.get("exit_code") in RESTART_CODES or bool(RESTART_WORDS.search(str(result.get("message") or "")))
# left out of the "Installed" page of the IO Store app: parts of Windows and Microsoft 365 (as in the
# Microsoft Store, which does not list them either), drivers, and the IO Store itself
HIDDEN_APPS = re.compile(r"^(io store\b|microsoft edge\b|microsoft (edgewebview|update health|onedrive|copilot|"
                         r"gameinput|windows desktop runtime|policy platform|intune management|search in bing)|"
                         r"copilot\b|windows (pc health|sdk|driver package|subsystem for linux update)|"
                         r"office \d+ click-to-run|teams machine-wide|microsoft teams meeting add-in|"
                         r"update for windows|windows malicious)", re.IGNORECASE)
GONE_WAIT_SECONDS = 120           # some uninstallers start a copy of themselves and end at once: wait for the real end
GONE_SECONDS_OWN_CODE = 60        # an uninstaller that ended with a code of its own: is the app gone anyway?
ASKED_SECONDS = 90                # "Uninstalling" shows at once in the app, until the job arrives
CANCEL_KINDS = ("install", "other_update")   # what the person can cancel (Cancel in the IO Store app, rc.39)
CANCEL_NEXT_SECONDS = 120         # Cancel before the job reached the laptop: it is cancelled when it comes within this
PERSON_STOP_SECONDS = 20          # Cancel of an install the person's IO Store app runs: it gets this long to stop it
TEXT_CANCEL_IT = "IT started this, so it can't be cancelled here. Ask IT if you need it stopped."
TEXT_CANCEL_SETUP = "It is being set up now and can't be stopped. It is done in a moment."
TEXT_CANCEL_NONE = "Nothing is installing or updating for this app now."
OPEN_CACHE_SECONDS = 60           # Open: what it starts for an app is looked for again after this
CLOSE_CHECK_SECONDS = 15          # updates waiting for an app to close: looked at this often
CLOSE_WAIT_DAYS = 30              # an update waits at most this long for its app to close
IN_USE_RETRY_MINUTES = 30         # winget said the app is in use though no program of it is open: tried again after
IN_USE_TRIES = 6                  # ... at most this many times
CLOSE_WARN_MINUTES = 15           # IT's deadline: people are told this long before the app is closed
CLOSE_GRACE_SECONDS = 300         # ... when their IO Store app has not closed it this long after, the agent ends it
CLOSE_ASK_SECONDS = 120           # Close and update: the person's IO Store app closes the app within this long
CLOSE_DONE_SECONDS = 1800         # a finished update that waited: its IO Store app opens the app again
SCOPE_NOTE_DAYS = 30              # what winget can do for a package (only for one person; asks for admin rights)
# an installer run for one person that asked Windows for admin rights (refused or cancelled)
ELEVATION_CODES = {1223, 740, -2147023673, -2147024156}
UPDATE_LOG_DAYS = 30              # the Updates page lists the updates that ended this many days back
UPDATE_LOG_MAX = 60
AFTER_JOB_CHECK_SECONDS = 20      # an update check this long after an install, update or uninstall (the lists are right)
# winget's answers to an install that do not say it installed anything now: "already installed" (also when only a
# person's own copy exists and the installer could not tell), "a newer version is installed"
ALREADY_CODES = {-1978335189, -1978335135, -1978334963, -1978334962}
NOT_FOR_EVERYONE = ("winget said it is already installed, but Windows lists no copy for everyone on this laptop, so "
                    "nothing was changed: your own copy is kept as it is.")
NEEDS_ADMIN_RE = re.compile(r"exit code:?\s*(?:1223|740)\b|0x800704C7|0x800702E4|requires elevation|"
                            r"cancel+ed by the user", re.IGNORECASE)
NEEDS_ADMIN = ("its installer asks for admin rights even for one person, so the IO Store does not run it (it never "
               "shows Windows' admin window). IT has been told.")
CATALOG_HOURS = 1
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$")
OTHERS_MAX = 300                  # other apps with a newer version kept (for everyone, and per person)
PERSON_OTHERS_DAYS = 30           # a person's own apps found this long ago are dropped (they no longer sign in here)
PERSON_CHECK_SECONDS = 600        # the person's IO Store app reads their own apps' updates; "checking" this long at most
LOGO_SECONDS = 40                 # Check: at most this long for the logo from the app's website
CHECK_DETAILS_MAX = 7000          # Check's answer (JSON) stays under the server's limit for details
ICONS_ASK_MAX = 400               # app names asked about at once (the server wants the icons it has none of)
ICONS_PER_REQUEST = 10
ICON_BYTES_MAX = 90 * 1024
ICONS_KNOWN_MAX = 2000
ICONS_FIRST_SECONDS = 240         # icons of the apps here are offered this long after the agent starts,
ICONS_EVERY_SECONDS = 30 * 60     # then at most this often (only names the server has not got)
ICONS_AFTER_INSTALL_SECONDS = 90  # and this soon after an IO Store app installed (its own icon for the store)
ICONS_RULE = 4                    # where icons are found (2: app packages, shortcuts, every place tried in turn;
#                                   3: the website's picture for an app with no icon in Windows;
#                                   4: the server's picture (IT's, or another laptop's) and winget's website)
ICONS_NONE_DAYS = 3               # an app with no icon anywhere is looked at again after this many days
WINDOWS_LOOKS_PER_RUN = 300       # apps checked for an icon in Windows per round (each once, again on a new rule)
WEB_LOGOS_PER_RUN = 10            # websites asked for a picture per round
WEB_LOGO_DAYS = 30                # a website's picture is fetched again after this many days
WEB_NONE_DAYS = 7                 # a website without a picture is asked again after this many days
WEB_LOGO_BYTES = 200 * 1024       # a picture kept as it is (JPEG, GIF, WebP, SVG: the IO Store app shows those)
WEB_KINDS = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp", "image/svg+xml": "svg"}
BANK_ASK_HOURS = 6                # the pictures the server has for apps with no icon in Windows here: asked again after
BANK_GETS_PER_RUN = 40            # (IT may set one in the panel); pictures fetched in one round
BANK_BYTES = 600 * 1024
WINGET_SITES_DAYS = 30            # the websites winget names for a package: asked again after
URL_VALUES = ("URLInfoAbout", "URLUpdateInfo", "HelpLink")
REGISTER_TRIES = 3                # an app package installed for everyone is added for a signed-in person this many times
REGISTER_RETRY_SECONDS = 30 * 60  # at most, this far apart (else Windows adds it when they next sign in)
SAME_AFTER_UPDATE_DAYS = 120      # an update that left the version Windows lists unchanged is not offered again
FAMILY_RE = re.compile(r"^[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}$", re.IGNORECASE)


def entry_key(apps: dict, name: str, version: str = "") -> str:
    """The installed-apps entry winget means by a row of its list (its name, maybe shortened with ..., and the
    version): the same name (the same version first), else the only entry whose name starts like the shortened one.
    '' when none fits."""
    n = " ".join(str(name or "").split()).rstrip("\u2026").strip().lower()
    if not n:
        return ""
    same = [k for k, a in apps.items() if " ".join(str(a.get("name") or "").split()).lower() == n]
    if not same and str(name or "").rstrip().endswith("\u2026"):
        same = [k for k, a in apps.items() if str(a.get("name") or "").lower().startswith(n)]
    if not same and len(_norm(n)) >= 4:          # written without spaces or signs ("WindowsSubsystemForLinux")
        same = [k for k, a in apps.items() if _norm(a.get("name")) == _norm(n)]
    best = [k for k in same if str(apps[k].get("version") or "") == version] or same
    return sorted(best)[0] if best else ""


_NAME_VERSION = re.compile(r"(\s+[-\u2013]\s+|\s+)(v?)(\d+(?:\.\d+)+)(?=$|[\s)\]])")


def plain_name(name: str, version: str) -> str:
    """An app's name without the version it had ("Python 3.15.2 (64-bit)", "3.15.2" -> "Python 3.15 (64-bit)";
    "Git version 2.56.1" -> "Git version"): the same as plainName in the IO Store app."""
    n, v = str(name or ""), str(version or "")
    if not v:
        return n

    def cut(m: re.Match) -> str:
        sep, pre, num = m.group(1), m.group(2), m.group(3)
        if not (v == num or v.startswith(num + ".")):
            return m.group(0)
        parts = num.split(".")
        return "" if re.search("[-\u2013]", sep) or len(parts) < 3 else sep + pre + parts[0] + "." + parts[1]
    out = re.sub(r"\s+[-\u2013]\s*$", "", re.sub(r"\s{2,}", " ", _NAME_VERSION.sub(cut, n))).strip()
    return out if len(out) >= 2 else n


def _name_base(name: str) -> str:
    """An app's name with any version in it cut to its first two numbers, for one copy of an app to be found as
    another of the same app ("Python 3.15.2 (64-bit)" and "Python 3.15.3 (64-bit)" -> "python 3.15 (64-bit)";
    "Python 3.14.10 (64-bit)" stays another app). A version after " - " at the end goes."""
    n = re.sub(r"\s+[-\u2013]\s+v?\d+(?:\.\d+)+\s*$", "", str(name or ""))
    n = re.sub(r"\b(\d+)\.(\d+)(?:\.\d+)+\b", r"\1.\2", n)
    return " ".join(n.split()).lower()


def still_newer(row: dict, now_listed: str) -> bool:
    """Whether an update found by a check is still to be had: not when the version Windows lists for the app now
    is not the one it listed when the check found it (updated since, here or another way), nor when it is the
    newer version itself. Versions Windows and winget count differently are never compared with each other."""
    avail, seen = str(row.get("available") or ""), str(row.get("seen") or "")
    if not now_listed:
        return True
    if seen and now_listed != seen:
        return False
    return not same_version(avail, now_listed)


def _appicons():
    """The IO Store app's icon reader (app/iostore_app/appicons.py), which sits next to the agent."""
    from .appmods import app_module
    return app_module("appicons")


def _lines(value) -> list[str]:
    return [str(x) for x in (value or []) if isinstance(x, str) and x.strip()][:10] if isinstance(value, list) else []


def match_keys(apps: dict, name: str, winget_id: str = "") -> list[str]:
    """Installed-apps entries that are this store app, for an app the IO Store did not install (or installed
    before the agent remembered it): the entry's name, without its version and edition, is the app's name or the
    name part of its winget ID, or that and one more word that does not make it another product (apptext.same_app:
    "7-Zip 24.08 (x64)" for 7-Zip, "Zoom Workplace" for Zoom; never "Windows App Certification Kit" for Windows App).
    Stricter than pick_app_keys, because it is also used to uninstall."""
    want = {w for w in (core_key(name), _norm(winget_id.split(".", 1)[-1] if winget_id else "")) if len(w) >= 2}
    return sorted(k for k, a in apps.items() if a.get("scope", "machine") == "machine"
                  and any(same_app(a.get("name"), x) for x in want))


def _norm(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def pick_app_keys(apps: dict, name: str, winget_id: str = "", fallback: bool = True) -> list[str]:
    """Which installed-apps entries are the store app (not a runtime it brought along).
    apps: key -> {"name": ...}. Matches the store name or the winget ID's name part; with fallback, when
    nothing matches, every entry that is not a runtime."""
    want = {w for w in (_norm(name), _norm(winget_id.split(".", 1)[-1] if winget_id else "")) if len(w) >= 4}

    def same(entry) -> bool:
        n = _norm(entry.get("name"))
        return len(n) >= 4 and any(w in n or n in w for w in want)
    hit = [k for k, a in apps.items() if same(a)]
    if hit or not fallback:
        return sorted(hit)
    return sorted(k for k, a in apps.items() if not RUNTIMES.search(a.get("name") or ""))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _now()).strftime(changes.ISO)


def _parse(text: str | None) -> datetime | None:
    try:
        return datetime.strptime(text, changes.ISO).replace(tzinfo=timezone.utc) if text else None
    except ValueError:
        return None


class Work:
    def __init__(self, agent, actions=None):
        self.agent = agent
        self.files = agent.files
        if actions is None:
            from . import winact  # Windows only
            actions = winact
        self.x = actions
        self.jobs: queue.Queue = queue.Queue()
        self.admin_lock = threading.Lock()
        self.next_poll = 0.0
        self.next_retry = 0.0
        self.next_backstop = 0.0             # the second clean-up of admin time is checked about every minute
        self.busy = ""
        self.current: dict | None = None     # the job running now: {"id", "kind", "app_id"}
        self.waiting: dict[int, dict] = {}   # jobs fetched, not started yet: id -> {"kind", "app_id"}
        self.asked: dict[int, float] = {}    # app_id -> when the person pressed Uninstall (until the job arrives)
        self.asked_entries: dict[str, float] = {}   # the same for apps that are not from the IO Store (entry key)
        self.user_apps: dict[str, dict] = {}  # each signed-in person's own apps: sid -> {key -> app}
        self.machine: dict | None = None     # installed apps for all users (key -> app), from the agent's last read
        self.provisioned: dict = {}          # app packages installed for everyone (pkg:<family> -> app)
        self.notes: dict[int, dict] = {}     # app_id -> how the last install or uninstall here ended
        self.note_seq = 0
        self.boot = f"{time.time():.3f}"      # with note_seq: a reminder is shown once, also after a restart
        self.progress: dict[int, str] = {}   # app_id -> what the IO Store app shows while it runs
        self.progress_told = 0.0
        self.person_cv = threading.Condition()
        self.person_job: dict | None = None  # an install handed to the IO Store app of the person who asked
        self.warm = {"next": time.monotonic() + WARM_FIRST_SECONDS, "last": float("-inf"), "running": False,
                     "seconds": None, "ok": None}
        # the update check: when it runs next, whether it runs now, when the person last asked, the "check now"
        # from IT that was handled, and the report waiting for the next heartbeat
        self.upd = {"next": time.monotonic() + UPDATE_FIRST_SECONDS, "running": False, "asked": float("-inf"),
                    "it": None, "report": None, "soon": 0.0}
        self.asked_others: dict[str, float] = {}   # "w:<id>|<sid>" -> when the person pressed Update (until the job comes)
        self.asked_by: dict[str, str] = {}         # "w:<id>|<sid>" -> the person who pressed Update (told when it ends)
        self.person_checks: dict[str, tuple[str, float]] = {}   # sid -> (check handed to their IO Store app, when)
        self.icon_run = {"running": False, "next": time.monotonic() + ICONS_FIRST_SECONDS}
        self.close_next = 0.0                # when the updates waiting for an app to close are looked at next
        self.close_done: dict[int, dict] = {}   # job id -> how an update that waited ended (the app opens it again)
        # Cancel (rc.39): the job running now stops (jobstop: the job thread's event), a job fetched but not started is
        # answered at once and skipped, one not fetched yet is answered when it comes
        self.cancel_ev = threading.Event()
        self.cancel_by = ""
        self.cancel_done: set[int] = set()         # jobs answered "cancelled" before they ran: skipped by the worker
        self.cancel_next: dict = {}                # key -> (who, when): cancelled before its job reached the laptop
        self.open_cache: dict = {}                 # Open (rc.40): (keys, names, sid) -> (when, what Open starts)

    # ------------------------------------------------------------------ state helpers
    @property
    def state(self) -> dict:
        return self.agent.state

    def _set(self, key: str, value) -> None:
        with self.agent.state_lock:
            if value is None:
                self.state.pop(key, None)
            else:
                self.state[key] = value
        self.agent._save_state()

    # ------------------------------------------------------------------ the person's update choices (Settings)
    def auto_held(self) -> str:
        """Why automatic updates don't run here now: auto_off, metered, or '' (laptopprefs.py)."""
        with self.agent.state_lock:
            return laptopprefs.held(self.state)

    def change_prefs(self, data: dict, by: str) -> tuple[dict, list[str]]:
        with self.agent.state_lock:
            cur, changed = laptopprefs.change(self.state, data, by)
        if changed:
            self.agent._save_state()
            self.agent.next["heartbeat"] = 0.0          # the server knows at once (no update starts by itself)
        return cur, changed

    def set_metered(self, value, kind: str = "") -> bool:
        with self.agent.state_lock:
            changed = laptopprefs.set_metered(self.state, value, kind)
        self.agent._save_state()
        if changed:
            self.agent.next["heartbeat"] = 0.0
        return changed

    def _refuse_auto(self, job: dict, why: str) -> dict:
        """An automatic update (or one IT started) while the person turned automatic updates off, or while the laptop
        waits on a metered connection: not run. The server neither retries it at once nor stops the version."""
        pl = job.get("payload") or {}
        name = str(pl.get("name") or pl.get("winget_id") or "the app")
        result = {"ok": False, "message": f"{name}: not updated: {laptopprefs.WHY.get(why, why)}"[:500],
                  "details": {"problem": why, "scope": "user" if pl.get("scope") == "user" else "machine"}}
        log.info("Job %s (%s): %s", job.get("id"), job.get("kind"), result["message"])
        self.answer(f"/api/agent/jobs/{int(job['id'])}/result", result)
        return result

    @property
    def policy(self) -> dict:
        p = self.state.get("policy")
        return p if isinstance(p, dict) and p.get("version") else DEFAULT_POLICY

    def _tell_app(self) -> None:
        """Something changed for the people on this laptop: the IO Store app hears it at once (appapi.py)."""
        app = getattr(self.agent, "app", None)
        if app is not None:
            app.bump()

    def admin(self) -> dict | None:
        a = self.state.get("admin")
        return a if isinstance(a, dict) else None

    def watching(self) -> tuple[bool, str]:
        """(watch programs now, the SID whose programs are recorded)."""
        a = self.admin()
        if a:
            return True, a.get("sid", "")
        last = self.state.get("admin_last") if isinstance(self.state.get("admin_last"), dict) else {}
        until = _parse(last.get("watch_until_utc"))
        if until and _now() < until:
            return True, last.get("sid", "")
        return False, ""

    # ------------------------------------------------------------------ from the main loop
    def on_heartbeat(self, answer: dict) -> None:
        pol = answer.get("policy")
        if isinstance(pol, dict) and pol.get("version") and pol != self.state.get("policy"):
            self._set("policy", pol)
        if answer.get("jobs_waiting"):
            self.next_poll = 0.0
        server = answer.get("admin_session") if isinstance(answer.get("admin_session"), dict) else None
        with self.admin_lock:
            a = self.admin()
            last = self.state.get("admin_last") if isinstance(self.state.get("admin_last"), dict) else {}
            # "mine": admin time this agent started itself (same admin_on job). It is never taken over, so a
            # heartbeat answered before the server saw the end of it cannot bring back admin time just ended.
            mine = server and server.get("job_id") is not None and server.get("job_id") in (
                (a or {}).get("job_id"), last.get("job_id"))
            if server and a and not a.get("session_id") and (mine or a.get("sid") == server.get("sid")):
                a["session_id"] = server.get("id")
                self._set("admin", a)
            elif server and not a and not mine and server.get("id") != last.get("session_id"):
                # the server knows admin time that this agent lost (for example its folder was restored): take it
                # over, so it still ends on time. Only the person's account is removed at the end.
                ends = _parse(server.get("ends_utc"))
                if ends and ends > _now() and server.get("sid"):
                    try:
                        members = [m["sid"] for m in self.agent.collector.w.administrators()]
                    except Exception:  # noqa: BLE001
                        members = []
                    before = [s for s in members if s != server["sid"]]
                    if before:
                        self._set("admin", {"session_id": server["id"], "job_id": None, "sid": server["sid"],
                                            "account": server.get("account") or server["sid"], "ends_utc": server["ends_utc"],
                                            "before": before, "already_admin": False, "started_utc": _iso(),
                                            "adopted": True})
                        log.warning("Took over admin time %s from the server; it ends at %s", server["id"],
                                    server["ends_utc"])
                        self._tell_app()

    def tick(self) -> None:
        """Every loop round (about every 2 seconds): end admin time when it is up, fetch jobs, retry answers."""
        a = self.admin()
        if a and (_parse(a.get("ends_utc")) or _now()) <= _now():
            self.end_admin("time_up")
        if time.monotonic() >= self.next_backstop:
            self.backstop_check()
        cleanup = self.state.get("cleanup_retry")
        mono = time.monotonic()
        if mono >= self.next_retry:
            self.next_retry = mono + RETRY_SECONDS
            if isinstance(cleanup, dict):
                self._retry_cleanup(cleanup)
            self.send_pending()
        if mono >= self.next_poll:
            self.next_poll = mono + POLL_SECONDS
            self.poll()
        if mono >= self.warm["next"]:
            self.warm_winget("every few hours")
        if mono >= self.upd["next"]:
            self.check_updates("once a day")
        elif self.upd["soon"] and mono >= self.upd["soon"]:
            if self.check_updates("after an install, update or uninstall"):   # the Updates page is right at once
                self.upd["soon"] = 0.0
        else:
            self.it_asked_updates()
        if mono >= self.icon_run["next"] and self.machine is not None:
            self.icon_run["next"] = mono + ICONS_EVERY_SECONDS
            self._icons_later()
        if mono >= self.close_next:
            self.close_next = mono + CLOSE_CHECK_SECONDS
            try:
                self.close_waits_round()
            except Exception:  # noqa: BLE001 - looked at again in a moment
                log.exception("The updates waiting for an app to close could not be looked at")

    def poll(self) -> None:
        answer = self.agent._post("/api/agent/jobs", {})
        for job in (answer or {}).get("jobs", []):
            if isinstance(job, dict) and isinstance(job.get("id"), int):
                log.info("Job %s from IT: %s", job["id"], job.get("kind"))
                if self._cancelled_before(job):
                    continue
                self.waiting[job["id"]] = self._waiting_entry(job)
                self.jobs.put(job)
        if self.waiting:
            self._tell_app()

    def _waiting_entry(self, job: dict) -> dict:
        """What the IO Store app is shown of a job fetched and not started yet (and what Cancel needs)."""
        pl = job.get("payload") or {}
        return {"kind": job.get("kind"), "app_id": pl.get("app_id"),
                "entry_key": pl.get("entry_key") if isinstance(pl.get("entry_key"), str) else None,
                "other": self.progress_key(job) if job.get("kind") == "other_update" else None,
                "it": str(pl.get("by") or "") == "it",
                "sid": str(pl.get("user_sid") or "").lower() if pl.get("scope") == "user" else ""}

    # ------------------------------------------------------------------ Cancel (the IO Store app, rc.39)
    def _cancel_key(self, w: dict | None):
        """What the IO Store app knows a job by (an IO Store app's id, or other_key), when the person can cancel it."""
        if not w or w.get("kind") not in CANCEL_KINDS:
            return None
        return w.get("other") if w.get("kind") == "other_update" else w.get("app_id")

    def _cancel_result(self, job: dict, by: str) -> dict:
        p = job.get("payload") or {}
        name = str(p.get("name") or p.get("winget_id") or "The app")
        what = "update" if self.is_update(job) else "install"
        who = (by or "the person on the laptop")[:120]
        log.info("%s of %s cancelled by %s", what.capitalize(), name, who)
        return {"ok": False, "exit_code": None, "message": f"{name}: {what} cancelled by {who}"[:500],
                "details": {"problem": "cancelled", "cancelled_by": who,
                            "scope": "user" if p.get("scope") == "user" else "machine"}}

    def _answer_cancelled(self, job: dict, by: str) -> None:
        """A job that did not start: answered "cancelled" now (the IO Store app and the panel see it at once)."""
        self.answer(f"/api/agent/jobs/{int(job['id'])}/result", self._cancel_result(job, by))
        app = getattr(self.agent, "app", None)
        if app is not None:
            app.server_changed(store=True)

    def _cancelled_before(self, job: dict) -> bool:
        """A job that comes after the person pressed Cancel for it (it had not reached the laptop): answered now."""
        key = self._cancel_key(self._waiting_entry(job))
        c = self.cancel_next.pop(key, None) if key is not None else None
        if not c or time.monotonic() - c[1] > CANCEL_NEXT_SECONDS or self._waiting_entry(job)["it"]:
            return False
        self._answer_cancelled(job, c[0])
        return True

    def can_cancel(self, key, sid: str = "") -> bool:
        """Can the person cancel what runs or waits for this app now (the Cancel button of the IO Store app)?"""
        me = (sid or "").lower()
        cur = self.current
        for w in ([cur] if cur else []) + list(self.waiting.values()):
            if self._cancel_key(w) == key and (not w.get("sid") or w.get("sid") == me):
                if w.get("it"):
                    return False
                return not (w is cur and self.progress.get(key) == "Setting it up")
        return isinstance(key, str) and key in self.asked_others      # Update pressed, its job not here yet

    def cancel(self, key, sid: str, by: str) -> dict:
        """The person pressed Cancel (like the Microsoft Store): the install or update of this app stops. Running:
        winget or the installer and everything it started are ended within a second (jobstop); fetched and not
        started: answered at once and skipped; waiting for its app to close: answered and dropped; not on the
        laptop yet (Update pressed a moment ago): answered when it comes. What IT started is not cancelled here,
        nor IT's setup after install once it runs."""
        me = (sid or "").lower()
        cur = self.current
        if cur and self._cancel_key(cur) == key and (not cur.get("sid") or cur.get("sid") == me):
            if cur.get("it"):
                return {"ok": False, "code": "it_started", "error": TEXT_CANCEL_IT}
            if self.progress.get(key) == "Setting it up":
                return {"ok": False, "code": "too_late", "error": TEXT_CANCEL_SETUP}
            self.cancel_by = by
            self._cev().set()
            with self.person_cv:
                self.person_cv.notify_all()                  # an install their IO Store app runs (_as_person)
            self._set_progress(key, "Cancelling", now=True)
            log.info("Cancel pressed by %s for the job running now (%s)", by, cur.get("id"))
            return {"ok": True, "state": "stopping"}
        for jid, w in list(self.waiting.items()):
            if self._cancel_key(w) == key and (not w.get("sid") or w.get("sid") == me):
                if w.get("it"):
                    return {"ok": False, "code": "it_started", "error": TEXT_CANCEL_IT}
                self.waiting.pop(jid, None)
                self.cancel_done.add(jid)                     # the worker skips it when it comes to it
                self._answer_cancelled({"id": jid, "kind": w.get("kind"), "payload": self._payload_of(jid)}, by)
                self._tell_app()
                return {"ok": True, "state": "cancelled"}
        for jid, rec in list(self._waits().items()):        # an update waiting for its app to close
            if not isinstance(rec, dict) or rec.get("ui") != key or rec.get("queued") or \
                    (rec.get("sid") and rec.get("sid") != me):
                continue
            job = rec.get("job") or {}
            if str((job.get("payload") or {}).get("by") or "") == "it":
                return {"ok": False, "code": "it_started", "error": TEXT_CANCEL_IT}
            with self.agent.state_lock:
                self._waits().pop(jid, None)
            self.agent._save_state()
            self._answer_cancelled(job, by)
            self._tell_app()
            return {"ok": True, "state": "cancelled"}
        if isinstance(key, str) and key in self.asked_others or isinstance(key, int):
            # Update pressed (or an install IT approved) a moment ago: its job has not reached the laptop yet
            self.cancel_next[key] = (by, time.monotonic())
            self.asked_others.pop(key, None) if isinstance(key, str) else None
            self.asked_by.pop(key, None) if isinstance(key, str) else None
            self.next_poll = 0.0
            self._tell_app()
            return {"ok": True, "state": "pending"}
        return {"ok": False, "code": "nothing", "error": TEXT_CANCEL_NONE}

    # ------------------------------------------------------------------ Open (the IO Store app, rc.40)
    def open_target(self, keys, names, sid: str | None = None) -> str:
        """What Open starts for an installed app, as the Start menu would (like Open in the Microsoft Store): an
        app package by its app (shell:AppsFolder\\<family>!<app>), any other app by its Start menu shortcut, the
        one named like it or the one that starts a program in its own folder (appopen.py). "" when the app has none
        (a runtime, a command-line tool): the IO Store app shows no Open then. Remembered for a minute."""
        keys = [k for k in (keys or []) if isinstance(k, str) and k][:6]
        names = [n for n in (names or []) if isinstance(n, str) and n.strip()][:8]
        cache = self.__dict__.setdefault("open_cache", {})
        ck = (tuple(keys), tuple(names), (sid or "").lower())
        hit = cache.get(ck)
        if hit and time.monotonic() - hit[0] < OPEN_CACHE_SECONDS:
            return hit[1]
        out = ""
        try:
            from .appmods import app_module
            pk, ao, ai = app_module("apppackages"), app_module("appopen"), _appicons()
            machine = self.machine_all() if hasattr(self, "machine_all") else (self.machine or {})
            own = self.apps_of(sid) if sid else {}
            menus = ai.start_menus(sid or None, False)
            for key in keys:
                low = key.lower()
                if ":pkg:" in low or low.startswith(("pkg:", "store:")):
                    root = pk.root_for(low, None)
                    out = ao.package_target(root, pk) if root else ""
                else:
                    entry = dict(own.get(key) or machine.get(key) or {})
                    values: dict = {}
                    if re.match(r"^(m64|m32|u):", low):
                        try:
                            values, _sid = ai._entry(key, None)
                        except Exception:  # noqa: BLE001 - its entry could not be read: its name still finds it
                            values = {}
                    out = ao.find(names + [str(entry.get("name") or "")], openapps.folders_of(values, entry), menus)
                if out:
                    break
        except Exception:  # noqa: BLE001 - Open is not offered for it
            log.debug("What Open starts could not be found for %s", keys, exc_info=True)
            out = ""
        if len(cache) > 400:
            cache.clear()
        cache[ck] = (time.monotonic(), out)
        return out

    def forget_open(self) -> None:
        """After an install, update or uninstall: Open is looked for again (new or moved Start menu shortcuts)."""
        self.__dict__.setdefault("open_cache", {}).clear()
        try:
            from .appmods import app_module
            app_module("appopen").forget()
        except Exception:  # noqa: BLE001 - nothing remembered
            pass

    def _payload_of(self, jid: int) -> dict:
        """The payload of a job still in the queue (to name it in the answer)."""
        with self.jobs.mutex:
            for job in list(self.jobs.queue):
                if isinstance(job, dict) and job.get("id") == jid:
                    return job.get("payload") or {}
        return {}

    # ------------------------------------------------------------------ the job thread
    def worker(self, stop: threading.Event) -> None:
        jobstop.use(self._cev())               # only this thread's programs are stopped by Cancel
        while not stop.is_set():
            try:
                job = self.jobs.get(timeout=1)
            except queue.Empty:
                continue
            self.run_job(job)

    def _cev(self) -> threading.Event:
        """The job thread's Cancel event (made here too for a Work built without __init__, as older tests do)."""
        ev = self.__dict__.get("cancel_ev")
        if ev is None:
            ev = self.cancel_ev = threading.Event()
            self.cancel_by = ""
        return ev

    def run_job(self, job: dict) -> dict:
        done = self.__dict__.get("cancel_done")
        if done and job.get("id") in done:              # cancelled before it started: answered already
            done.discard(job.get("id"))
            return {"ok": False, "message": "cancelled"}
        kind = job.get("kind")
        handler = {"install": self._install, "uninstall": self._uninstall, "admin_on": self._admin_on,
                   "admin_off": self._admin_off, "admin_change": self._admin_change, "check": self._check,
                   "winget_check": self._winget_check, "other_update": self._other_update}.get(kind)
        why = self.auto_held()
        if why and laptopprefs.is_auto(job):
            return self._refuse_auto(job, why)
        self.busy = f"{kind} {job.get('id')}"
        pl = job.get("payload") or {}
        self._cev().clear()
        self.cancel_by = ""
        self.current = dict(self._waiting_entry(job), id=job.get("id"))
        self.waiting.pop(job.get("id"), None)
        entry_keys: list[str] = []
        if self.is_update(job):
            try:
                entry_keys = self.job_entries(job)   # its entry in Windows' list before the update (for its icon)
            except Exception:  # noqa: BLE001 - only for the icon in the list of recent updates
                entry_keys = []
            programs = self.open_programs(job)
            if programs:                          # the app is open: the update waits until it is closed
                self.busy, self.current = "", None
                return self._hold(job, programs)
        # kept on disk: if the agent stops in the middle, it tells IT at its next start (on_start)
        self._set("job_running", dict(self.current, started_utc=_iso()))
        if kind in ("install", "uninstall", "other_update"):
            self._tell_app()                     # the IO Store app shows "Installing", "Uninstalling" or "Updating" now
        cancelled = False
        try:
            result = handler(job) if handler else {"ok": False, "message": f"This agent does not know the job {kind}."}
            if self._cev().is_set() and kind in CANCEL_KINDS and not result.get("ok"):
                raise jobstop.JobCancelled()          # it ended while Cancel was pressed: it was the cancel
        except jobstop.JobCancelled:
            cancelled = True
            result = self._cancel_result(job, self.cancel_by)
        except Exception as exc:  # noqa: BLE001 - every failure goes back to IT as an answer
            log.exception("Job %s failed", job.get("id"))
            result = {"ok": False, "message": f"{type(exc).__name__}: {exc}"[:400]}
        finally:
            self._cev().clear()
            if kind in ("install", "uninstall", "other_update"):
                self.forget_open()                    # its Start menu shortcut may be new, moved or gone
            self.busy = ""
            self.current = None
            self.progress.pop(self.progress_key(job), None)
        if self.is_update(job) and not result.get("ok") and \
                str((result.get("details") or {}).get("problem") or "") == "app_open":
            held = self._hold(job, [], in_use=True)    # winget: the app is in use; it is tried again later
            if held is not None:
                self._set("job_running", None)
                return held
        if str(job.get("id")) in (self.state.get("close_waits") or {}):
            self._wait_over(job, result)
        if kind == "install" and result.get("ok") and pl.get("app_id") is not None:
            # its icon as Windows shows it goes to the server soon: an IO Store app with only a website's picture
            # (a company's logo) gets its own icon (server: store.better_icons)
            self.icon_run["next"] = min(self.icon_run["next"], time.monotonic() + ICONS_AFTER_INSTALL_SECONDS)
        if kind in ("install", "uninstall") and result.get("ok") and pl.get("app_id") is not None:
            # installed, updated or uninstalled: what the last update check found for it is old now
            who = str(result.get("sid") or pl.get("user_sid") or "") if pl.get("scope") == "user" else ""
            self._drop_update(pl.get("app_id"), who, updated=kind == "install")
        if kind in ("install", "uninstall", "other_update") and needs_restart(result):
            self.note_restart(str(pl.get("name") or "an app"))
            result.setdefault("details", {})["restart_needed"] = True
        log.info("Job %s (%s): %s", job.get("id"), kind, result.get("message"))
        reply = self.answer(f"/api/agent/jobs/{int(job['id'])}/result", result)
        self._set("job_running", None)
        aid = self.current_app_id(job)
        entry = (job.get("payload") or {}).get("entry_key")
        if kind == "uninstall" and aid is None and isinstance(entry, str):
            aid = "e:" + entry                          # an app that is not from the IO Store
            self.asked_entries.pop(entry, None)
        tell = ""
        if kind == "other_update":
            aid = self.progress_key(job)
            self.asked_others.pop(aid, None)
            # the person who pressed Update is told how it ended (an automatic update is not announced)
            tell = self.asked_by.pop(aid, "") or ("" if pl.get("auto") else str(pl.get("user_sid") or ""))
        if cancelled:
            tell = ""                                    # they pressed Cancel themselves: no notification
        if kind in ("install", "uninstall", "other_update") and aid is not None:
            self.asked.pop(aid, None)
            self.note_seq += 1
            self.notes[aid] = {"kind": kind, "ok": bool(result.get("ok")), "message": str(result.get("message") or ""),
                               "name": str((job.get("payload") or {}).get("name") or ""), "mono": time.monotonic(),
                               "id": f"{self.boot}:{self.note_seq}", "tell": tell.lower(),
                               "from": str(pl.get("from") or ""), "to": str(pl.get("to") or ""),
                               "moved": bool((result.get("details") or {}).get("moved")), "cancelled": cancelled}
            self.agent.next["heartbeat"] = 0.0           # the panel shows what is installed now
            self.upd["soon"] = time.monotonic() + AFTER_JOB_CHECK_SECONDS
        if self.is_update(job) and not cancelled:
            self._log_update(job, result, tell, entry_keys)
        app = getattr(self.agent, "app", None)
        if app is not None:
            app.server_changed(store=(kind in ("install", "uninstall", "other_update")))   # the new state is on the server now
        if kind == "admin_on" and isinstance(reply, dict) and isinstance(reply.get("session_id"), int):
            with self.admin_lock:
                a = self.admin()
                if a and a.get("job_id") == job.get("id"):
                    a["session_id"] = reply["session_id"]
                    self._set("admin", a)
        return result

    # ------------------------------------------------------------------ a restart to finish an install
    def _boot_now(self) -> str:
        try:
            return str(self.agent.collector.w.last_boot_utc() or "")
        except Exception:  # noqa: BLE001 - no restart notice is better than a wrong one
            return ""

    def note_restart(self, name: str) -> None:
        """An install or uninstall needs a restart to finish: kept until Windows has restarted."""
        boot = self._boot_now()
        with self.agent.state_lock:
            rec = self.state.get("restart") if isinstance(self.state.get("restart"), dict) else {}
            apps = [a for a in (rec.get("apps") or []) if isinstance(a, str)] if rec.get("boot") == boot else []
            if name not in apps:
                apps.append(name[:120])
            self.state["restart"] = {"boot": boot, "apps": apps[-10:], "utc": _iso()}
        self.agent._save_state()
        log.info("A restart is needed to finish: %s", name)

    def restart_info(self) -> dict:
        """For the IO Store app: is a restart needed, for which apps, and does Windows itself wait for one."""
        rec = self.state.get("restart") if isinstance(self.state.get("restart"), dict) else None
        apps: list[str] = []
        if rec:
            then, now = _parse(rec.get("boot")), _parse(self._boot_now())
            if then and now and abs((now - then).total_seconds()) > 300:      # Windows has restarted since
                with self.agent.state_lock:
                    self.state.pop("restart", None)
                self.agent._save_state()
            else:
                apps = [a for a in (rec.get("apps") or []) if isinstance(a, str)][:10]
        try:
            windows = bool(self.agent.collector.w.restart_pending())
        except Exception:  # noqa: BLE001 - not known: no notice
            windows = False
        return {"needed": bool(apps) or windows, "apps": apps, "windows": windows}

    def answer(self, path: str, data: dict):
        """Send an answer now and return the server's reply; if the server cannot be reached, keep the answer,
        try again every minute, and return None."""
        sent, reply = self._send(path, data)
        if sent:
            return reply
        data = {k: v for k, v in data.items() if k != "logo"}     # a picture is not kept on disk for later
        with self.agent.state_lock:
            pending = self.state.setdefault("pending_answers", [])
            pending.append({"path": path, "data": data})
            del pending[:-MAX_PENDING]
        self.agent._save_state()
        return None

    def _send(self, path: str, data: dict) -> tuple[bool, dict]:
        client = self.agent.client
        if client is None:
            return False, {}
        try:
            return True, client.post(path, data)
        except ServerError as exc:
            if exc.code in ("network", "tls", "not_registered") or exc.status >= 500:
                return False, {}
            log.warning("The server did not take %s (%s): %s", path, exc.code, exc.message)
            return True, {}      # refused for good (for example the job is unknown): do not send it again

    def send_pending(self) -> None:
        pending = list(self.state.get("pending_answers") or [])
        if not pending:
            return
        keep = [p for p in pending if not self._send(p["path"], p["data"])[0]]
        with self.agent.state_lock:
            self.state["pending_answers"] = keep
        self.agent._save_state()

    # ------------------------------------------------------------------ what is installed (IO Store apps)
    @staticmethod
    def current_app_id(job: dict) -> int | None:
        aid = (job.get("payload") or {}).get("app_id")
        return aid if isinstance(aid, int) and not isinstance(aid, bool) else None

    @staticmethod
    def other_key(winget_id: str, sid: str = "") -> str:
        """How an app that is not in the IO Store is known while it updates: "w:<id in lower case>|<sid or ''>"."""
        return f"w:{str(winget_id or '').lower()}|{str(sid or '').lower()}"

    def progress_key(self, job: dict):
        """What the IO Store app's progress text belongs to: the IO Store app's id, or other_key for an update of
        an app that is not in the IO Store."""
        aid = self.current_app_id(job)
        if aid is not None:
            return aid
        if job.get("kind") == "other_update":
            p = job.get("payload") or {}
            return self.other_key(str(p.get("winget_id") or ""), str(p.get("user_sid") or "") if p.get("scope") == "user"
                                  else "")
        return None

    def set_machine_apps(self, apps: list[dict]) -> None:
        """The agent read the installed-apps list (agent.check_apps): apps for all users, and each signed-in
        person's own apps (keys u:<sid>:<subkey>)."""
        self.machine = {a["key"]: a for a in apps if a.get("scope") == "machine"}
        users: dict[str, dict] = {}
        for a in apps:
            if a.get("scope") == "user" and str(a.get("key", "")).startswith("u:"):
                sid = a["key"].split(":")[1]
                users.setdefault(sid, {})[a["key"]] = a
        self.user_apps = users

    def apps_of(self, sid: str | None) -> dict:
        """One person's own apps (installed only in their profile, and their app packages)."""
        return dict((getattr(self, "user_apps", None) or {}).get((sid or "").lower(), {}))

    def set_provisioned(self, apps: list[dict]) -> None:
        """App packages installed for everyone (Microsoft Store-type apps; Windows adds them for each person when they
        sign in). Used to tell whether an IO Store app is installed for everyone; not listed on their own."""
        self.provisioned = {a["key"]: a for a in apps if isinstance(a, dict) and str(a.get("key") or "").startswith("pkg:")}
        self._register_seen()

    def machine_all(self) -> dict:
        """Everything installed for everyone: Windows' list of installed programs and the app packages."""
        return {**(self.machine or {}), **(getattr(self, "provisioned", None) or {})}

    def catalog(self) -> list[dict]:
        c = self.state.get("catalog")
        return [a for a in (c.get("apps") or []) if isinstance(a, dict)] if isinstance(c, dict) else []

    def set_catalog(self, apps: list) -> None:
        """The IO Store apps (from the server): kept, so what is installed can be told without the app open, and the
        update check knows which apps to ask about (version: IT's, for an app from an installer file; person: it
        installs only into a person's own profile)."""
        keep = [{"id": a["id"], "name": str(a.get("name") or ""), "winget_id": str(a.get("winget_id") or ""),
                 "detect": [str(d)[:120] for d in (a.get("detect") or []) if isinstance(d, str)][:5],
                 "version": str(a.get("version") or "")[:40], "person": a.get("for_person") is True,
                 "source": "file" if a.get("source") == "file" or a.get("from_file") is True else "winget",
                 "updates": a.get("updates") if a.get("updates") in UPDATE_RULES else "person"}
                for a in apps if isinstance(a, dict) and isinstance(a.get("id"), int)]
        c = self.state.get("catalog")
        when = _parse(c.get("utc")) if isinstance(c, dict) else None
        old = self.catalog()
        if keep != old or when is None or _now() - when > timedelta(minutes=10):
            self._set("catalog", {"apps": keep, "utc": _iso()})
        def view(apps):
            # the version counts only for an app from an installer file (a winget app's version is only shown)
            return sorted((a["id"], a["winget_id"].lower(), a["version"] if a["source"] == "file" else "", a["updates"],
                           a["person"], a["source"], tuple(a["detect"])) for a in apps)
        if old and all("updates" in a for a in old) and view(keep) != view(old):
            # IT added or changed an IO Store app (or how it is updated): check for its updates in a minute, not
            # at the next daily check
            self.upd["next"] = min(self.upd["next"], time.monotonic() + UPDATE_SOON_SECONDS)

    def catalog_stale(self) -> bool:
        """Read the IO Store apps again: after an hour, and when the kept list is from an older agent (no update rule)."""
        c = self.state.get("catalog")
        when = _parse(c.get("utc")) if isinstance(c, dict) else None
        older = any("updates" not in a for a in self.catalog())
        return when is None or older or _now() - when > timedelta(hours=CATALOG_HOURS)

    def entries(self, app: dict, sid: str | None = None) -> dict | None:
        """The installed-apps entries that are this IO Store app: {"machine": [keys], "user": [keys]} (user: in the
        person's own profile, for sid). None while the agent has not read the list yet."""
        if self.machine is None or not isinstance(app.get("id"), int):
            return None
        detect = [d for d in (app.get("detect") or []) if isinstance(d, str) and d.strip()]
        name, wid = str(app.get("name") or ""), str(app.get("winget_id") or "")

        def find(apps: dict) -> list[str]:
            return detect_keys(apps, detect) if detect else match_keys(
                {k: dict(a, scope="machine") for k, a in apps.items()}, name, wid)
        rec = (self.state.get("store_installed") or {}).get(str(app["id"]))
        everyone = self.machine_all()
        machine = [k for k in (rec.get("keys") or []) if k in everyone] if isinstance(rec, dict) else []
        if not machine and not (isinstance(rec, dict) and not detect):
            machine = find(everyone)
        user = find(self.apps_of(sid)) if sid else []
        return {"machine": machine, "user": user}

    def installed(self, app: dict, sid: str | None = None) -> bool | None:
        """Is this IO Store app installed (for all users, or in the person's own profile when sid is given)?
        None while the agent has not read the list yet."""
        e = self.entries(app, sid)
        return None if e is None else bool(e["machine"] or e["user"])

    def store_state(self) -> list[dict] | None:
        """For the heartbeat: the IO Store apps on this laptop. [{"app_id", "present", "utc"}]"""
        if self.machine is None:
            return None
        out = {}
        everyone = self.machine_all()
        for aid, rec in (self.state.get("store_installed") or {}).items():
            if str(aid).isdigit() and isinstance(rec, dict):
                out[int(aid)] = {"app_id": int(aid), "present": any(k in everyone for k in rec.get("keys") or []),
                                 "utc": str(rec.get("utc") or "")}
        for a in self.catalog():
            if a["id"] in out:
                continue
            e = self.entries(a) or {}
            if e.get("machine") or any(self.entries(a, sid)["user"] for sid in (getattr(self, "user_apps", None) or {})):
                out[a["id"]] = {"app_id": a["id"], "present": True, "utc": ""}
        return [out[k] for k in sorted(out)]

    # apps on this laptop that are not from the IO Store ("Installed" page of the IO Store app)
    def protected(self, name: str, publisher: str = "") -> bool:
        """Whether IT keeps this app: people can't uninstall it themselves (the same test runs on the server)."""
        other = self.policy.get("other_apps") if isinstance(self.policy.get("other_apps"), dict) else {}
        n, pub = (name or "").lower(), (publisher or "").lower()
        for line in other.get("protected") or []:
            line = str(line).strip().lower()
            if line.startswith("publisher:"):
                want = line.split(":", 1)[1].strip()
                if want and pub.startswith(want):
                    return True
            elif line and line in n:
                return True
        return False

    def others_allowed(self) -> bool:
        other = self.policy.get("other_apps") if isinstance(self.policy.get("other_apps"), dict) else {}
        return other.get("allowed") is True

    def laptop_apps(self, sid: str) -> list[dict] | None:
        """Every app on this laptop the person can see: for all users, and their own. Runtimes, drivers that
        Windows needs and the IO Store itself are left out. store_app_id: the IO Store app it is."""
        if self.machine is None:
            return None
        owner: dict[str, int] = {}
        for a in self.catalog():
            e = self.entries(a, sid) or {}
            for k in (e.get("machine") or []) + (e.get("user") or []):
                owner.setdefault(k, a["id"])
        out = []
        for_everyone = {str(a.get("family") or "") for a in (getattr(self, "provisioned", None) or {}).values()}
        for scope, apps in (("machine", self.machine), ("user", self.apps_of(sid))):
            for k, a in apps.items():
                name = str(a.get("name") or "")
                if not name or RUNTIMES.search(name) or HIDDEN_APPS.search(name):
                    continue
                if a.get("kind") == "package" and k not in owner and \
                        (a.get("microsoft") or a.get("family") in for_everyone or a.get("listed") is False):
                    continue           # Windows' own apps, the ones that came with the laptop (as in the Store), and
                    #                    packages with no app in the Start menu
                out.append({"key": k, "name": name[:200], "publisher": str(a.get("publisher") or "")[:200],
                            "version": str(a.get("version") or "")[:100], "scope": scope,
                            "store_app_id": owner.get(k),
                            "protected": scope == "machine" and self.protected(name, str(a.get("publisher") or ""))})
        return sorted(out, key=lambda x: (x["name"].lower(), x["scope"]))

    def busy_entries(self) -> dict[str, str]:
        """Apps that are not from the IO Store being uninstalled here: entry key -> "uninstalling"."""
        out: dict[str, str] = {}
        now = time.monotonic()
        for key, when in list(self.asked_entries.items()):
            if now - when < ASKED_SECONDS:
                out[key] = "uninstalling"
            else:
                self.asked_entries.pop(key, None)
        for w in list(self.waiting.values()) + [self.current or {}]:
            if w.get("kind") == "uninstall" and w.get("entry_key"):
                out[w["entry_key"]] = "uninstalling"
        return out

    def busy_apps(self) -> dict[int, str]:
        """IO Store apps being installed or uninstalled here: app_id -> "installing" or "uninstalling"."""
        out: dict[int, str] = {}
        now = time.monotonic()
        for aid, when in list(self.asked.items()):
            if now - when < ASKED_SECONDS:
                out[aid] = "uninstalling"
            else:
                self.asked.pop(aid, None)
        for w in list(self.waiting.values()) + [self.current or {}]:
            aid = w.get("app_id")
            if isinstance(aid, int) and w.get("kind") in ("install", "uninstall"):
                out[aid] = "installing" if w["kind"] == "install" else "uninstalling"
        return out

    def note(self, app_id: int) -> dict | None:
        n = self.notes.get(app_id)
        if n and time.monotonic() - n["mono"] < 1800:
            return dict({k: n[k] for k in ("id", "kind", "ok", "message")}, cancelled=bool(n.get("cancelled")))
        return None

    def uninstall_notes(self) -> list[dict]:
        """Uninstalls that ended in the last 30 minutes (the small icon next to the clock tells the person)."""
        now = time.monotonic()
        return [{k: n[k] for k in ("id", "name", "ok", "message")} for n in list(self.notes.values())
                if n["kind"] == "uninstall" and now - n["mono"] < 1800]

    def _log_update(self, job: dict, result: dict, tell: str, keys: list[str]) -> None:
        """Remember an update that ended (done or not), for the Updates page's Recently updated (like the Microsoft
        Store's list): kept UPDATE_LOG_DAYS, at most UPDATE_LOG_MAX, on disk (it stays after a restart)."""
        pl = job.get("payload") or {}
        upd = pl.get("update") if isinstance(pl.get("update"), dict) else {}
        src = pl if job.get("kind") == "other_update" else upd
        name = str(pl.get("name") or pl.get("winget_id") or "")
        why = str(result.get("message") or "")
        if name and why.startswith(name + ": "):
            why = why[len(name) + 2:]
        self.note_seq += 1
        entry = {"id": f"{self.boot}:{self.note_seq}", "utc": _iso(), "kind": str(job.get("kind") or ""),
                 "name": plain_name(name, str(src.get("from") or "")), "from": str(src.get("from") or ""),
                 "to": str(src.get("to") or ""), "ok": bool(result.get("ok")), "why": "" if result.get("ok") else why[:300],
                 "sid": str(pl.get("user_sid") or "").lower() if pl.get("scope") == "user" else "",
                 "key": keys[0] if keys else "", "app_id": pl.get("app_id") if job.get("kind") == "install" else None,
                 "auto": bool(src.get("auto")), "moved": bool((result.get("details") or {}).get("moved")),
                 "asked_by": (tell or "").lower()}
        cut = _iso(_now() - timedelta(days=UPDATE_LOG_DAYS))
        with self.agent.state_lock:
            old = [e for e in self.state.get("update_log") or [] if isinstance(e, dict) and str(e.get("utc") or "") >= cut]
            self.state["update_log"] = ([entry] + old)[:UPDATE_LOG_MAX]
        self.agent._save_state()

    def recent_updates(self, sid: str) -> list[dict]:
        """The updates that ended on this laptop in the last UPDATE_LOG_DAYS days that this person may see: apps for
        everyone, and the apps in their own profile (never another person's own apps). Newest first."""
        me = (sid or "").lower()
        cut = _iso(_now() - timedelta(days=UPDATE_LOG_DAYS))
        out = []
        for e in self.state.get("update_log") or []:
            if not isinstance(e, dict) or str(e.get("utc") or "") < cut:
                continue
            if e.get("sid") and e.get("sid") != me:
                continue
            out.append({k: e.get(k) for k in ("id", "utc", "kind", "name", "from", "to", "ok", "why", "key", "app_id",
                                               "auto", "moved")} | {"mine": bool(e.get("sid")),
                                                                    "you_asked": bool(me) and e.get("asked_by") == me})
        return out

    def update_notes(self, sid: str) -> list[dict]:
        """Updates of apps that are not in the IO Store that this person asked for and that ended in the last 30
        minutes (the small icon next to the clock tells them, like the Microsoft Store does): id, name (without
        its old version), ok, message, version (the new one), moved (installed for everyone now)."""
        now, me = time.monotonic(), (sid or "").lower()
        out = []
        for n in list(self.notes.values()):
            if n["kind"] != "other_update" or not me or n.get("tell") != me or now - n["mono"] >= 1800:
                continue
            why = n["message"]
            if n["name"] and why.startswith(n["name"] + ": "):
                why = why[len(n["name"]) + 2:]           # "Python 3.15.2 (64-bit): ..." -> "..."
            out.append({"id": n["id"], "name": plain_name(n["name"], n.get("from", "")), "ok": n["ok"],
                        "message": why, "version": n.get("to", ""), "moved": bool(n.get("moved"))})
        return out

    # ------------------------------------------------------------------ install
    def _apps_now(self) -> dict:
        """Everything installed for everyone now: Windows' list of installed programs and the app packages."""
        try:
            apps = {a["key"]: a for a in self.agent.collector.w.machine_apps()}
        except Exception:  # noqa: BLE001 - only used to know what the install added
            return {}
        fn = getattr(self.agent.collector.w, "provisioned_packages", None)
        if fn is not None:
            try:
                apps.update({a["key"]: a for a in fn()})
            except Exception:  # noqa: BLE001 - the programs are enough to go on
                log.debug("App packages for everyone could not be read", exc_info=True)
        return apps

    def _remember(self, p: dict, before: dict, after: dict) -> list[str]:
        """Remember which installed-apps entries are this store app (what the install added, else a name match)."""
        app_id = p.get("app_id")
        if not isinstance(app_id, int) or not after:
            return []
        new = {k: a for k, a in after.items() if k not in before or before[k].get("version") != a.get("version")}
        keys = pick_app_keys(new, str(p.get("name") or ""), str(p.get("winget_id") or "")) if new else []
        self.last_added_names = sorted({after[k].get("name", "") for k in keys if after[k].get("name")})[:5]
        if not keys:        # it was already installed: How Windows lists it, else the entries named like the app
            detect = [d for d in (p.get("detect") or []) if isinstance(d, str) and d.strip()]
            keys = (detect_keys(after, detect) if detect else
                    match_keys(after, str(p.get("name") or ""), str(p.get("winget_id") or "")))[:3]
        if keys:
            with self.agent.state_lock:
                known = self.state.setdefault("store_installed", {})
                known[str(app_id)] = {"keys": keys, "names": sorted({after[k].get("name", "") for k in keys}),
                                      "utc": _iso()}
            self.agent._save_state()
        return keys

    # ------------------------------------------------------------------ what the IO Store app shows while it runs
    def _set_progress(self, app_id, text: str, now: bool = False) -> None:
        if not ((isinstance(app_id, int) and not isinstance(app_id, bool)) or
                (isinstance(app_id, str) and app_id.startswith("w:"))):
            return
        text = str(text or "")[:80]
        if self.progress.get(app_id) == text:
            return
        self.progress[app_id] = text
        mono = time.monotonic()
        if now or mono - self.progress_told >= PROGRESS_TELL_SECONDS:
            self.progress_told = mono
            self._tell_app()

    def _call(self, fn, *args, **kwargs):
        """Call an action with only the keyword arguments it takes (an older or test version may take fewer)."""
        try:
            names = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            names = {}
        return fn(*args, **{k: v for k, v in kwargs.items() if k in names})

    def _install(self, job: dict) -> dict:
        p = job.get("payload") or {}
        name = str(p.get("name") or "the app")
        app_id = self.current_app_id(job)
        scope = "user" if p.get("scope") == "user" else "machine"
        started = time.monotonic()
        before = self._apps_now()
        steps: list[dict] = []
        if p.get("source") == "winget" and scope == "user":
            res = self.for_person(job, "install")      # never Windows' admin window (for_person)
            steps = res.get("steps") or []
            if res.get("moved"):
                scope = "machine"
        elif p.get("source") == "winget":
            self._set_progress(app_id, "Getting ready", now=True)
            res = self._call(self.x.install_winget, str(p.get("winget_id") or ""), str(p.get("install_args") or ""),
                             on_progress=lambda text: self._set_progress(app_id, text))
            steps = res.get("steps") or []
        elif p.get("source") == "file":
            sha = str(p.get("file_sha256") or "")
            folder = self.files.dir / "downloads"
            folder.mkdir(exist_ok=True)
            dest = folder / (sha[:16] + "-" + SAFE_NAME.sub("_", str(p.get("file_name") or "installer.exe"))[-80:])
            self._set_progress(app_id, "Downloading", now=True)
            t0 = time.monotonic()
            try:
                self.agent.client.download(
                    "/api/agent/file", {"sha256": sha}, dest, sha, int(p.get("file_size") or 0) + 1,
                    on_progress=lambda done, total: self._set_progress(
                        app_id, f"Downloading {wingettext._size_text(done / 1048576)} of "
                                f"{wingettext._size_text(max(total, done) / 1048576)}"))
            except ServerError as exc:
                return {"ok": False, "message": f"The installer could not be downloaded: {exc.message}",
                        "details": {"problem": "download_failed", "scope": scope,
                                    "steps": [{"step": "Downloading", "seconds": int(time.monotonic() - t0)}]}}
            if jobstop.asked():                       # Cancel pressed while it downloaded
                try:
                    dest.unlink()
                except OSError:
                    pass
                raise jobstop.JobCancelled()
            t1 = time.monotonic()
            self._set_progress(app_id, "Installing", now=True)
            try:
                res = self.x.install_file(str(dest), str(p.get("install_args") or ""))
            finally:
                for path in (dest, dest.with_name(dest.name + ".log")):
                    try:
                        path.unlink()
                    except OSError:
                        pass
            steps = [{"step": "Downloading", "seconds": int(t1 - t0)},
                     {"step": "Installing", "seconds": int(time.monotonic() - t1)}]
            if not res.get("ok"):
                code = res.get("exit_code")
                res.setdefault("problem", "timeout" if code == -1 else "msi_failed" if code == 1603
                               else "bad_options" if code == 1639 else "busy" if code == 1618
                               else "policy" if code == 1625 else "installer_failed")
        else:
            return {"ok": False, "message": "Unknown app source."}
        self.agent.next["apps"] = 0.0      # list the apps again soon, so the panel shows it
        out = {"ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
               "message": f"{name}: {res.get('message')}"[:500],
               "details": {"output": str(res.get("output") or "")[-1800:], "scope": scope}}
        if isinstance(res.get("exit_code"), int):
            out["details"]["code_hex"] = hex_code(res["exit_code"])
        for k in ("winget_id_used", "winget_problem", "problem", "command"):     # what the server learns
            if isinstance(res.get(k), str) and res[k]:
                out["details"][k] = res[k][:300]
        if isinstance(res.get("suggestions"), list):
            out["details"]["suggestions"] = [x for x in res["suggestions"] if isinstance(x, dict)][:5]
        if steps:
            out["details"]["steps"] = [x for x in steps if isinstance(x, dict)][:8]
        if res.get("moved"):
            out["details"]["moved"] = True             # installed for everyone instead (no admin window)
            if res.get("own_copy_left"):
                out["details"]["own_copy_left"] = True
        if not res.get("ok"):
            out["details"]["seconds"] = int(time.monotonic() - started)
            return out
        self.last_added_names = []
        if scope == "user":
            out["details"]["detected"] = self._remember_person(p, res.get("before") or {}, res.get("sid") or "")
        else:
            after = self._apps_now()
            out["details"]["detected"] = self._remember(p, before, after)
            fams = [str(after[k].get("family_name") or k[len("pkg:"):]) for k in out["details"]["detected"]
                    if k.startswith("pkg:") and k in after]
            if fams:                   # an app package for everyone: the person signed in now gets it at once
                self.register_later(fams, name)
        if self.last_added_names:           # what this install added to the list: the server learns the names
            out["details"]["detected_names"] = self.last_added_names
        setup = [str(x) for x in (p.get("setup") or []) if isinstance(x, str) and x.strip()][:10]
        if setup and scope == "machine":
            log.info("Setup after install for %s: %d command(s)", name, len(setup))
            self._set_progress(app_id, "Setting it up", now=True)
            t2 = time.monotonic()
            s = self.x.run_commands(setup, "setup after install", stop_on_error=True)
            out["details"].setdefault("steps", []).append({"step": "Setting it up", "seconds": int(time.monotonic() - t2)})
            out["details"]["setup"] = {"ok": s.get("ok"), "step": s.get("step"), "exit_code": s.get("exit_code"),
                                       "output": str(s.get("output") or "")[-1500:]}
            if s.get("ok"):
                out["message"] = f"{name}: {res.get('message')}. {str(s.get('message')).capitalize()}."[:500]
            else:
                out["ok"] = False
                out["details"]["problem"] = "setup_failed"
                out["message"] = (f"{name}: installed, but the {s.get('message')}. IT can see the output in the "
                                  "panel.")[:500]
        out["details"]["seconds"] = int(time.monotonic() - started)
        return out

    # ------------------------------------------------------------------ apps for one person (installed as them)
    def _signed_in_sid(self) -> str:
        try:
            u = self.agent.collector.user() or {}
        except Exception:  # noqa: BLE001
            u = {}
        sid = str(u.get("sid") or "").lower()
        return sid if SID_RE.match(sid) else ""

    def _person_apps_now(self, sid: str) -> dict:
        try:
            apps = {a["key"]: a for a in self.agent.collector.w.user_apps(sid)}
            fn = getattr(self.agent.collector.w, "user_packages", None)
            if fn is not None:
                apps.update({a["key"]: a for a in fn(sid)})
            return apps
        except Exception:  # noqa: BLE001 - the last read is good enough
            return self.apps_of(sid)

    def _remember_person(self, p: dict, before: dict, sid: str) -> list[str]:
        """What an install for one person added to their own apps (only to learn how Windows lists the app: an
        app in a person's profile is found by its name, for that person)."""
        if not sid:
            return []
        after = self._person_apps_now(sid)
        new = {k: a for k, a in after.items() if k not in before or before[k].get("version") != a.get("version")}
        keys = pick_app_keys(new, str(p.get("name") or ""), str(p.get("winget_id") or "")) if new else []
        self.last_added_names = sorted({after[k].get("name", "") for k in keys if after[k].get("name")})[:5]
        return keys

    def _as_person(self, job: dict, action: str, key: str = "", silent: bool = False) -> dict:
        """Install, uninstall or update (upgrade) an app for one person: their IO Store app does it, as them (winget
        --scope user). The agent waits for it, at most PERSON_PICKUP_SECONDS to start and PERSON_RUN_SECONDS to
        finish."""
        p = job.get("payload") or {}
        name = str(p.get("name") or "the app")
        app_id = self.progress_key(job)
        sid = str(p.get("user_sid") or "").lower()
        if not SID_RE.match(sid):
            sid = "" if action == "upgrade" else self._signed_in_sid()
        if not sid:
            return {"ok": False, "exit_code": None, "problem": "person_away",
                    "message": "it installs only for one person, and nobody is signed in on this laptop. Ask again "
                               "when you are signed in."}
        before = self._person_apps_now(sid) if action == "install" else {}
        pj = {"id": job.get("id"), "sid": sid, "app_id": app_id, "name": name, "action": action,
              "winget_id": str(p.get("winget_id") or ""), "args": str(p.get("install_args") or "") if action == "install"
              else "", "key": key, "silent": bool(silent), "state": "waiting", "asked": time.monotonic(),
              "started": None, "result": None}
        with self.person_cv:
            self.person_job = pj
        log.info("%s of %s handed to the IO Store app of %s", action.capitalize(), name, sid)
        self._set_progress(app_id, ("Uninstalling" if silent else "Removing your old copy") if action == "remove_own"
                           else "Starting", now=True)
        self._tell_app()
        timeout = None
        with self.person_cv:
            while pj["state"] != "done":
                now = time.monotonic()
                if self._cev().is_set():
                    # Cancel: not started yet, it is simply not handed over; running, their IO Store app is told
                    # to stop winget (its next question, at most a few seconds) and gets a moment for it
                    if pj["state"] == "waiting":
                        break
                    pj.setdefault("stop", now)
                    if now - pj["stop"] > PERSON_STOP_SECONDS:
                        break
                if pj["state"] == "waiting" and now - pj["asked"] > PERSON_PICKUP_SECONDS:
                    timeout = "pickup"
                    break
                if pj["state"] == "running" and now - (pj["started"] or now) > PERSON_RUN_SECONDS:
                    timeout = "run"
                    break
                self.person_cv.wait(1)
            self.person_job = None
        self._tell_app()
        if self._cev().is_set():
            raise jobstop.JobCancelled()
        waited = int((pj["started"] or time.monotonic()) - pj["asked"])
        steps = [{"step": "Waiting for the IO Store app", "seconds": waited}]
        if timeout == "pickup" and action == "remove_own":
            return {"ok": False, "exit_code": None, "problem": "person_away", "steps": steps, "sid": sid,
                    "message": "it is in the person's own profile, so their IO Store app uninstalls it, as them, and it "
                               "did not start within 3 minutes. They need to be signed in, with the IO Store icon next "
                               "to the clock; then try again."}
        if timeout == "pickup":
            return {"ok": False, "exit_code": None, "problem": "person_away", "steps": steps, "sid": sid,
                    "message": ("it is in one person's own profile, so their IO Store app updates it, and it did not "
                                "start within 3 minutes. They need to be signed in, with the IO Store icon next to the "
                                "clock; then try again." if action == "upgrade" else
                                "it installs only for the person who asked, and their IO Store app did not start it "
                                "within 3 minutes. They need to be signed in, with the IO Store icon next to the "
                                "clock; then try again.")}
        if timeout == "run":
            return {"ok": False, "exit_code": -1, "problem": "timeout", "steps": steps, "sid": sid,
                    "message": "it did not finish within 60 minutes."}
        r = pj["result"] or {}
        code = r.get("exit_code") if isinstance(r.get("exit_code"), int) and not isinstance(r.get("exit_code"), bool) \
            else None
        steps += [x for x in (r.get("steps") or []) if isinstance(x, dict)][:6]
        if action == "remove_own":
            return {"ok": code == 0, "exit_code": code, "message": str(r.get("output") or "")[:400], "steps": steps,
                    "sid": sid, "needs_admin": code == 740}
        if r.get("no_winget"):
            return {"ok": False, "exit_code": None, "problem": "person_no_winget", "steps": steps, "sid": sid,
                    "output": str(r.get("output") or "")[-1500:],
                    "message": "winget (App Installer) is not available for the person who asked. Install App "
                               "Installer from the Microsoft Store for them, or set the app to Everyone on the laptop."}
        if code is None:
            return {"ok": False, "exit_code": None, "problem": "unknown", "steps": steps, "sid": sid,
                    "output": str(r.get("output") or "")[-1500:],
                    "message": "the IO Store app could not run winget: " + (str(r.get("output") or "")[:200] or "no reason")}
        problem = ""
        if action == "install":
            ok, message = install_answer(code, "user")
        elif action == "upgrade":
            ok, message, problem = upgrade_answer(code, "user")
        else:
            from .wingettext import WINGET_UNINSTALL_CODES
            ok, message = WINGET_UNINSTALL_CODES.get(code, (False, f"winget ended with code {code} ({hex_code(code)})."))
        out = {"ok": ok, "exit_code": code, "message": message, "output": str(r.get("output") or "")[-1800:],
               "steps": steps, "before": before, "sid": sid,
               "command": f"winget {action} --id {pj['winget_id']} --exact --source winget --scope user --silent "
                          "(as the person, by the IO Store app)"}
        if not ok and action == "install":
            out["problem"] = problem_of(code, "user")
        elif not ok and problem:
            out["problem"] = problem
        return out

    # ------------------------------------------------------------------ never Windows' admin window
    def _scope_note(self, wid: str) -> dict:
        """What the agent learned about a winget package: person_only (winget has no installer for everyone),
        needs_admin (its installer asked for admin rights even for one person). Kept SCOPE_NOTE_DAYS."""
        notes = self.state.get("pkg_scopes") if isinstance(self.state.get("pkg_scopes"), dict) else {}
        n = notes.get((wid or "").lower())
        if not isinstance(n, dict) or str(n.get("utc") or "") < _iso(_now() - timedelta(days=SCOPE_NOTE_DAYS)):
            return {}
        return n

    def _set_scope_note(self, wid: str, **kw) -> None:
        with self.agent.state_lock:
            notes = self.state.setdefault("pkg_scopes", {})
            notes[(wid or "").lower()] = dict(kw, utc=_iso())
            for k in list(notes)[:max(0, len(notes) - 500)]:
                notes.pop(k, None)
        self.agent._save_state()

    def for_person(self, job: dict, action: str) -> dict:
        """Install (an IO Store app set to "Only the person who asks") or update (action "upgrade": an app in the
        person's own profile) without Windows' admin window. When winget has an installer for everyone, the agent
        installs the app for everyone, as SYSTEM, and removes the person's own older copy (as them); only an app
        winget installs solely for one person is run by their IO Store app, as them. An installer that asks for admin
        rights there is remembered and not run for a person again (needs_admin)."""
        p = job.get("payload") or {}
        wid = str(p.get("winget_id") or "")
        note = self._scope_note(wid)
        if note.get("needs_admin"):
            return {"ok": False, "exit_code": None, "problem": "needs_admin", "message": NEEDS_ADMIN, "steps": []}
        if not note.get("person_only"):
            res = self._everyone_instead(job, action)
            if res is not None:
                return res
        res = self._as_person(job, action)
        if not res.get("ok") and (res.get("exit_code") in ELEVATION_CODES
                                  or NEEDS_ADMIN_RE.search(str(res.get("output") or ""))):
            log.warning("%s: its installer asked for admin rights for one person; not run for a person again", wid)
            self._set_scope_note(wid, person_only=True, needs_admin=True)
            res = dict(res, problem="needs_admin", message=NEEDS_ADMIN)
        return res

    def _everyone_instead(self, job: dict, action: str) -> dict | None:
        """Install the app for everyone, as SYSTEM (no admin window can appear), then remove the person's own older
        copy, as them. None when winget has no installer for everyone (the person's IO Store app does it then)."""
        p = job.get("payload") or {}
        wid = str(p.get("winget_id") or "")
        fn = getattr(self.x, "install_winget", None)
        if not callable(fn) or not ID_RE.fullmatch(wid):
            return None
        key = self.progress_key(job)
        sid = str(p.get("user_sid") or "").lower() or self._signed_in_sid()
        old = self.job_entries(job) if (action == "upgrade" or isinstance(p.get("update"), dict)) else []
        own = self.apps_of(sid) if sid else {}
        before = {k: str((own.get(k) or {}).get("version") or "") for k in old}
        names = {k: str((own.get(k) or {}).get("name") or "") for k in old}
        listed = self._apps_now() if old else {}          # Windows' list for everyone before (to confirm the install)
        started = time.monotonic()
        self._set_progress(key, "Getting ready", now=True)
        res = self._call(fn, wid, str(p.get("install_args") or "") if action == "install" else "",
                         on_progress=lambda text: self._set_progress(key, "Installing for everyone"
                                                                     if text == "Installing" else text), as_system=True)
        if not res.get("ok") and res.get("problem") == "no_installer_everyone":
            log.info("%s: winget installs it only for one person; their IO Store app does it", wid)
            self._set_scope_note(wid, person_only=True)
            return None
        res = dict(res, scope="machine", sid=sid)
        res.setdefault("steps", [{"step": "Installing for everyone", "seconds": int(time.monotonic() - started)}])
        if not res.get("ok"):
            return res
        if old and res.get("exit_code") in ALREADY_CODES and not self._for_everyone_now(listed, self._apps_now(),
                                                                                       names, before):
            # winget installed nothing now and Windows lists no newer copy for everyone: the person's own copy is
            # never removed then (they would have no copy at all)
            log.warning("%s: winget said it is already installed (%s), but Windows lists no newer copy for "
                        "everyone; the person's own copy is kept", wid, hex_code(res["exit_code"]))
            return dict(res, ok=False, problem="not_for_everyone", message=NOT_FOR_EVERYONE)
        res["moved"] = True                           # installed for everyone now
        res["message"] = ("updated for everyone on this laptop (no admin rights needed)" if old else
                          "installed for everyone on this laptop (no admin rights needed)")
        self.agent.next["apps"] = 0.0
        now = self._person_apps_now(sid) if sid else {}
        left = [k for k in old if ":pkg:" not in k and k in now
                and same_version(str(now[k].get("version") or ""), before.get(k, ""))]
        for k in left:                                # the person's own copy still has the old version: removed
            t = time.monotonic()
            gone = self._as_person(dict(job, payload=dict(p, user_sid=sid)), "remove_own", key=k)
            res["steps"] = list(res.get("steps") or []) + [{"step": "Removing your own older copy",
                                                             "seconds": int(time.monotonic() - t)}]
            if not gone.get("ok"):
                res["own_copy_left"] = True
                log.info("%s: the person's own older copy was not removed: %s", wid, gone.get("message"))
        return res

    @staticmethod
    def _for_everyone_now(before: dict, after: dict, names: dict, versions: dict) -> bool:
        """Whether Windows lists the app for everyone now, at another version than the person's own copy: an entry
        added or changed since the install began, or one already there with the same name (without its version)
        as the person's copy. before/after: Windows' list for everyone (_apps_now); names/versions: the person's
        own entries."""
        for k, a in after.items():
            b = before.get(k)
            if b is None or str(b.get("version") or "") != str(a.get("version") or ""):
                return True
        for k, name in names.items():
            base = _name_base(name)
            for a in after.values():
                if base and _name_base(str(a.get("name") or "")) == base \
                        and not same_version(str(a.get("version") or ""), versions.get(k, "")):
                    return True
        return False

    # the IO Store app of the person asks for the job, says it started, what it shows, and how it ended (appapi.py)
    def person_job_for(self, sid: str) -> dict | None:
        pj = self.person_job
        if pj and pj["state"] == "waiting" and pj["sid"] == (sid or "").lower():
            return {k: pj.get(k) for k in ("id", "action", "winget_id", "args", "name", "app_id", "key", "silent")}
        return None

    def person_job_stopping(self, job_id, sid: str) -> bool:
        """Cancel was pressed for the install this person's IO Store app runs: it ends winget now."""
        pj = self.person_job
        return bool(pj and pj["id"] == job_id and pj["sid"] == (sid or "").lower() and pj.get("stop"))

    def person_job_update(self, job_id, sid: str, state: str, data: dict | None = None) -> bool:
        with self.person_cv:
            pj = self.person_job
            if not pj or pj["id"] != job_id or pj["sid"] != (sid or "").lower():
                return False
            if state == "running" and pj["state"] == "waiting":
                pj["state"], pj["started"] = "running", time.monotonic()
            elif state == "progress" and pj["state"] == "running":
                self._set_progress(pj["app_id"], str((data or {}).get("text") or "")[:80])
                return True
            elif state == "done" and pj["state"] in ("waiting", "running"):
                if pj["started"] is None:
                    pj["started"] = time.monotonic()
                pj["state"], pj["result"] = "done", dict(data or {})
            else:
                return False
            self.person_cv.notify_all()
        return True

    # ------------------------------------------------------------------ updates: which IO Store apps have a newer version
    def update_hours(self) -> float:
        u = self.policy.get("updates") if isinstance(self.policy.get("updates"), dict) else {}
        h = u.get("check_hours")
        return float(h) if isinstance(h, (int, float)) and not isinstance(h, bool) and 1 <= h <= 168 else UPDATE_HOURS

    def updates_found(self) -> dict:
        f = self.state.get("updates_found")
        return f if isinstance(f, dict) else {}

    def update_for(self, app_id, sid: str | None = None) -> dict | None:
        """What the last update check found for this app: the person's own copy (sid) first, else the copy for
        everyone. {"installed", "available"} or None."""
        rows = [r for r in self.updates_found().get("rows") or [] if isinstance(r, dict) and r.get("app_id") == app_id]
        mine = [r for r in rows if sid and r.get("sid") == sid.lower()]
        every = [r for r in rows if not r.get("sid")]
        return (mine or every or [None])[0]

    def it_asked_updates(self) -> None:
        """IT pressed "Check all laptops now" in the panel (it comes with the policy): check now, once."""
        u = self.policy.get("updates") if isinstance(self.policy.get("updates"), dict) else {}
        it = u.get("check_after_utc")
        if not isinstance(it, str) or not it or it == self.upd["it"]:
            return
        last = str(self.updates_found().get("utc") or "")
        if (last and last >= it) or self.check_updates("IT asked for it"):
            self.upd["it"] = it

    def check_updates(self, why: str, min_gap: float | None = None) -> bool:
        """Start the update check in the background. Not while a job runs or before the installed apps were read
        (then a little later). min_gap: the person asked; not again within that many seconds. True when it started."""
        fn = getattr(self.x, "check_updates", None)
        mono = time.monotonic()
        if not callable(fn) or self.upd["running"]:
            return False
        if min_gap is not None and mono - self.upd["asked"] < min_gap:
            return False
        if self.current is not None or self.machine is None:
            self.upd["next"] = min(self.upd["next"], mono + UPDATE_RETRY_SECONDS)
            return False
        if min_gap is not None:
            self.upd["asked"] = mono
        self.upd.update(running=True, next=mono + self.update_hours() * 3600)
        threading.Thread(target=self._update_check, args=(why,), name="update-check", daemon=True).start()
        return True

    def update_targets(self) -> tuple[list[dict], list[str], list[str]]:
        """The IO Store apps installed here: [{"app", "machine": version or None (installed for everyone),
        "persons": {sid: version} (only in a person's own profile: apps that install only for the person)}], the
        winget IDs to ask winget list about, and the ones to ask winget show about."""
        targets, list_ids, show_ids = [], [], []
        machine = self.machine or {}
        for a in self.catalog():
            e = self.entries(a) or {}
            mkeys = e.get("machine") or []
            persons = {}
            if a.get("person"):
                for sid in (getattr(self, "user_apps", None) or {}):
                    ukeys = (self.entries(a, sid) or {}).get("user") or []
                    if ukeys:
                        own = self.apps_of(sid)
                        persons[sid] = next((str(own[k].get("version") or "") for k in ukeys
                                             if k in own and own[k].get("version")), "")
            if not mkeys and not persons:
                continue
            mver = next((str(machine[k].get("version") or "") for k in mkeys if k in machine and machine[k].get("version")), "")
            targets.append({"app": a, "machine": mver if mkeys else None, "persons": persons})
            wid = a.get("winget_id") or ""
            if a.get("source") != "file" and wid:
                if mkeys:
                    list_ids.append(wid)
                if persons:
                    show_ids.append(wid)
        return targets, sorted(set(list_ids)), sorted(set(show_ids))

    @staticmethod
    def update_rows(targets: list[dict], res: dict) -> list[dict]:
        """The apps with a newer version: [{"app_id", "sid" ('' = for everyone), "installed", "available"}]. A winget
        app: what winget said. An app from an installer file: the version IT put in the IO Store, when newer."""
        found = {str(k).lower(): v for k, v in (res.get("found") or {}).items() if isinstance(v, dict)}
        newest = {str(k).lower(): str(v) for k, v in (res.get("newest") or {}).items() if v}
        rows = []
        for t in targets:
            a = t["app"]
            wid = (a.get("winget_id") or "").lower()
            filed = a.get("source") == "file" or not wid
            if t["machine"] is not None:
                seen = t["machine"]                     # the version Windows lists now (to tell when it changes)
                inst, avail = t["machine"], ""
                if filed:
                    avail = a.get("version") if version_newer(a.get("version") or "", inst) else ""
                elif wid in found:
                    inst, avail = found[wid].get("installed") or inst, str(found[wid].get("available") or "")
                elif wid in newest and version_newer(newest[wid], inst):
                    avail = newest[wid]
                if avail:
                    rows.append({"app_id": a["id"], "sid": "", "installed": inst[:60], "available": avail[:60],
                                 "seen": seen[:60]})
            for sid, inst in (t.get("persons") or {}).items():
                avail = (a.get("version") if version_newer(a.get("version") or "", inst) else "") if filed else \
                    (newest[wid] if wid in newest and version_newer(newest[wid], inst) else "")
                if avail:
                    rows.append({"app_id": a["id"], "sid": sid.lower(), "installed": inst[:60], "available": avail[:60],
                                 "seen": inst[:60]})
        return rows

    def _update_check(self, why: str) -> None:
        t0 = time.monotonic()
        others = None
        try:
            targets, list_ids, show_ids = self.update_targets()
            # winget list --upgrade-available is read whole: the IO Store apps, and every other app (res["all"])
            res = self._call(self.x.check_updates, list_ids, show_ids, everything=True)
            ok = bool(res.get("ok"))
            rows = self._not_again(self.update_rows(targets, res)) if ok else []
            if ok and isinstance(res.get("all"), list):
                others = self._others_from(res["all"], "")
            message = str(res.get("message") or "")[:300]
        except Exception as exc:  # noqa: BLE001 - a failed check is reported, the agent goes on
            log.exception("The update check failed")
            ok, rows, message = False, [], f"The update check failed: {exc}"[:300]
        try:
            self._update_done(why, t0, ok, rows, message, others)
        finally:
            self.upd["running"] = False          # only now: the report is ready (the page shows "checking" until then)

    def _update_done(self, why: str, t0: float, ok: bool, rows: list, message: str, others) -> None:
        now = _iso()
        old = self.updates_found()
        old_others = self.others_found()
        self._set("updates_found", {"utc": now, "ok": ok, "message": message,
                                    "rows": rows if ok else [r for r in old.get("rows") or [] if isinstance(r, dict)]})
        if others is not None:
            self._set("others_found", {"utc": now, "rows": others})
            self._icons_later(others)
        self.upd["report"] = self._report(int(time.monotonic() - t0))
        self.agent.next["heartbeat"] = 0.0          # the server hears it now
        app = getattr(self.agent, "app", None)
        if app is not None and (rows != (old.get("rows") or []) or not old or self.others_found() != old_others):
            app.bump(store=True)                    # the IO Store app's Updates page shows it at once
        if app is not None:
            app.bump()                              # each person's IO Store app reads their own apps now (status)
        if ok:
            log.info("Update check (%s): %d IO Store app(s) and %d other app(s) with a newer version, in %s s", why,
                     len(rows), len(others or []), int(time.monotonic() - t0))
        else:
            log.warning("Update check (%s) did not work: %s", why, message)

    # ------------------------------------------------------------------ updates of the apps that are not in the IO Store
    def others_found(self) -> dict:
        f = self.state.get("others_found")
        return f if isinstance(f, dict) else {}

    def person_others(self) -> dict:
        """Each person's own apps with a newer version, as their IO Store app found them: sid -> {"utc", "token",
        "ok", "message", "rows"}."""
        f = self.state.get("person_others")
        return f if isinstance(f, dict) else {}

    def _store_covers(self, sid: str) -> set[str]:
        """The winget IDs the IO Store's own update check looks after, so they are not listed again as other apps:
        IO Store apps found installed here (for everyone; for a person, the apps that install only into their
        profile, found there), and the IO Store apps IT holds or that update themselves (IT said to leave them).
        An IO Store app installed another way that the IO Store does not find (for example Git installed only in a
        person's own profile) stays an other app, so its update is not lost."""
        out: set[str] = set()
        for a in self.catalog():
            wid = str(a.get("winget_id") or "").lower()
            if not wid or a.get("source") == "file":
                continue
            if a.get("updates") in ("hold", "self"):
                out.add(wid)
                continue
            e = self.entries(a, sid or None) or {}
            if (not sid and e.get("machine")) or (sid and a.get("person") and e.get("user")):
                out.add(wid)
        return out

    def _others_from(self, rows: list, sid: str) -> list[dict]:
        """winget's rows of other apps with a newer version, without the IO Store apps the IO Store looks after
        (_store_covers), Windows' own parts (as hidden on the Installed page), and the apps IT protects (IT updates
        them its own way). [{"id", "name", "installed", "available", "sid"}]"""
        store_ids = self._store_covers(sid)
        listed = (self.machine or {}) if not sid else (self.apps_of(sid) or {})
        pubs = {str(a.get("name") or "").lower(): str(a.get("publisher") or "") for a in listed.values()}
        done = self._same_after_update()
        cut = _now() - timedelta(days=SAME_AFTER_UPDATE_DAYS)
        out, seen = [], set()
        for r in rows:
            if not isinstance(r, dict):
                continue
            wid = str(r.get("id") or "")
            if not ID_RE.fullmatch(wid) or wid.lower() in store_ids or wid.lower() in seen:
                continue
            name = self._whole_name(str(r.get("name") or "")) if not sid else str(r.get("name") or "").rstrip("\u2026")
            name = name.strip() or wid
            if HIDDEN_APPS.search(name) or self.protected(name, pubs.get(name.lower(), "")):
                continue
            avail = str(r.get("available") or "")[:60]
            d = done.get(f"{wid.lower()}|{(sid or '').lower()}")
            if isinstance(d, dict) and d.get("to") == avail and (_parse(d.get("utc")) or cut) > cut:
                # updated to this version before, and Windows still lists the old one (the app numbers its versions
                # another way than winget): offering it again would never end
                log.debug("%s: already updated to %s, Windows still lists %s", name, avail, r.get("installed"))
                continue
            seen.add(wid.lower())
            inst = str(r.get("installed") or "")[:60]
            key, entry = self._entry_for(str(r.get("name") or ""), inst, sid)
            if key and entry.get("name"):
                name = str(entry["name"])                # the whole name, as Windows lists it
            out.append({"id": wid, "name": name[:120], "installed": inst, "available": avail, "sid": sid, "key": key,
                        "seen": str(entry.get("version") or "")[:60]})
        return out[:OTHERS_MAX]

    def _entry_for(self, name: str, version: str, sid: str) -> tuple[str, dict]:
        """The installed-apps entry winget means by a row (for its icon and whole name): in the person's own apps
        first, then in everyone's (an app for everyone that winget also lists for the person), else in a person's
        own apps (a row of the list for everyone, read by an account that sees its own profile too)."""
        places = [self.apps_of(sid), self.machine or {}] if sid else \
            [self.machine or {}] + [dict(a) for a in (getattr(self, "user_apps", None) or {}).values()]
        for apps in places:
            key = entry_key(apps, name, version)
            if key:
                return key, apps[key]
        return "", {}

    def _not_again(self, rows: list[dict]) -> list[dict]:
        """The rows of an update check without an update already done here: the same version offered again while
        Windows lists another version than before the update (the app numbers its versions another way than
        winget; offering it again would never end). When Windows still lists the version from before, the update
        did not take, and it is offered again."""
        done = self._same_after_update()
        cut = _now() - timedelta(days=SAME_AFTER_UPDATE_DAYS)
        out = []
        for r in rows:
            d = done.get(f"app:{r.get('app_id')}|{str(r.get('sid') or '').lower()}")
            if isinstance(d, dict) and d.get("to") == r.get("available") and (_parse(d.get("utc")) or cut) > cut \
                    and (not d.get("from") or d.get("from") != r.get("seen")):
                log.info("App %s: already updated to %s here, Windows now lists %s", r.get("app_id"), r.get("available"),
                         r.get("seen") or "?")
                continue
            out.append(r)
        return out

    def _same_after_update(self) -> dict:
        """Other apps updated here: "<winget id>|<sid>" -> {"from", "to", "utc", "name"}."""
        d = self.state.get("others_done")
        return d if isinstance(d, dict) else {}

    def _note_updated(self, winget_id: str, sid: str, old: str, new: str, name: str) -> None:
        if not new:
            return
        cut = _now() - timedelta(days=SAME_AFTER_UPDATE_DAYS)
        with self.agent.state_lock:
            d = self.state.setdefault("others_done", {})
            d[f"{winget_id.lower()}|{(sid or '').lower()}"] = {"from": old[:60], "to": new[:60], "utc": _iso(),
                                                              "name": name[:120]}
            for k in [k for k, v in d.items() if not isinstance(v, dict) or (_parse(v.get("utc")) or cut) <= cut]:
                d.pop(k, None)
            for k in list(d)[:max(0, len(d) - 500)]:
                d.pop(k, None)
        self.agent._save_state()

    # the icons of the apps on this laptop, for the panel (iconbank.py on the server): read from Windows and sent
    # once, only for the app names the server has no icon for yet
    def icon_candidates(self) -> dict:
        """{name in lower case: (name, installed-apps key)} of every app here: for everyone, in each signed-in
        person's profile, and the other apps with a newer version."""
        out: dict = {}
        store = {str(a.get("key") or ""): a for a in (self.state.get("store_apps") or []) if isinstance(a, dict)}
        for apps in [self.machine or {}] + [self.apps_of(sid) for sid in (getattr(self, "user_apps", None) or {})] + \
                [store, getattr(self, "provisioned", None) or {}]:
            for k, a in sorted(apps.items()):
                n = " ".join(str(a.get("name") or "").split())
                if n and not HIDDEN_APPS.search(n) and a.get("listed") is not False:
                    out.setdefault(n.lower(), (n, k))
        for r in self.other_rows():
            if r.get("key") and r.get("name"):
                out.setdefault(str(r["name"]).lower(), (str(r["name"]), r["key"]))
        return out

    def send_icons(self, rows=None) -> int:
        """Ask the server which app names it has no icon for, and send those (64 x 64 PNG, as Windows shows them).
        A name is asked about once per laptop (again when its installed-apps entry changes). Returns how many were
        sent."""
        client = self.agent.client
        if client is None or self.icon_run["running"]:
            return 0
        self.icon_run["running"] = True
        try:
            cands = self.icon_candidates()
            with self.agent.state_lock:
                if self.state.get("icons_rule") != ICONS_RULE:     # icons are found in more places now: ask again
                    self.state["icons_known"], self.state["icons_none"] = {}, {}
                    self.state["icon_where"] = {}
                    w = self.state.get("web_logos")              # websites that gave nothing: asked again too
                    if isinstance(w, dict):
                        self.state["web_logos"] = {k: v for k, v in w.items() if isinstance(v, dict) and not v.get("none")}
                    self.state["icons_rule"] = ICONS_RULE
            try:
                self.web_logos_round(cands)
            except Exception:  # noqa: BLE001 - the icons from Windows still go
                log.warning("Pictures from the apps' websites were not looked for now", exc_info=True)
            try:
                self.bank_logos_round(cands)
            except Exception:  # noqa: BLE001 - the icons from Windows still go
                log.warning("Pictures from the server were not asked for now", exc_info=True)
            with self.agent.state_lock:
                known = dict(self.state.get("icons_known") or {})
                none = dict(self.state.get("icons_none") or {})
            cut = _iso(_now() - timedelta(days=ICONS_NONE_DAYS))
            ask = [(n, k) for nk, (n, k) in cands.items() if known.get(nk) != k and str(none.get(nk) or "") < cut]
            ask = ask[:ICONS_ASK_MAX]
            if not ask:
                return 0
            try:
                want = {str(x).lower() for x in (client.post("/api/agent/icons", {"ask": [n for n, _k in ask]})
                                                 .get("want") or []) if isinstance(x, str)}
            except ServerError as exc:
                log.info("App icons not sent now: %s", exc.message)
                return 0
            batch, sent, missing = [], 0, []
            todo = [(n, k) for n, k in ask if n.lower() in want]
            for i, (n, k) in enumerate(todo):
                png = None
                try:
                    png = self._other_icon(k) or self._web_png(k)
                except Exception:  # noqa: BLE001 - an icon is never worth an error
                    log.debug("No icon for %s", k, exc_info=True)
                if png and len(png) <= ICON_BYTES_MAX:
                    batch.append({"name": n, "png": base64.b64encode(png).decode("ascii")})
                else:
                    missing.append(n.lower())
                if batch and (len(batch) >= ICONS_PER_REQUEST or i == len(todo) - 1):
                    try:
                        client.post("/api/agent/icons", {"icons": batch})
                        sent += len(batch)
                    except ServerError as exc:
                        log.info("App icons not sent now: %s", exc.message)
                        return sent                           # asked again next time
                    batch = []
            with self.agent.state_lock:
                keep = self.state.setdefault("icons_known", {})
                keep.update({n.lower(): k for n, k in ask if n.lower() not in missing})
                for k in list(keep)[:max(0, len(keep) - ICONS_KNOWN_MAX)]:
                    keep.pop(k, None)
                nothing = self.state.setdefault("icons_none", {})     # no icon found: looked for again in a few days
                nothing.update({n: _iso() for n in missing})
                for k in list(nothing)[:max(0, len(nothing) - ICONS_KNOWN_MAX)]:
                    nothing.pop(k, None)
            self.agent._save_state()
            if sent:
                log.info("Sent the server %d app icon(s) it did not have", sent)
            return sent
        finally:
            self.icon_run["running"] = False
            self.icon_run["next"] = time.monotonic() + ICONS_EVERY_SECONDS

    # ------------------------------------------------------------------ an app with no icon in Windows: the picture its
    # website gives (the website its entry in Windows names), kept here for the IO Store app and sent to the server
    def _web_dir(self):
        from pathlib import Path
        d = Path(self.agent.files.dir) / "web-logos"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _web_logos(self) -> dict:
        w = self.state.get("web_logos")
        return w if isinstance(w, dict) else {}

    def _app_urls(self, key: str) -> list[str]:
        """The websites an app's entry in Windows names (its publisher's page, its updates, its help)."""
        fn = getattr(self.x, "app_urls", None)
        if callable(fn):
            return fn(key)
        if not re.match(r"^(m64|m32|u):", key or ""):
            return []                                 # an app package has its own logo
        try:
            values, _sid = _appicons()._entry(key, None)
        except Exception:  # noqa: BLE001 - its entry could not be read: no website from there
            log.debug("The entry of %s was not read", key, exc_info=True)
            return []
        out = []
        for name in URL_VALUES:
            v = str(values.get(name) or "").strip()
            if v.lower().startswith(("http://", "https://")) and v not in out and len(v) <= 500:
                out.append(v)
        return out

    def _to_png(self, data: bytes, mime: str) -> bytes | None:
        """A website's picture as the 64 x 64 PNG the pages and the server use (PNG and ICO; others: None)."""
        ai = _appicons()
        if mime == "image/png":
            return ai.logo_png(data)
        if mime in ("image/x-icon", "image/vnd.microsoft.icon"):
            tmp = self._web_dir() / f"read-{threading.get_ident()}.ico"
            try:
                tmp.write_bytes(data)
                return ai.extract_png(str(tmp), 0, 64)
            except Exception:  # noqa: BLE001 - not a picture Windows can read
                return None
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return None

    def _winget_id_of(self, key: str) -> str:
        """The winget package ID of an app here, when winget lists it with a newer version (the Updates page)."""
        for r in self.other_rows():
            if r.get("key") == key and ID_RE.fullmatch(str(r.get("id") or "")):
                return str(r["id"])
        return ""

    def _winget_sites(self, winget_id: str) -> list[str]:
        """The websites winget names for a package (kept WINGET_SITES_DAYS: winget show takes a few seconds)."""
        with self.agent.state_lock:
            kept = (self.state.get("winget_sites") or {}).get(winget_id.lower())
        cut = _iso(_now() - timedelta(days=WINGET_SITES_DAYS))
        if isinstance(kept, dict) and str(kept.get("utc") or "") > cut:
            return [u for u in kept.get("urls") or [] if isinstance(u, str)]
        fn = getattr(self.x, "winget_sites", None)
        try:
            urls = [u for u in (fn(winget_id) if callable(fn) else []) or [] if isinstance(u, str)][:3]
        except Exception:  # noqa: BLE001 - winget did not answer: no website from it now
            log.debug("winget show %s for its website did not work", winget_id, exc_info=True)
            return []
        with self.agent.state_lock:
            w = self.state.setdefault("winget_sites", {})
            w[winget_id.lower()] = {"utc": _iso(), "urls": urls}
            for k in list(w)[:max(0, len(w) - 500)]:
                w.pop(k, None)
        return urls

    def web_logo_fetch(self, key: str, name: str) -> dict:
        """Ask the app's website for its picture now (the website its entry in Windows names, else the one winget
        names for it), keep it, and say how it went (the reason is in the log too)."""
        urls, via = self._app_urls(key), "its entry in Windows"
        wid = ""
        if not urls:
            wid = self._winget_id_of(key)
            if wid:
                urls, via = self._winget_sites(wid), f"winget ({wid})"
        rec: dict = {"utc": _iso(), "name": name[:120]}
        logo = None
        if urls:
            fn = getattr(self.x, "website_logo", None) or logos.from_website
            try:
                logo = fn(urls)
            except Exception:  # noqa: BLE001 - the website did not answer as expected
                log.debug("No picture from %s", urls, exc_info=True)
        data = logo.get("data") if isinstance(logo, dict) else None
        mime = str(logo.get("mime") or "") if isinstance(logo, dict) else ""
        if data and mime == "image/svg+xml" and re.search(rb"<script|javascript:|onload\s*=", data, re.IGNORECASE):
            data = None
        png = self._to_png(data, mime) if data else None
        h = hashlib.sha1(key.lower().encode("utf-8")).hexdigest()[:20]
        if png:
            rec.update(file=f"{h}.png", mime="image/png", png=True)
            (self._web_dir() / rec["file"]).write_bytes(png)
        elif data and mime in WEB_KINDS and len(data) <= WEB_LOGO_BYTES:
            rec.update(file=f"{h}.{WEB_KINDS[mime]}", mime=mime, png=False)
            (self._web_dir() / rec["file"]).write_bytes(data)
        elif urls:
            rec["none"] = f"its website ({urls[0][:120]}, named by {via}) gives no picture"
        elif wid:
            rec["none"] = f"no website in its entry in Windows, and winget names none for {wid}"
        else:
            rec["none"] = "no website in its entry in Windows, and winget does not list it"
        if not rec.get("none"):
            rec["from"] = str(logo.get("from") or "")[:200]
            rec["via"] = via
            log.info("Picture of %s from its website %s (named by %s)", name, rec["from"] or "?", via)
        else:
            log.info("No picture for %s: no icon in Windows, %s", name, rec["none"])
        with self.agent.state_lock:
            w = self.state.setdefault("web_logos", {})
            w[key] = rec
            if rec.get("png"):                        # the server can have this picture too: ask it again now
                (self.state.get("icons_none") or {}).pop(name.lower(), None)
            for k in list(w)[:max(0, len(w) - ICONS_KNOWN_MAX)]:
                w.pop(k, None)
        self.agent._save_state()
        return rec

    def web_logos_round(self, cands: dict) -> int:
        """Find which apps here have no icon in Windows (each once), and ask their websites for a picture (a few
        each round; again after some days). Returns how many websites were asked."""
        with self.agent.state_lock:
            where = dict(self.state.get("icon_where") or {})
        looked = 0
        for _n, k in cands.values():
            if k in where or looked >= WINDOWS_LOOKS_PER_RUN:
                continue
            try:
                where[k] = bool(self._other_icon(k))
            except Exception:  # noqa: BLE001 - counted as no icon in Windows
                where[k] = False
            looked += 1
        here = {c[1] for c in cands.values()}
        with self.agent.state_lock:
            self.state["icon_where"] = {k: v for k, v in where.items() if k in here}
        recs = self._web_logos()
        logo_cut, none_cut = _iso(_now() - timedelta(days=WEB_LOGO_DAYS)), _iso(_now() - timedelta(days=WEB_NONE_DAYS))
        asked = 0
        for n, k in sorted(cands.values()):
            if where.get(k) is not False or asked >= WEB_LOGOS_PER_RUN:
                continue
            r = recs.get(k) if isinstance(recs.get(k), dict) else None
            if r and str(r.get("utc") or "") > (none_cut if r.get("none") else logo_cut):
                continue
            self.web_logo_fetch(k, n)
            asked += 1
        return asked

    def _bank_logos(self) -> dict:
        b = self.state.get("bank_logos")
        return b if isinstance(b, dict) else {}

    def bank_logos_round(self, cands: dict) -> int:
        """The apps here with no icon in Windows: ask the server which of them it has a picture for (one IT set in
        the panel, or one another laptop sent), and fetch those, so the IO Store app shows them like the panel.
        Asked again after BANK_ASK_HOURS. Returns how many pictures were fetched."""
        client = self.agent.client
        if client is None:
            return 0
        with self.agent.state_lock:
            where = dict(self.state.get("icon_where") or {})
        bank = self._bank_logos()
        cut = _iso(_now() - timedelta(hours=BANK_ASK_HOURS))
        ask = []
        for n, k in sorted(cands.values()):
            old = bank.get(k) if isinstance(bank.get(k), dict) else {}
            if where.get(k) is False and str(old.get("utc") or "") < cut:
                ask.append((n, k))
        ask = ask[:ICONS_ASK_MAX]
        if not ask:
            return 0
        try:
            have = client.post("/api/agent/icons", {"have": [n for n, _k in ask]}).get("have") or {}
        except ServerError as exc:
            log.info("Pictures from the server not asked for now: %s", exc.message)
            return 0
        have = {str(n).lower(): str(v).lower() for n, v in have.items() if isinstance(v, str)} \
            if isinstance(have, dict) else {}
        got = 0
        recs: dict = {}
        for n, k in ask:
            sha = have.get(n.lower(), "")
            old = bank.get(k) if isinstance(bank.get(k), dict) else {}
            rec: dict = {"utc": _iso(), "name": n[:120]}
            if re.fullmatch(r"[0-9a-f]{64}", sha):
                if old.get("sha") == sha and old.get("file") and (self._web_dir() / str(old["file"])).is_file():
                    rec.update({x: old[x] for x in ("sha", "file", "mime") if x in old})
                elif got < BANK_GETS_PER_RUN:
                    pic = self._bank_fetch(sha)
                    if pic:
                        rec.update(pic, sha=sha)
                        got += 1
                        log.info("Picture of %s from the IO Store server (set by IT, or sent by another laptop)", n)
            recs[k] = rec
        with self.agent.state_lock:
            b = self.state.setdefault("bank_logos", {})
            for k, rec in recs.items():
                old = b.get(k) if isinstance(b.get(k), dict) else {}
                if old.get("file") and old.get("file") != rec.get("file"):
                    try:
                        (self._web_dir() / str(old["file"])).unlink()
                    except OSError:
                        pass
                b[k] = rec
            for k in list(b)[:max(0, len(b) - ICONS_KNOWN_MAX)]:
                b.pop(k, None)
        self.agent._save_state()
        if got:
            app = getattr(self.agent, "app", None)
            if app is not None and hasattr(app, "bump"):
                app.bump(store=True)          # the IO Store app shows them now
        return got

    def _bank_fetch(self, sha: str) -> dict | None:
        """One picture from the server, kept in web-logos: {"file", "mime"} (a 64 x 64 PNG when it can be one)."""
        dest = self._web_dir() / f"bank-{sha[:24]}.part-in"
        try:
            self.agent.client.download("/api/agent/icon", {"sha256": sha}, dest, sha, BANK_BYTES)
            data = dest.read_bytes()
        except (ServerError, OSError) as exc:
            log.info("A picture from the server was not fetched: %s", getattr(exc, "message", exc))
            return None
        finally:
            try:
                dest.unlink()
            except OSError:
                pass
        mime = "image/png" if data[:8] == b"\x89PNG\r\n\x1a\n" else "image/jpeg" if data[:3] == b"\xff\xd8\xff" \
            else "image/x-icon" if data[:4] == b"\x00\x00\x01\x00" else \
            "image/webp" if data[:4] == b"RIFF" and data[8:12] == b"WEBP" else ""
        png = None
        try:
            png = self._to_png(data, mime) if mime in ("image/png", "image/x-icon") else None
        except Exception:  # noqa: BLE001 - kept as it is
            png = None
        if png:
            data, mime = png, "image/png"
        if mime not in WEB_KINDS:
            return None
        name = f"bank-{sha[:24]}.{WEB_KINDS[mime]}"
        (self._web_dir() / name).write_bytes(data)
        return {"file": name, "mime": mime}

    def _web_png(self, key: str) -> bytes | None:
        r = self._web_logos().get(key)
        if not isinstance(r, dict) or not r.get("png") or not r.get("file"):
            return None
        try:
            return (self._web_dir() / str(r["file"])).read_bytes()
        except OSError:
            return None

    def web_logo(self, key: str) -> dict:
        """For the IO Store app: the picture of an app with no icon in Windows: the server's (set by IT in the
        panel, or sent by another laptop), else its website's. {"mime", "b64", "from"}, or {"pending": True} while
        they have not been asked yet (the agent asks now), or {} (none)."""
        b = self._bank_logos().get(key)
        r = self._web_logos().get(key)
        if not isinstance(b, dict) and not isinstance(r, dict) and (self.state.get("icon_where") or {}).get(key) is None:
            # the rounds look at one entry per app name: the same app listed twice (for everyone and in a person's
            # profile, or 32 and 64 bit) is answered from the entry they looked at
            name = self._name_of_key(key)
            alias = (self.icon_candidates().get(name.lower()) or (None, None))[1] if name else None
            if name and not alias:
                return {}                             # an app the rounds leave out (a part of Windows): none
            if alias and alias != key:
                key = alias
                b = self._bank_logos().get(key)
                r = self._web_logos().get(key)
        for rec, said in ((b, "the IO Store server"), (r, None)):
            if isinstance(rec, dict) and rec.get("file") and rec.get("mime") in WEB_KINDS:
                try:
                    data = (self._web_dir() / str(rec["file"])).read_bytes()
                except OSError:
                    data = b""
                if data:
                    return {"mime": rec["mime"], "b64": base64.b64encode(data).decode("ascii"),
                            "from": said or rec.get("from", "")}
        if isinstance(r, dict) and isinstance(b, dict):
            return {"none": str(r["none"])} if r.get("none") else {}     # why it has none (the self-test shows it)
        if (self.state.get("icon_where") or {}).get(key) is True:
            return {}                                 # it has an icon in Windows
        self._icons_later()
        return {"pending": True}

    def _name_of_key(self, key: str) -> str:
        """The name Windows lists for an app here (any of its lists), '' when it is not on this laptop."""
        store = {str(a.get("key") or ""): a for a in (self.state.get("store_apps") or []) if isinstance(a, dict)}
        for apps in [self.machine or {}] + [self.apps_of(sid) for sid in (getattr(self, "user_apps", None) or {})] + \
                [store, getattr(self, "provisioned", None) or {}]:
            a = apps.get(key) if isinstance(apps, dict) else None
            if isinstance(a, dict) and a.get("name"):
                return " ".join(str(a["name"]).split())
        for r in self.other_rows():
            if r.get("key") == key and r.get("name"):
                return " ".join(str(r["name"]).split())
        return ""

    def _other_icon(self, key: str) -> bytes | None:
        """The icon of an app here, 64 x 64 (appicons.py: every place Windows keeps one is tried)."""
        fn = getattr(self.x, "other_icon", None)
        if callable(fn):
            return fn(key)
        return _appicons().png_for(key, None, 64)[0]

    def _icons_later(self, rows: list[dict] | None = None) -> None:
        if not self.icon_run["running"] and self.agent.client is not None:
            threading.Thread(target=self.send_icons, name="app-icons", daemon=True).start()

    def other_rows(self) -> list[dict]:
        """Every other app with a newer version here: for everyone (sid '') and in each person's own profile."""
        machine = [dict(r, sid="") for r in self.others_found().get("rows") or [] if isinstance(r, dict)]
        cut = _now() - timedelta(days=PERSON_OTHERS_DAYS)
        mine: list[dict] = []
        for sid, rec in self.person_others().items():
            when = _parse(rec.get("utc")) if isinstance(rec, dict) else None
            if when and when > cut:
                mine += [dict(r, sid=sid) for r in rec.get("rows") or [] if isinstance(r, dict)]
        # the same app with the same version in both lists is one install, seen twice (winget run by an account that
        # also sees its own profile): it is the person's own
        theirs = {(str(r.get("id") or "").lower(), str(r.get("installed") or "")) for r in mine}
        machine = [r for r in machine if (str(r.get("id") or "").lower(), str(r.get("installed") or "")) not in theirs]
        rows = []
        for r in machine + mine:  # each row's entry in Windows' list (its icon), from the apps as read last (a row
            key, e = self._entry_for(str(r.get("name") or ""), str(r.get("installed") or ""),   # kept from an
                                     str(r.get("sid") or ""))                                   # earlier check too)
            if key:
                r["key"] = key
            if not still_newer(r, str(e.get("version") or "") if key else ""):
                continue                             # updated since the check (here or another way)
            rows.append(r)
        return rows

    def _report(self, seconds: int | None = None) -> dict:
        """The update report for the heartbeat: the IO Store apps (rows) and every other app (others)."""
        f = self.updates_found()
        return {"checked_utc": str(f.get("utc") or _iso()), "ok": f.get("ok") is not False,
                "message": str(f.get("message") or ""), "seconds": seconds,
                "rows": self.update_rows_now(), "others": self.other_rows()}

    def listed_version(self, e: dict | None, sid: str = "") -> str:
        """The version Windows lists now for an IO Store app's copy: in the person's own profile (sid), else the
        copy for everyone. e: the app's entries (entries())."""
        if not e:
            return ""
        if sid:
            own = self.apps_of(sid.lower()) or {}
            return next((str(own[k].get("version") or "") for k in e.get("user") or [] if own.get(k, {}).get("version")),
                        "")
        machine = self.machine_all() if hasattr(self, "machine_all") else (self.machine or {})
        return next((str(machine[k].get("version") or "") for k in e.get("machine") or []
                     if machine.get(k, {}).get("version")), "")

    def update_rows_now(self) -> list[dict]:
        """What the last update check found for the IO Store apps, without what is no longer true (updated since,
        here or another way: still_newer)."""
        rows = [r for r in self.updates_found().get("rows") or [] if isinstance(r, dict)]
        if not rows:
            return rows
        try:
            apps = {a.get("id"): a for a in self.catalog()}
        except Exception:  # noqa: BLE001 - without the catalog the rows go as they are
            return rows
        out = []
        for r in rows:
            a, sid = apps.get(r.get("app_id")), str(r.get("sid") or "")
            if a is not None and not still_newer(r, self.listed_version(self.entries(a, sid or None), sid)):
                continue
            out.append(r)
        return out

    def _drop_update(self, app_id, sid: str, updated: bool = False) -> None:
        """An IO Store app was installed, updated or uninstalled here (for everyone, or for one person): what the
        last update check found for it there is old now (the next check says what is true). An update is
        remembered (_note_updated), so a check that offers the same version again while Windows lists another
        version than before (an app that numbers its versions another way than winget) does not offer it again."""
        sid = (sid or "").lower()
        with self.agent.state_lock:
            f = self.state.get("updates_found")
            if not isinstance(f, dict):
                return
            rows = [r for r in f.get("rows") or [] if isinstance(r, dict)]
            gone = [r for r in rows if r.get("app_id") == app_id and str(r.get("sid") or "").lower() == sid]
            if not gone:
                return
            f["rows"] = [r for r in rows if r not in gone]
        if updated:
            for r in gone:
                self._note_updated(f"app:{app_id}", sid, str(r.get("seen") or ""), str(r.get("available") or ""),
                                   str(app_id))
        self.agent._save_state()
        self.upd["report"] = self._report()
        self.agent.next["heartbeat"] = 0.0          # the server and the panel hear it now

    def _drop_other(self, winget_id: str, sid: str, old: str = "") -> None:
        """An other app was updated: it is up to date here now (the next check would say so too). Its row goes from
        the list it was in (for everyone, or the person's own), and so does a row of the same app with the same old
        version in the other list: one install that was listed twice (winget run by a person lists the apps for
        everyone too; an agent that runs as a person lists that person's own apps). Another person's own copy
        stays: it is another install."""
        wid, sid = winget_id.lower(), (sid or "").lower()

        def keep(rows, whole: bool) -> list:
            return [r for r in rows or [] if isinstance(r, dict) and not (
                str(r.get("id") or "").lower() == wid and (whole or (old and str(r.get("installed") or "") == old)))]
        with self.agent.state_lock:
            f = self.others_found()
            if f:
                f["rows"] = keep(f.get("rows"), not sid)
            for s, rec in self.person_others().items():
                if isinstance(rec, dict) and (not sid or s.lower() == sid):
                    rec["rows"] = keep(rec.get("rows"), bool(sid))
        self.agent._save_state()
        if self.updates_found():
            self.upd["report"] = self._report()

    def person_check_for(self, sid: str) -> str | None:
        """For the person's IO Store app (status): the update check their app should do now, for the apps in their
        own profile ("winget list --upgrade-available --scope user", as them). A token: the time of the agent's own
        last check; None when their app already did that one."""
        token = str(self.updates_found().get("utc") or "")
        sid = (sid or "").lower()
        if not token or not SID_RE.match(sid):
            return None
        rec = self.person_others().get(sid)
        if isinstance(rec, dict) and rec.get("token") == token:
            return None
        if self.person_checks.get(sid, ("", 0.0))[0] != token:
            self.person_checks[sid] = (token, time.monotonic())
        return token

    def person_checking(self, sid: str) -> bool:
        """The person's IO Store app is reading their own apps' updates now (for the Updates page)."""
        token, when = self.person_checks.get((sid or "").lower(), ("", 0.0))
        rec = self.person_others().get((sid or "").lower())
        done = isinstance(rec, dict) and rec.get("token") == token
        return bool(token) and not done and time.monotonic() - when < PERSON_CHECK_SECONDS

    def person_updates_in(self, sid: str, data: dict) -> bool:
        """The person's IO Store app read the apps in their own profile with a newer version (winget, as them):
        data {"token", "exit_code", "list" (what winget list printed), "export" (winget export's JSON, to make
        shortened IDs whole), "no_winget"}. Kept per person; the server hears it with the next heartbeat."""
        sid = (sid or "").lower()
        token = str(data.get("token") or "")
        if not SID_RE.match(sid) or not token:
            return False
        code = data.get("exit_code")
        text = clean_output(str(data.get("list") or ""))
        got = parse_upgrades(text)
        ok = not data.get("no_winget") and (got["table"] or got["none"] or code == 0)
        rows = []
        known = parse_export(str(data.get("export") or "")) if any(r["cut"] for r in got["rows"]) else {}
        for r in got["rows"]:
            wid, inst = r["id"], r["version"]
            if wid.endswith("\u2026"):
                wid = full_id(wid, known)
            if inst.endswith("\u2026") and wid:
                inst = known.get(wid.lower(), ("", ""))[1]
            if wid and inst and not inst.startswith("<") and not r["available"].endswith("\u2026"):
                rows.append({"id": wid, "name": r["name"], "installed": inst, "available": r["available"]})
        old = self.person_others().get(sid) if isinstance(self.person_others().get(sid), dict) else {}
        rec = {"utc": _iso(), "token": token, "ok": bool(ok),
               "message": "" if ok else ("winget is not available for you" if data.get("no_winget")
                                         else f"winget ended with code {code}")[:200],
               "rows": self._others_from(rows, sid) if ok else [r for r in old.get("rows") or [] if isinstance(r, dict)]}
        with self.agent.state_lock:
            self.state.setdefault("person_others", {})[sid] = rec
        self.agent._save_state()
        self._icons_later(rec["rows"])
        if self.updates_found():
            self.upd["report"] = self._report()
            self.agent.next["heartbeat"] = 0.0
        app = getattr(self.agent, "app", None)
        if app is not None:
            app.bump(store=True)
        log.info("Update check of a person's own apps: %d other app(s) with a newer version%s", len(rec["rows"]),
                 "" if ok else f" (did not work: {rec['message']})")
        return True

    # ------------------------------------------------------------------ an app package installed for everyone: added
    # at once for the people who are signed in, by their own IO Store app (Windows adds it for the others when they
    # sign in next)
    def _register(self) -> dict:
        r = self.state.get("register")
        return r if isinstance(r, dict) else {}

    def _families_of(self, sid: str) -> set[str]:
        return {str(a.get("family") or "") for a in self.apps_of(sid).values() if a.get("kind") == "package"}

    def register_later(self, families: list[str], name: str) -> None:
        """An install for everyone added app packages: each person known here who does not have them yet gets them
        from their IO Store app (as them, no admin rights), at once if they are signed in."""
        known = {str(a.get("family") or ""): str(a.get("family_name") or "") for a in self.machine_all().values()}
        fams = {f.lower(): known.get(f.lower()) or f for f in families if FAMILY_RE.match(f or "")}
        sids = set((getattr(self, "user_apps", None) or {}).keys()) | ({self._signed_in_sid()} - {""})
        if not fams or not sids:
            return
        with self.agent.state_lock:
            reg = self.state.setdefault("register", {})
            for sid in sorted(sids):
                have = self._families_of(sid)
                for low, fam in fams.items():
                    if low not in have:
                        reg.setdefault(sid, {})[low] = {"family": fam, "name": name[:120], "tries": 0, "next_utc": _iso()}
        self.agent._save_state()
        log.info("%s: will be added for the %d person(s) signed in here by their IO Store app", name, len(sids))
        self._tell_app()

    def register_for(self, sid: str) -> list[dict]:
        """For the person's IO Store app (status): app packages to add for them now. [{"family", "name", "token"}]"""
        sid = (sid or "").lower()
        rec = self._register().get(sid)
        if not isinstance(rec, dict) or not rec:
            return []
        now, have, out = _iso(), self._families_of(sid), []
        for low, r in sorted(rec.items()):
            if isinstance(r, dict) and low not in have and int(r.get("tries") or 0) < REGISTER_TRIES \
                    and str(r.get("next_utc") or "") <= now:
                out.append({"family": str(r.get("family") or low), "name": str(r.get("name") or ""),
                            "token": f"{low}#{int(r.get('tries') or 0)}"})
        return out[:5]

    def register_done(self, sid: str, family: str, token: str, ok: bool, message: str) -> bool:
        """The person's IO Store app added an app package for them (or could not)."""
        sid, low = (sid or "").lower(), (family or "").lower()
        with self.agent.state_lock:
            rec = self._register().get(sid)
            r = rec.get(low) if isinstance(rec, dict) else None
            if not isinstance(r, dict) or token != f"{low}#{int(r.get('tries') or 0)}":
                return False
            if ok:
                rec.pop(low, None)
            else:
                r["tries"] = int(r.get("tries") or 0) + 1
                r["next_utc"] = _iso(_now() + timedelta(seconds=REGISTER_RETRY_SECONDS))
                r["last"] = str(message or "")[:300]
            if not rec:
                self.state.get("register", {}).pop(sid, None)
        self.agent._save_state()
        if ok:
            log.info("%s: added for the person signed in (%s)", r.get("name") or family, sid)
            self.agent.next["apps"] = 0.0             # read the apps again: the IO Store app shows it at once
        else:
            log.warning("%s could not be added for %s (try %d of %d): %s", r.get("name") or family, sid,
                        r["tries"], REGISTER_TRIES, str(message or "")[:200])
        return True

    def _register_seen(self) -> None:
        """Drop what is done: the person has the package now, or it is no longer installed for everyone, or it was
        tried enough (Windows adds it when they next sign in)."""
        reg = self._register()
        if not reg:
            return
        everyone = {str(a.get("family") or "") for a in self.provisioned.values()}
        changed = False
        with self.agent.state_lock:
            for sid in list(reg):
                rec = reg.get(sid)
                if not isinstance(rec, dict):
                    reg.pop(sid, None)
                    changed = True
                    continue
                have = self._families_of(sid)
                for low in list(rec):
                    r = rec[low]
                    if low in have or (everyone and low not in everyone) or not isinstance(r, dict) or \
                            int(r.get("tries") or 0) >= REGISTER_TRIES:
                        rec.pop(low, None)
                        changed = True
                if not rec:
                    reg.pop(sid, None)
        if changed:
            self.agent._save_state()

    def busy_others(self) -> dict[str, str]:
        """Other apps being updated here (or asked a moment ago): other_key -> "updating"."""
        out: dict[str, str] = {}
        now = time.monotonic()
        for k, when in list(self.asked_others.items()):
            if now - when < ASKED_SECONDS:
                out[k] = "updating"
            else:
                self.asked_others.pop(k, None)
        for w in list(self.waiting.values()) + [self.current or {}]:
            if w.get("kind") == "other_update" and w.get("other"):
                out[w["other"]] = "updating"
        return out

    def update_report(self) -> dict | None:
        """For the heartbeat: what the last update check found, until the server has it."""
        return self.upd.get("report")

    def update_report_sent(self, report: dict) -> None:
        if self.upd.get("report") is report:
            self.upd["report"] = None

    # ------------------------------------------------------------------ winget's package list, ready before an install
    def warm_winget(self, why: str, min_gap: float | None = None) -> bool:
        """Bring winget's package list up to date in the background (winget source update, as SYSTEM). winget
        does it by itself before an install when the list is older than a few minutes; when it is already new,
        that check takes a moment instead of minutes. Not while a job runs. True when it started."""
        fn = getattr(self.x, "update_source", None)
        mono = time.monotonic()
        if not callable(fn) or self.warm["running"] or self.current is not None:
            return False
        if min_gap is not None and mono - self.warm["last"] < min_gap:
            return False
        self.warm.update(running=True, next=mono + WARM_EVERY_SECONDS, last=mono)

        def run() -> None:
            t0 = time.monotonic()
            try:
                r = fn()
                self.warm.update(ok=bool((r or {}).get("ok")), seconds=int(time.monotonic() - t0))
                log.info("winget's package list brought up to date (%s): %s in %s s", why,
                         (r or {}).get("message") or "done", self.warm["seconds"])
            except Exception as exc:  # noqa: BLE001
                self.warm.update(ok=False, seconds=int(time.monotonic() - t0))
                log.warning("winget's package list could not be brought up to date: %s", exc)
            finally:
                self.warm["running"] = False
        threading.Thread(target=run, name="winget-warm", daemon=True).start()
        return True

    # ------------------------------------------------------------------ uninstall
    def _forget(self, app_id) -> None:
        if isinstance(app_id, int):
            with self.agent.state_lock:
                (self.state.get("store_installed") or {}).pop(str(app_id), None)
            self.agent._save_state()

    def _uninstall(self, job: dict) -> dict:
        p = job.get("payload") or {}
        name = str(p.get("name") or "the app")
        app_id = self.current_app_id(job)
        everyone = next((bool((self.entries(a) or {}).get("machine")) for a in self.catalog()
                         if a.get("id") == app_id), False)
        if p.get("scope") == "user" and p.get("source") == "winget" and not p.get("entry_key") and not everyone:
            res = self._as_person(job, "uninstall")
            if res.get("ok"):
                self._forget(app_id)
            self.agent.next["apps"] = 0.0
            return {"ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
                    "message": f"{name}: {res.get('message')}"[:500],
                    "details": {"scope": "user", "steps": res.get("steps") or [], "problem": res.get("problem") or "",
                                "output": str(res.get("output") or "")[-1500:], "code_hex": hex_code(res.get("exit_code"))}}
        winget_id = str(p.get("winget_id") or "") if p.get("source") == "winget" else ""
        apps = self._apps_now()
        entry = p.get("entry_key") if isinstance(p.get("entry_key"), str) else ""
        if entry:                           # an app that is not from the IO Store: that one entry
            return self._uninstall_entry(entry, name, apps, job)
        detect = [d for d in (p.get("detect") or []) if isinstance(d, str) and d.strip()]
        rec = (self.state.get("store_installed") or {}).get(str(app_id)) if app_id is not None else None
        if isinstance(rec, dict) and any(k in apps for k in rec.get("keys") or []):
            keys = [k for k in rec.get("keys") or [] if k in apps]
        elif detect:
            keys = detect_keys(apps, detect)
            if len(keys) > 3:
                return {"ok": False, "message": f"{name}: more than 3 installed apps match how Windows lists it, so "
                                                "it was not uninstalled. IT can make the name more exact in the panel.",
                        "details": {"found": [apps[k].get("name") for k in keys][:10]}}
        else:
            keys = match_keys(apps, name, winget_id)
            if len(keys) > 3:
                return {"ok": False, "message": f"{name}: more than one installed app has this name, so it was not "
                                                "uninstalled. IT can add an uninstall command for it.",
                        "details": {"found": [apps[k].get("name") for k in keys][:10]}}
        cleanup, custom = _lines(p.get("cleanup")), _lines(p.get("uninstall"))
        details: dict = {"keys": keys, "names": sorted({apps[k].get("name", "") for k in keys})}
        if not keys and not custom and not winget_id:
            self._forget(app_id)
            return {"ok": True, "message": f"{name}: it was not installed any more", "details": details}
        notes = []
        if cleanup:
            log.info("Before uninstall of %s: %d command(s)", name, len(cleanup))
            c = self.x.run_commands(cleanup, "before uninstall", stop_on_error=False)
            details["cleanup"] = {"ok": c.get("ok"), "output": str(c.get("output") or "")[-2000:]}
            if not c.get("ok"):
                notes.append(str(c.get("message")))
        res = None
        each_entry = False          # True: every entry was uninstalled one by one, so every one must be gone
        if custom:
            res = self.x.run_commands(custom, "uninstall", stop_on_error=True)
            details["uninstall"] = {"ok": res.get("ok"), "output": str(res.get("output") or "")[-2000:]}
            if res.get("ok"):
                res["message"] = "Uninstalled with IT's uninstall command"
        elif winget_id:
            w = self.x.uninstall_winget(winget_id)
            details["winget"] = {"exit_code": w.get("exit_code"), "message": w.get("message"),
                                 "output": str(w.get("output") or "")[-1500:]}
            if w.get("ok") or not w.get("try_windows"):
                res = w
            elif not keys:            # winget does not see it, and Windows has no entry for it: it is gone
                res = {"ok": True, "message": "It was not installed any more"}
        if res is None:
            res = {"ok": True, "message": "Uninstalled"}
            each_entry = True
            for k in keys:
                r = self._entry_out(k)
                details.setdefault("entries", []).append({"key": k, "ok": r.get("ok"), "exit_code": r.get("exit_code"),
                                                          "how": r.get("how"), "message": r.get("message")})
                if not r.get("ok"):
                    res = r
                    break
                if "restart" in str(r.get("message") or "").lower():
                    res = r
        message = str(res.get("message") or "")
        if res.get("ok") and keys and not self._gone(keys, every=each_entry):
            if "restart" not in message.lower():
                res = {"ok": False, "exit_code": res.get("exit_code")}
                message = (f"the uninstaller finished, but {name} is still in the installed apps list. A restart may "
                           "finish it; if not, IT can add an uninstall command for it")
        out = {"ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
               "message": (f"{name}: {message}" + (f" (note: {'; '.join(notes)})" if notes else ""))[:500],
               "details": details}
        if out["ok"]:
            self._forget(app_id)
        self.agent.next["apps"] = 0.0      # list the apps again now, so the panel and the app show it
        return out

    def _entry_out(self, key: str) -> dict:
        """Uninstall one installed-apps entry. An uninstaller that ends with a code of its own (Chrome's is 19)
        still did its work when the entry is gone afterwards: that counts as uninstalled. An app package for
        everyone is removed for everyone (and no longer added for new people)."""
        if key.startswith("pkg:"):
            a = self.machine_all().get(key) or {}
            fn = getattr(self.x, "remove_package", None)
            if not a.get("full") or fn is None:
                return {"ok": True, "gone": True, "exit_code": None, "message": "It was not installed any more"}
            return fn(str(a.get("family_name") or key[len("pkg:"):]), str(a["full"]))
        r = self.x.uninstall_entry(key)
        if not r.get("ok") and r.get("exit_code") is not None and not r.get("no_silent") \
                and self._gone([key], seconds=GONE_SECONDS_OWN_CODE):
            r = dict(r, ok=True, gone=True, message=f"Uninstalled (its uninstaller ended with code {r.get('exit_code')})")
        return r

    def _uninstall_entry(self, key: str, name: str, apps: dict, job: dict | None = None) -> dict:
        """Uninstall an app that is not from the IO Store, silently: installed for all users (as SYSTEM), a Microsoft
        Store app (store:, as SYSTEM, for everyone), or an app in one person's own profile (u:)."""
        if key.startswith("store:"):
            return self._uninstall_store(key, name)
        if key.startswith("u:"):
            return self._uninstall_own(key, name, job or {})
        if not re.fullmatch(r"m(64|32):[^\\/]{1,190}", key):
            return {"ok": False, "message": f"{name}: this is not an app installed for all users."}
        if key not in apps:
            return {"ok": True, "message": f"{name}: it was not installed any more", "details": {"keys": [key]}}
        r = self._entry_out(key)
        details = {"keys": [key], "entries": [{"key": key, "ok": r.get("ok"), "exit_code": r.get("exit_code"),
                                               "how": r.get("how"), "message": r.get("message")}]}
        message = str(r.get("message") or "")
        ok = bool(r.get("ok"))
        if ok and not r.get("gone") and not self._gone([key]) and "restart" not in message.lower():
            ok = False
            message = f"the uninstaller finished, but {name} is still in the installed apps list. A restart may finish it"
        if r.get("no_silent"):
            message = (f"{name} has no silent uninstaller, so the IO Store can't remove it without someone at the "
                       "laptop. IT can give admin time for it, or uninstall it during a support session")
        self.agent.next["apps"] = 0.0
        return {"ok": ok, "exit_code": r.get("exit_code"), "message": f"{name}: {message}"[:500] if not
                message.startswith(name) else message[:500], "details": details}

    def _uninstall_store(self, key: str, name: str) -> dict:
        """A Microsoft Store app on the laptop (key store:<family>): removed for everyone, as SYSTEM, and no longer
        added for new people."""
        fam = key[len("store:"):]
        fn = getattr(self.x, "remove_family", None)
        if not callable(fn):
            return {"ok": False, "message": f"{name}: this agent can't uninstall Microsoft Store apps."}
        log.info("Uninstalling %s (Microsoft Store app %s) for everyone, as SYSTEM", name, fam)
        r = fn(fam)
        self._refresh_store()
        listed = any(isinstance(a, dict) and a.get("key") == key for a in self.agent.state.get("store_apps") or [])
        ok = bool(r.get("ok")) and not listed
        message = str(r.get("message") or "")
        if r.get("ok") and listed:
            message = "Windows still lists it after removing it. A restart may finish it"
        elif not r.get("ok") and not listed and r.get("exit_code") == 3:
            ok, message = True, "Uninstalled for everyone"
        self.agent.next["apps"] = 0.0
        log.info("%s: %s", name, message)
        return {"ok": ok, "exit_code": r.get("exit_code"), "message": f"{name}: {message}"[:500],
                "details": {"keys": [key], "how": "package", "output": str(r.get("output") or "")[-1500:],
                            "entries": [{"key": key, "ok": ok, "exit_code": r.get("exit_code"), "how": "package",
                                         "message": message}]}}

    def _refresh_store(self) -> None:
        """Read the Microsoft Store apps for everyone again now (otherwise every STORE_SECONDS)."""
        fn = getattr(self.agent.collector.w, "store_apps", None)
        if not callable(fn):
            return
        try:
            apps = fn()
        except Exception as exc:  # noqa: BLE001 - the next regular read shows it
            log.warning("Could not list Microsoft Store apps again: %s", str(exc)[:200])
            return
        with self.agent.state_lock:
            self.agent.state["store_apps"] = apps
            self.agent.state["store_apps_utc"] = _iso()

    def _uninstall_own(self, key: str, name: str, job: dict) -> dict:
        """An app in one person's own profile (key u:<SID>:<entry>, or u:<SID>:pkg:<family> for an app package).

        Its uninstaller never runs as SYSTEM (the person can change it, mine.py): their IO Store app runs it, as them,
        silently, while they are signed in. An app package can also be removed for them as SYSTEM (Windows removes
        it, nothing of theirs runs), also when they are not signed in."""
        m = re.fullmatch(r"u:(s-1-[0-9-]{5,120}):([^\\/]{1,190})", key, re.IGNORECASE)
        if not m:
            return {"ok": False, "message": f"{name}: this is not an app in a person's own profile."}
        sid, sub = m.group(1).lower(), m.group(2)
        package = sub.lower().startswith("pkg:")
        details: dict = {"keys": [key], "sid": sid}
        res: dict = {}
        if self._signed_in_sid() == sid:
            pl = dict(job.get("payload") or {}, user_sid=sid, name=name)
            res = self._as_person(dict(job, payload=pl), "remove_own", key=key, silent=True)
            details["steps"] = res.get("steps") or []
            details["how"] = "as the person, by their IO Store app"
        if res.get("ok"):
            message = "uninstalled from the person's own profile (as them, by their IO Store app)"
        elif package:
            fn = getattr(self.x, "remove_family", None)
            if not callable(fn):
                return {"ok": False, "message": f"{name}: this agent can't uninstall app packages.", "details": details}
            log.info("Uninstalling %s (app package) for %s, as SYSTEM", name, sid)
            r = fn(sub[len("pkg:"):], sid=sid.upper())
            res = {"ok": bool(r.get("ok")), "exit_code": r.get("exit_code")}
            details.update(how="package", output=str(r.get("output") or "")[-1500:])
            message = str(r.get("message") or "")
            if res["ok"]:
                with self.agent.state_lock:          # a person who is not signed in: their list is read at sign-in
                    pk = (self.agent.state.get("user_packages") or {}).get(sid)
                    if isinstance(pk, list):
                        pk[:] = [a for a in pk if not (isinstance(a, dict) and a.get("key") == key)]
                self.agent._save_state()
        elif res:
            message = str(res.get("message") or "it was not uninstalled")
        else:
            res = {"ok": False, "exit_code": None, "problem": "person_away"}
            message = ("it is in one person's own profile, so it is uninstalled as them, by their IO Store app "
                       "(never as SYSTEM), and they are not signed in on the laptop now. Try again when they are")
        if res.get("problem"):
            details["problem"] = res["problem"]
        self.agent.next["apps"] = 0.0
        log.info("%s: %s", name, message)
        return {"ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
                "message": (message if message.lower().startswith(name.lower()) else f"{name}: {message}")[:500],
                "details": details}

    def _gone(self, keys: list[str], every: bool = True, seconds: float | None = None) -> bool:
        """Wait until the installed-apps entries are gone (some uninstallers finish in the background). With
        every=False one is enough: winget or IT's command removed the app, and a remembered entry may be a part
        that belongs to it (for example a plugin) which stays."""
        end = time.monotonic() + (GONE_WAIT_SECONDS if seconds is None else seconds)
        while True:
            now = self._apps_now()
            left = [k for k in keys if k in now]
            if not left or (not every and len(left) < len(keys)):
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(3)

    # ------------------------------------------------------------------ admin time
    def _members(self) -> list[dict]:
        return self.agent.collector.w.administrators()

    def _admin_on(self, job: dict) -> dict:
        p = job.get("payload") or {}
        sid = str(p.get("sid") or "")
        minutes = int(p.get("minutes") or 0)
        if not sid.startswith("S-1-") or minutes < 1:
            return {"ok": False, "message": "The admin time job is not complete (account or minutes missing)."}
        longest = self.longest()
        if minutes > longest:
            return {"ok": False, "message": f"Admin time of {minutes} min was refused: at most {longest} min is allowed."}
        with self.admin_lock:
            if self.admin():
                return {"ok": False, "message": "Admin time is already running on this laptop."}
            before = [m["sid"] for m in self._members()]
            already = sid in before
            start = _now()
            # saved before the account is added: if the agent stops right after, admin time still ends on time
            self._set("admin", {"job_id": job["id"], "session_id": None, "sid": sid,
                                "account": str(p.get("account") or sid), "minutes": minutes,
                                "ends_utc": _iso(start + timedelta(minutes=minutes)), "before": before,
                                "already_admin": already, "started_utc": _iso(start)})
            if not already:
                try:
                    self.x.admin_add(sid)
                except Exception:
                    self._set("admin", None)
                    raise
                if sid not in [m["sid"] for m in self._members()]:
                    self._set("admin", None)
                    return {"ok": False, "message": "Windows did not add the account to Administrators."}
        self.agent.next["health"] = 0.0
        self.agent.next["heartbeat"] = 0.0
        self.backstop_check()                    # the second clean-up is set up at once
        return {"ok": True, "started_utc": _iso(start),
                "message": f"{p.get('account') or sid} " + ("was already an administrator" if already
                                                            else f"added to Administrators for {minutes} min"),
                "details": {"already_admin": already, "account": p.get("account")}}

    def longest(self) -> int:
        """The longest admin time IT may give or set (the organization's rules, sent with the policy)."""
        pol = self.policy
        top = pol.get("admin_max_minutes")
        if isinstance(top, int) and not isinstance(top, bool) and 0 < top <= 480:
            return top
        return max([m for m in (pol.get("admin_minutes") or []) if isinstance(m, int) and 0 < m <= 480] or [30])

    def _admin_change(self, job: dict) -> dict:
        """IT set the time left: the admin time that is running now ends at the new time (sooner or later)."""
        p = job.get("payload") or {}
        new_end = _parse(p.get("ends_utc") if isinstance(p.get("ends_utc"), str) else None)
        if new_end is None:
            return {"ok": False, "message": "The change has no end time."}
        longest = self.longest()
        if new_end > _now() + timedelta(minutes=longest + 2):
            return {"ok": False, "message": f"The new end was refused: at most {longest} min from now is allowed."}
        with self.admin_lock:
            a = self.admin()
            if not a:
                return {"ok": False, "message": "Admin time had already ended on this laptop."}
            same = (isinstance(p.get("session_id"), int) and a.get("session_id") == p.get("session_id")) or \
                (not a.get("session_id") and p.get("sid") and a.get("sid") == p.get("sid"))
            if not same:
                return {"ok": False, "message": "This laptop is running another admin time."}
            was = a.get("ends_utc")
            a["ends_utc"] = _iso(max(new_end, _now()))
            a["changed_by"] = str(p.get("changed_by") or "IT")[:100]
            a["changed_utc"] = _iso()
            self._set("admin", a)
        log.info("Admin time changed by IT: ends at %s (was %s)", a["ends_utc"], was)
        self.backstop_check()                    # the second clean-up moves to the new end
        self._tell_app()
        self.agent.next["heartbeat"] = 0.0
        return {"ok": True, "message": f"Admin time now ends at {a['ends_utc']}",
                "details": {"ends_utc": a["ends_utc"], "was_ends_utc": was}}

    def _admin_off(self, job: dict) -> dict:
        a = self.admin()
        if not a:
            return {"ok": True, "message": "Admin time had already ended", "details": {"removed": [], "problems": []}}
        result = self.end_admin("it", report=False)
        if result is None:
            return {"ok": True, "message": "Admin time had already ended", "details": {"removed": [], "problems": []}}
        return {"ok": not result["problems"], "message": "Admin time ended" if not result["problems"]
                else "Admin time ended, but not everyone could be removed",
                "details": {"removed": result["removed"], "problems": result["problems"],
                            "closed": result.get("closed", [])}}

    def end_admin(self, reason: str, report: bool = True) -> dict | None:
        """Remove the person's account and anyone added during admin time. Returns what was done."""
        with self.admin_lock:
            a = self.admin()
            if not a:
                return None
            before = set(a.get("before") or [])
            removed, problems = [], []
            try:
                members = self._members()
            except Exception as exc:  # noqa: BLE001
                members = []
                problems.append(f"the Administrators group could not be read: {exc}"[:200])
            if before:
                targets = [m for m in members if m["sid"] not in before]
            else:   # never clean up blindly: without the list from the start, only the person's own account
                targets = [m for m in members if m["sid"] == a.get("sid") and not a.get("already_admin")]
            for m in targets:
                try:
                    self.x.admin_remove(m["sid"])
                    removed.append(m.get("name") or m["sid"])
                except Exception as exc:  # noqa: BLE001
                    problems.append(f"{m.get('name') or m['sid']}: {exc}"[:200])
            closed = []
            if self.close_at_end() and not a.get("already_admin") and a.get("sid"):
                closed = self.close_elevated(a["sid"])
            watch = int(self.policy.get("watch_after_minutes") or 10)
            self._set("admin_last", {"session_id": a.get("session_id"), "job_id": a.get("job_id"), "sid": a.get("sid"),
                                     "ended_utc": _iso(), "watch_until_utc": _iso(_now() + timedelta(minutes=watch)),
                                     "removed": removed, "already_admin": bool(a.get("already_admin"))})
            self._set("admin", None)
            if closed:
                self.files.add_events([changes.event(
                    "ADMIN_PROGRAMS_CLOSED", "Admin time ended: closed the programs opened with admin rights: "
                    + ", ".join(closed), {"closed": closed})])
            if problems:
                self._set("cleanup_retry", {"before": sorted(before), "sid": a.get("sid"),
                                            "already_admin": a.get("already_admin"), "tries": 0})
                self.files.add_events([changes.event(
                    "ADMIN_TIME_CLEANUP", "Admin time ended, but Windows did not remove everyone from Administrators: "
                    + "; ".join(problems), {"problems": problems, "removed": removed})])
        log.info("Admin time ended (%s). Removed: %s. Closed: %s", reason, ", ".join(removed) or "nobody",
                 ", ".join(closed) or "nothing")
        self.backstop_check()                    # no admin time any more: the second clean-up is removed
        self._tell_app()
        self.agent.next["health"] = 0.0
        self.agent.next["heartbeat"] = 0.0
        if report:
            self.answer("/api/agent/admin-time", {"session_id": a.get("session_id"), "job_id": a.get("job_id"),
                                                  "reason": reason, "details": {"removed": removed, "problems": problems,
                                                                                "closed": closed}})
        return {"removed": removed, "problems": problems, "closed": closed}

    def backstop_check(self) -> None:
        """The second clean-up (backstop.py): while admin time runs, the Windows task that ends it when the agent
        cannot is there and set to the right time; when it was removed, it is made again and IT gets a red alert.
        Without admin time the task is removed."""
        self.next_backstop = time.monotonic() + BACKSTOP_CHECK_SECONDS
        set_task = getattr(self.x, "backstop_task_set", None)
        if set_task is None:
            return
        from . import backstop
        a = self.admin()
        armed = self.state.get("backstop") if isinstance(self.state.get("backstop"), dict) else None
        try:
            if not a:
                if armed:
                    self.x.backstop_task_delete()
                    self._set("backstop", None)
                return
            key = str(a.get("session_id") or a.get("job_id") or a.get("started_utc") or "")
            if armed and armed.get("key") == key and armed.get("ends_utc") == a.get("ends_utc"):
                if self.x.backstop_task_exists():
                    return
                who = a.get("account") or a.get("sid")
                log.warning("The second clean-up of admin time was removed while admin time runs; made again")
                self.files.add_events([changes.event(
                    "ADMIN_BACKSTOP_REMOVED", f"The second clean-up of admin time ({who}) was removed from "
                    "Windows' scheduled tasks while admin time ran; the agent made it again",
                    {"task": backstop.TASK_NAME, "account": who})])
            run_at = backstop.run_at_for(a.get("ends_utc"))
            if run_at is None:
                return
            ok, text = set_task(backstop.task_xml(run_at, self.files.dir))
            if ok:
                self._set("backstop", {"key": key, "ends_utc": a.get("ends_utc"), "set_utc": _iso()})
            elif not (armed or {}).get("error"):
                log.warning("The second clean-up of admin time could not be set up: %s", text)
                self._set("backstop", {"key": "", "error": text[:200]})
                self.files.add_events([changes.event(
                    "AGENT_PROBLEM", "The second clean-up of admin time could not be set up in Windows' scheduled "
                    f"tasks: {text[:200]}", {"problem": "backstop", "error": text[:200]})])
        except Exception as exc:  # noqa: BLE001 - admin time itself goes on
            log.warning("The second clean-up of admin time could not be checked: %s", exc)

    def close_at_end(self) -> bool:
        v = self.policy.get("admin_close_at_end")
        return True if v is None else bool(v)

    def _agent_sid(self) -> str:
        """The account this agent runs as (SYSTEM on laptops; the IT person's own account in a test window)."""
        try:
            info = self.x.process_info(os.getpid())
        except Exception:  # noqa: BLE001
            info = None
        return str((info or {}).get("sid") or "")

    def close_elevated(self, sid: str) -> list[str]:
        """Close the programs running with admin rights for this account (opened during admin time): without
        this they would keep admin rights after the end. Never the agent itself (in a test window the agent
        runs as the IT person, so then nothing is closed)."""
        if not sid or sid == self._agent_sid():
            return []
        mine = {os.getpid()}
        try:
            mine.add(os.getppid())
        except (AttributeError, OSError):
            pass
        closed = []
        try:
            pids = list(self.x.pids())
        except Exception:  # noqa: BLE001
            return []
        for pid in pids:
            if pid in mine:
                continue
            try:
                info = self.x.process_info(pid)
            except Exception:  # noqa: BLE001
                info = None
            if not info or not info.get("elevated") or info.get("sid") != sid:
                continue
            try:
                if self.x.stop_process(pid):
                    closed.append(info.get("name") or str(pid))
            except Exception:  # noqa: BLE001
                continue
        return sorted(set(closed))[:50]

    def after_admin(self) -> dict | None:
        """The admin time that ended in the last minutes, when its programs must not keep admin rights:
        {sid} or None."""
        if self.admin() or not self.close_at_end():
            return None
        last = self.state.get("admin_last") if isinstance(self.state.get("admin_last"), dict) else {}
        until = _parse(last.get("watch_until_utc"))
        if not last.get("sid") or last.get("already_admin") or not until or _now() >= until:
            return None
        return last

    def _retry_cleanup(self, c: dict) -> None:
        before = set(c.get("before") or [])
        try:
            members = self._members()
        except Exception:  # noqa: BLE001
            return
        if before:
            targets = [m for m in members if m["sid"] not in before]
        else:
            targets = [m for m in members if m["sid"] == c.get("sid") and not c.get("already_admin")]
        left = []
        for m in targets:
            try:
                self.x.admin_remove(m["sid"])
            except Exception:  # noqa: BLE001
                left.append(m)
        if not left:
            self._set("cleanup_retry", None)
            self.files.add_events([changes.event(
                "ADMIN_TIME_CLEANUP", "Administrators cleaned up after admin time (on a later try)",
                {"done": True, "tries": int(c.get("tries", 0)) + 1})])
        else:
            c["tries"] = int(c.get("tries", 0)) + 1
            self._set("cleanup_retry", c)

    def on_start(self) -> None:
        """At agent start: admin time that ended while the agent was not running is ended now, and a job that
        was running when the agent stopped is reported to IT as stopped (so it does not show "Installing")."""
        report = self.state.get("admin_report")
        if isinstance(report, dict):             # the second clean-up ended admin time while the agent was stopped
            self._set("admin_report", None)
            self.answer("/api/agent/admin-time", report)
        a = self.admin()
        if a and (_parse(a.get("ends_utc")) or _now()) <= _now():
            self.end_admin("restart")
        self.backstop_check()
        with self.agent.state_lock:
            for rec in self._waits().values():          # an update that was released before the stop waits again
                if isinstance(rec, dict):
                    rec["queued"] = False
        jr = self.state.get("job_running")
        if isinstance(jr, dict) and isinstance(jr.get("id"), int) and str(jr["id"]) in self._waits():
            self._set("job_running", None)              # it is looked at again (close_waits_round)
        elif isinstance(jr, dict) and isinstance(jr.get("id"), int):
            log.warning("Job %s (%s) was running when the agent stopped; telling IT", jr["id"], jr.get("kind"))
            self._set("job_running", None)
            self.answer(f"/api/agent/jobs/{jr['id']}/result", {"ok": False, "message": INTERRUPTED})

    # ------------------------------------------------------------------ winget check (panel: Check next to the ID)
    def _winget_check(self, job: dict) -> dict:
        wid = str((job.get("payload") or {}).get("winget_id") or "")
        if not ID_RE.fullmatch(wid):
            return {"ok": False, "message": "This is not a winget package ID."}
        fn = getattr(self.x, "check_winget", None)
        if not callable(fn):
            return {"ok": False, "message": "This agent can't check winget IDs yet."}
        r = fn(wid) or {}
        keep = ("found", "id", "name", "version", "publisher", "description", "homepage", "installer_type",
                "everyone", "person", "problem", "seconds", "exit_code", "publisher_url", "author", "license",
                "release_notes", "release_notes_url", "release_date", "moniker", "installed_name", "installed_version")
        details = {k: r[k] for k in keep if k in r and isinstance(r[k], (str, int, bool, type(None)))}
        limits = {"description": 2000, "release_notes": 2000}
        for k, v in list(details.items()):
            if isinstance(v, str):
                details[k] = v[:limits.get(k, 300)]
        if isinstance(r.get("tags"), list):
            details["tags"] = [str(t)[:40] for t in r["tags"] if isinstance(t, str)][:20]
        if details.get("installed_name"):
            details["installed_name"] = self._whole_name(details["installed_name"])
        details["suggestions"] = [{"name": str(x.get("name") or "")[:120], "id": str(x.get("id") or "")[:128],
                                   "version": str(x.get("version") or "")[:40]}
                                  for x in (r.get("suggestions") or []) if isinstance(x, dict)][:8]
        if r.get("output"):
            details["output"] = str(r["output"])[-1200:]
        for k in ("release_notes", "description"):         # the server keeps details up to 8000 characters
            while len(json.dumps(details)) > CHECK_DETAILS_MAX and len(details.get(k) or "") > 200:
                details[k] = details[k][:len(details[k]) * 2 // 3]
        out = {"ok": True, "details": details}
        if details.get("found"):
            msg = f"found {details.get('name') or wid} {details.get('version') or ''}".strip()
            logo = None
            try:
                logo = self._check_logo(details)
            except Exception:  # noqa: BLE001 - no logo is fine: IT can choose a picture
                log.exception("The logo of %s could not be read", wid)
            if logo:
                out["logo"] = logo
        else:
            msg = r.get("message") or "winget has no package with this ID"
        out["message"] = f"{wid}: {msg}"[:300]
        return out

    def _whole_name(self, name: str) -> str:
        """A name winget shortened ("Microsoft Visual C++ 2015-2022 Redis..."), made whole from Windows' list of
        installed apps when one entry fits."""
        name = str(name or "").strip()
        if not name.endswith("\u2026"):
            return name[:120]
        head = name.rstrip("\u2026").strip().lower()
        hits = sorted({str(a.get("name") or "") for a in (self.machine or {}).values()
                       if str(a.get("name") or "").lower().startswith(head)})
        return (hits[0] if len(hits) == 1 else name.rstrip("\u2026").strip())[:120]

    def _check_logo(self, details: dict) -> dict | None:
        """The app's logo for Check: its own icon when it is installed here (a program for everyone, one in a
        person's own profile, or an app package like Claude), else its website's picture."""
        names = [" ".join(str(details.get(k) or "").split()).lower() for k in ("installed_name", "name")]
        names = [n for i, n in enumerate(names) if n and n not in names[:i]]
        keys: list[str] = []
        for name in names:
            keys += [k for k, a in (self.machine or {}).items() if str(a.get("name") or "").lower() == name]
        try:
            cands = self.icon_candidates()            # also the people's own apps and the app packages
        except Exception:  # noqa: BLE001 - the programs for everyone are still looked at
            cands = {}
        keys += [cands[n][1] for n in names if n in cands]
        for k in list(dict.fromkeys(keys))[:4]:
            png = self._installed_icon(k)
            if png:
                return {"mime": "image/png", "b64": base64.b64encode(png).decode("ascii"),
                        "from": "the app installed on this laptop"}
        sites = [str(details.get(k) or "") for k in ("homepage", "publisher_url")]
        fn = getattr(self.x, "website_logo", None) or logos.from_website
        t0 = time.monotonic()
        found = fn([u for u in sites if u])
        if found:
            log.info("Logo for Check from %s in %.0f s", found.get("from"), time.monotonic() - t0)
        return logos.as_answer(found)

    def _installed_icon(self, key: str) -> bytes | None:
        """The icon Windows shows for an installed app (Settings, Apps), as a PNG of up to 256 x 256: read with the
        IO Store app's icon reader (appicons.py), which sits next to the agent."""
        fn = getattr(self.x, "installed_icon", None)
        if callable(fn):
            return fn(key)
        try:
            return _appicons().png_for(key, None, 256)[0]
        except Exception:  # noqa: BLE001 - not on Windows, or the icon can't be read
            return None

    # ------------------------------------------------------------------ an app that is not in the IO Store: update it
    def _other_update(self, job: dict) -> dict:
        """winget upgrade of an app that is not in the IO Store: as SYSTEM for an app installed for everyone, by the
        person's IO Store app (as them) for an app in their own profile."""
        p = job.get("payload") or {}
        wid = str(p.get("winget_id") or "")
        if not ID_RE.fullmatch(wid):
            return {"ok": False, "message": "This is not a winget package ID."}
        name = str(p.get("name") or wid)
        scope = "user" if p.get("scope") == "user" else "machine"
        key = self.progress_key(job)
        started = time.monotonic()
        if scope == "user":
            res = self.for_person(job, "upgrade")      # never Windows' admin window (for_person)
            if res.get("moved"):
                scope = "machine"
        else:
            fn = getattr(self.x, "upgrade_winget", None)
            if not callable(fn):
                return {"ok": False, "message": f"{name}: this agent can't update apps that are not in the IO Store."}
            self._set_progress(key, "Getting ready", now=True)
            res = self._call(fn, wid, on_progress=lambda text: self._set_progress(key, text))
        self.agent.next["apps"] = 0.0      # list the apps again soon, so the panel shows the new version
        out = {"ok": bool(res.get("ok")), "exit_code": res.get("exit_code"),
               "message": f"{name}: {res.get('message')}"[:500],
               "details": {"output": str(res.get("output") or "")[-1800:], "scope": scope,
                           "seconds": int(time.monotonic() - started)}}
        if isinstance(res.get("exit_code"), int):
            out["details"]["code_hex"] = hex_code(res["exit_code"])
        for k in ("problem", "command"):
            if isinstance(res.get(k), str) and res[k]:
                out["details"][k] = res[k][:300]
        if res.get("steps"):
            out["details"]["steps"] = [x for x in res["steps"] if isinstance(x, dict)][:8]
        if res.get("moved"):
            out["details"]["moved"] = True             # installed for everyone (no admin window)
            if res.get("own_copy_left"):
                out["details"]["own_copy_left"] = True
        if out["ok"]:
            sid = str(p.get("user_sid") or "") if p.get("scope") == "user" else ""
            self._drop_other(wid, sid, str(p.get("from") or ""))
            self._note_updated(wid, sid, str(p.get("from") or ""), str(p.get("to") or ""), name)
        return out

    # ------------------------------------------------------------------ updates that wait for the app to close
    @staticmethod
    def is_update(job: dict) -> bool:
        """An update of an app that is installed here (an IO Store app's update, or an app's that is not in the
        IO Store): it waits while the app is open."""
        pl = job.get("payload") or {}
        return job.get("kind") == "other_update" or (job.get("kind") == "install" and isinstance(pl.get("update"), dict))

    def _job_sid(self, job: dict) -> str:
        pl = job.get("payload") or {}
        if pl.get("scope") != "user":
            return ""
        return str(pl.get("user_sid") or self._signed_in_sid() or "").lower()

    def job_entries(self, job: dict) -> list[str]:
        """The app's entries in Windows' list (keys) that a job updates: for everyone, or in the person's profile."""
        pl = job.get("payload") or {}
        sid = self._job_sid(job)
        if job.get("kind") == "other_update":
            key, _e = self._entry_for(str(pl.get("name") or ""), str(pl.get("from") or ""), sid)
            return [key] if key else []
        a = next((x for x in self.catalog() if x.get("id") == pl.get("app_id")), None)
        if a is None:
            return []
        e = self.entries(a, sid or None) or {}
        return [k for k in (e.get("user") if sid else e.get("machine")) or [] if isinstance(k, str)]

    def job_folders(self, job: dict) -> list[str]:
        """The folders the app's programs run from (openapps.folders_of)."""
        sid = self._job_sid(job)
        machine = self.machine_all() if hasattr(self, "machine_all") else (self.machine or {})
        own = self.apps_of(sid) if sid else {}
        found: list[str] = []
        for key in self.job_entries(job):
            entry = dict(own.get(key) or machine.get(key) or {})
            values: dict = {}
            if re.match(r"^(m64|m32|u):", key) and ":pkg:" not in key:
                try:
                    values, _sid = _appicons()._entry(key, None)
                except Exception:  # noqa: BLE001 - its entry could not be read: its record still counts
                    values = {}
            elif not entry.get("root"):
                try:
                    from .appmods import app_module
                    entry["root"] = app_module("apppackages").root_for(key, None)
                except Exception:  # noqa: BLE001 - an app package whose folder can't be read
                    pass
            for f in openapps.folders_of(values, entry):
                if f.lower() not in (x.lower() for x in found):
                    found.append(f)
        return found[:openapps.FOLDERS_MAX]

    def open_programs(self, job: dict, folders: list[str] | None = None) -> list[dict]:
        """The programs of the app a job updates that people have open now ([] when none, or unknown)."""
        fn = getattr(self.x, "programs_in", None)
        if not callable(fn):
            return []
        try:
            folders = self.job_folders(job) if folders is None else folders
            return [p for p in (fn(folders) if folders else []) or [] if isinstance(p, dict)]
        except Exception:  # noqa: BLE001 - not known: the update runs, and winget says when the app is in use
            log.debug("Open programs of job %s not read", job.get("id"), exc_info=True)
            return []

    def _waits(self) -> dict:
        w = self.state.get("close_waits")
        return w if isinstance(w, dict) else {}

    def close_wait_ids(self) -> list[int]:
        """The jobs kept here until their app is closed (the server does not fail them when the agent restarts)."""
        return [int(k) for k in self._waits() if str(k).isdigit()]

    def _hold(self, job: dict, programs: list[dict], in_use: bool = False) -> dict | None:
        """Keep an update until its app is closed: told to the server, shown in the IO Store app. in_use: winget
        said the app is in use (tried again after IN_USE_RETRY_MINUTES); None when it was tried often enough."""
        pl = job.get("payload") or {}
        jid = str(job.get("id"))
        name = str(pl.get("name") or pl.get("winget_id") or "The app")
        first = False
        with self.agent.state_lock:
            waits = self.state.setdefault("close_waits", {})
            rec = waits.get(jid)
            if not isinstance(rec, dict):
                first = True
                upd = pl.get("update") if isinstance(pl.get("update"), dict) else {}
                rec = {"job": job, "since": _iso(), "name": name[:120], "ui": self.progress_key(job),
                       "sid": self._job_sid(job), "auto": bool(upd.get("auto") or pl.get("auto")), "tries": 0}
            if in_use:
                rec["tries"] = int(rec.get("tries") or 0) + 1
                if rec["tries"] > IN_USE_TRIES:
                    waits.pop(jid, None)
                    rec = None
                else:
                    rec["retry_utc"] = _iso(_now() + timedelta(minutes=IN_USE_RETRY_MINUTES))
            if rec is not None:
                rec["programs"] = openapps.names_of(programs) or rec.get("programs") or []
                rec["queued"] = False
                close = rec.get("close") if isinstance(rec.get("close"), dict) else None
                if close and not close.get("forced") and programs:
                    close["still_open"] = rec["programs"]   # Close and update did not close it (it may ask to save)
                waits[jid] = rec
        self.agent._save_state()
        if rec is None:
            log.info("Update of %s: winget still says it is in use after %d tries", name, IN_USE_TRIES)
            return None
        if first:
            log.info("Update of %s waits until it is closed (%s)", name,
                     ", ".join(rec["programs"]) if rec["programs"] else "winget says it is in use")
            self.answer(f"/api/agent/jobs/{int(job['id'])}/waiting",
                        {"app": name[:120], "programs": rec["programs"], "in_use": in_use})
        self._tell_app()
        return {"ok": None, "waiting": True, "message": f"{name}: waits until it is closed"}

    def _release(self, jid: str) -> None:
        """The app was closed: the update runs now."""
        with self.agent.state_lock:
            rec = self._waits().get(jid)
            if not isinstance(rec, dict) or rec.get("queued"):
                return
            rec["queued"] = True
            job = rec.get("job") or {}
        self.agent._save_state()
        pl = job.get("payload") or {}
        log.info("%s was closed: its update runs now", rec.get("name"))
        self.waiting[int(jid)] = self._waiting_entry(job)
        self.jobs.put(job)
        self._tell_app()

    def _wait_over(self, job: dict, result: dict) -> None:
        """An update that waited for its app has ended: the person's IO Store app opens the app again."""
        with self.agent.state_lock:
            rec = self._waits().pop(str(job.get("id")), None)
        self.agent._save_state()
        if isinstance(rec, dict):
            self.close_done[int(job["id"])] = {"ok": bool(result.get("ok")), "mono": time.monotonic(),
                                               "name": str(rec.get("name") or "")}

    def _if_open(self) -> int | None:
        """IT's rule for an app that stays open: None (wait until it is closed), or the days after which it is
        closed (with a warning first)."""
        u = self.policy.get("updates") if isinstance(self.policy.get("updates"), dict) else {}
        d = u.get("close_after_days")
        if u.get("if_open") == "close" and isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= 30:
            return d
        return None

    def close_waits_round(self) -> None:
        """Every CLOSE_CHECK_SECONDS: an update whose app was closed runs now; one that waited too long ends; at
        IT's deadline the app is closed (people are warned first, their IO Store app closes it; else the agent)."""
        waits = {k: v for k, v in self._waits().items() if isinstance(v, dict)}
        if not waits:
            return
        now = _now()
        days = self._if_open()
        busy = {(self.current or {}).get("id")} | set(self.waiting)
        changed = False
        for jid, rec in waits.items():
            job = rec.get("job") or {}
            if rec.get("queued") or job.get("id") in busy:
                continue
            name = str(rec.get("name") or "The app")
            since = _parse(rec.get("since")) or now
            if now - since > timedelta(days=CLOSE_WAIT_DAYS):
                with self.agent.state_lock:
                    self._waits().pop(jid, None)
                self.agent._save_state()
                log.warning("Update of %s ended: the app stayed open for %d days", name, CLOSE_WAIT_DAYS)
                self.answer(f"/api/agent/jobs/{int(job['id'])}/result", {
                    "ok": False, "message": f"{name}: not updated, it stayed open for {CLOSE_WAIT_DAYS} days. Close it "
                                            "and update it again.",
                    "details": {"problem": "app_open", "scope": "user" if rec.get("sid") else "machine"}})
                changed = True
                continue
            programs = self.open_programs(job)
            if not programs:
                retry = _parse(rec.get("retry_utc"))
                if retry is None or now >= retry:
                    self._release(jid)
                continue
            names = openapps.names_of(programs)
            close = rec.get("close") if isinstance(rec.get("close"), dict) else None
            with self.agent.state_lock:
                if names != rec.get("programs"):
                    rec["programs"] = names
                    changed = True
                if close and not close.get("forced") and not close.get("still_open") and \
                        now - (_parse(close.get("utc")) or now) > timedelta(seconds=CLOSE_ASK_SECONDS):
                    close["still_open"] = names            # their IO Store app did not close it
                    changed = True
                if days and now >= since + timedelta(days=days) and not (close and close.get("forced")):
                    at = now + timedelta(minutes=CLOSE_WARN_MINUTES)
                    rec["close"] = close = {"forced": True, "utc": _iso(now), "at": _iso(at), "token": f"{jid}#f",
                                            "by": "IT"}
                    log.warning("Update of %s: open for %d days, IT's deadline: it is closed at %s", name, days,
                                _iso(at))
                    changed = True
            if close and close.get("forced") and now >= (_parse(close.get("at")) or now) + \
                    timedelta(seconds=CLOSE_GRACE_SECONDS):
                stop = getattr(self.x, "stop_process", None)
                ended = [p for p in programs if callable(stop) and stop(int(p.get("pid") or 0))]
                log.warning("Update of %s: IT's deadline passed; the agent ended %d of its programs", name, len(ended))
        if changed:
            self.agent._save_state()
            self._tell_app()

    def close_waits_for(self, sid: str) -> dict:
        """For the IO Store app: the updates waiting for an app to close that this person sees (for everyone, or in
        their own profile), by what the page knows them by (an IO Store app's id, or other_key)."""
        me = (sid or "").lower()
        days = self._if_open()
        out = {}
        for jid, rec in self._waits().items():
            if not isinstance(rec, dict) or (rec.get("sid") and rec.get("sid") != me):
                continue
            close = rec.get("close") if isinstance(rec.get("close"), dict) else {}
            since = _parse(rec.get("since"))
            out[rec.get("ui")] = {
                "job_id": int(jid), "since_utc": rec.get("since"), "programs": list(rec.get("programs") or []),
                "updating": bool(rec.get("queued")),
                "closing": bool(close) and not close.get("still_open") and not close.get("forced") and
                (close.get("by") == me),
                "still_open": list(close.get("still_open") or []),
                "close_at": close.get("at") if close.get("forced") else None,
                "deadline_utc": _iso(since + timedelta(days=days)) if days and since else None,
                "in_use": bool(rec.get("retry_utc")) and not rec.get("programs"), "auto": bool(rec.get("auto")),
                # Cancel (rc.39): the person may drop an update that waits for its app, unless IT started it
                "can_cancel": not rec.get("queued") and
                str(((rec.get("job") or {}).get("payload") or {}).get("by") or "") != "it"}
        return out

    def close_now_for(self, sid: str) -> list[dict]:
        """For the person's IO Store app (the small icon next to the clock): apps to close for an update now,
        because they clicked Close and update, or at IT's deadline (with the time to warn them first)."""
        me = (sid or "").lower()
        out = []
        for jid, rec in self._waits().items():
            close = rec.get("close") if isinstance(rec, dict) and isinstance(rec.get("close"), dict) else None
            if not close or rec.get("queued") or (rec.get("sid") and rec.get("sid") != me):
                continue
            if not close.get("forced") and (close.get("by") != me or close.get("still_open")):
                continue
            job = rec.get("job") or {}
            out.append({"job_id": int(jid), "token": str(close.get("token") or ""), "name": rec.get("name") or "",
                        "folders": self.job_folders(job), "forced": bool(close.get("forced")),
                        "at": close.get("at") if close.get("forced") else None})
        return out

    def close_done_for(self, sid: str) -> list[dict]:
        """Updates that waited for their app and have ended (the person's IO Store app opens the app again)."""
        now = time.monotonic()
        for jid in [j for j, d in self.close_done.items() if now - d["mono"] > CLOSE_DONE_SECONDS]:
            self.close_done.pop(jid, None)
        return [{"job_id": jid, "ok": d["ok"], "name": d["name"]} for jid, d in self.close_done.items()]

    def ask_close(self, job_id, sid: str) -> dict:
        """The person clicked Close and update: their IO Store app closes the app now (the normal way, so it can
        ask to save work), the update runs, and the app opens again."""
        me = (sid or "").lower()
        jid = str(job_id)
        with self.agent.state_lock:
            rec = self._waits().get(jid)
            if not isinstance(rec, dict) or (rec.get("sid") and rec.get("sid") != me):
                return {"ok": False, "code": "gone", "error": "This update is not waiting any more."}
            if rec.get("queued"):
                return {"ok": True, "updating": True}
            n = int(rec.get("asks") or 0) + 1
            rec["asks"] = n
            close = rec.get("close") if isinstance(rec.get("close"), dict) else None
            if not (close and close.get("forced")):
                rec["close"] = {"forced": False, "by": me, "utc": _iso(), "token": f"{jid}#{n}"}
            job = rec.get("job") or {}
        self.agent._save_state()
        if not self.open_programs(job):              # it was closed in the meantime
            self._release(jid)
            return {"ok": True, "updating": True}
        log.info("%s: Close and update asked", rec.get("name"))
        self._tell_app()
        return {"ok": True}

    def closed_for_close(self, job_id, token: str, still_open: list, sid: str) -> dict:
        """The person's IO Store app closed the app (or could not: still_open, it may ask to save work)."""
        jid = str(job_id)
        with self.agent.state_lock:
            rec = self._waits().get(jid)
            close = rec.get("close") if isinstance(rec, dict) and isinstance(rec.get("close"), dict) else None
            if not close or close.get("token") != token:
                return {"ok": False, "code": "gone", "error": "This update is not waiting any more."}
            names = [str(x)[:80] for x in (still_open or []) if isinstance(x, str)][:5]
            if names and not close.get("forced"):
                close["still_open"] = names
            close["done_by"] = (sid or "").lower()
        self.agent._save_state()
        self.close_next = 0.0                       # looked at now: the update runs once the app is closed
        self._tell_app()
        return {"ok": True}

    # ------------------------------------------------------------------ check
    def _check(self, job: dict) -> dict:
        from . import VERSION
        try:
            account = self.x.running_as()
        except Exception as exc:  # noqa: BLE001
            account = f"unknown ({exc})"
        try:
            wg = self.x.winget_version() or "not found"
        except Exception as exc:  # noqa: BLE001
            wg = f"not usable ({exc})"[:120]
        a = self.admin()
        details = {"agent_version": VERSION, "running_as": account, "winget": wg,
                   "admin_time_running": bool(a), "policy_version": self.policy.get("version"),
                   "answers_waiting": len(self.state.get("pending_answers") or []),
                   "winget_list_update_seconds": self.warm.get("seconds")}
        return {"ok": True, "message": f"agent {VERSION} running as {account}, winget {wg}", "details": details}
