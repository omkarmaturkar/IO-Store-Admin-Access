"""What the IO Store app on this laptop may ask the agent (over the local pipe, see pipe.py).

The app runs as the person signed in, without admin rights. The pipe tells the agent which Windows
account is asking (pipe.py reads it from Windows, never from the request), so:

    - every request to IT is sent in that person's name (their work account), signed with the laptop key
    - admin time is shown to, and can be ended early by, only the person who has it
    - the app never sees the laptop key, the server address or other people's requests

Questions the app can ask ("op"):

    hello           agent version, laptop name, who is asking
    status          hello + admin time (yours), the program rules, whether the server answered lately
    store           the IO Store apps (kept 15 seconds, or 2 with "fresh"; the last list is shown when the server
                    is away), each with: installed (true/false, from this laptop's installed-apps list), busy
                    ("installing" / "uninstalling"), can_uninstall, and how the last install or uninstall ended;
                    and "others": the apps that are not in the IO Store with a newer version here (for everyone,
                    and in your own profile), with IT's rule for them
    update_other    update apps that are not in the IO Store (Update, Update all on the Updates page): no approval,
                    no admin rights (an app for everyone is updated by the agent as SYSTEM, one in your own profile
                    by your IO Store app as you)
    person_updates  your IO Store app read which apps in your own profile have a newer version (winget, as you)
    icon            one app icon (downloaded once, checked against its fingerprint, then kept)
    requests        your requests on this laptop in the last 30 days, and how often you may still ask for
                    admin time today
    request_app     install an app (right away when it needs no approval, otherwise IT decides)
    uninstall       uninstall an IO Store app (no approval; runs as SYSTEM, so no admin prompt), unless IT
                    marked the app as one only IT may uninstall
    request_admin   ask IT for admin time (15 or 30 minutes, from the server's rules) with a reason; at most 5
                    times a day per person (the server counts; IT can allow one person more)
    suggest         suggest an app that is not in the IO Store yet
    cancel          cancel one of your requests that IT has not decided yet
    end_admin       end your admin time now
    wait            answered as soon as something changes for the people on this laptop (IT decided, an app
                    installed, admin time started or ended, the IO Store changed), or after about 25 seconds;
                    the app asks again at once, so it shows changes within a second

Answers are {"ok": true, ...} or {"ok": false, "error": "<plain words for the person>", "code": "..."}.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import threading
import time

from . import VERSION, laptopprefs
from .client import ServerError
from .wingettext import version_newer

log = logging.getLogger("iostore.app")

USER_SID = re.compile(r"^S-1-(5-21|12-1)-[0-9-]+$")
WINGET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$")   # as work.ID_RE
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
STORE_SECONDS = 15                # a change IT makes in the panel shows in the app within seconds
REQUESTS_SECONDS = 10
FRESH_SECONDS = 2
WRITES_PER_WINDOW = 10            # requests to IT per person ...
WRITE_WINDOW_SECONDS = 300        # ... in 5 minutes
WAIT_SECONDS = 25.0
ICON_MAX_BYTES = 600 * 1024
ICON_KEEP = 300

APP_KEYS = ("id", "name", "publisher", "description", "category", "version", "needs_approval", "icon_sha256",
            "installs", "added_utc", "file_size", "whats_new")
MANY_MAX = 20                     # apps in one "Install selected", "Update all" or "Put back all"
HEALTH_RECHECK_SECONDS = 30       # "Check again" on the My laptop page at most this often
LIBRARY_SECONDS = 30
WARM_APP_SECONDS = 12 * 60        # the IO Store window brings winget's package list up to date at most this often
                                  # (winget itself does it before an install when the list is 15 minutes old)
UPDATE_ASK_SECONDS = 2 * 60       # Check now on the Updates page asks winget at most this often
PERSON_LIST_MAX = 256 * 1024      # what winget list printed for the person (the end is kept)
EXPORT_MAX = 2 * 1024 * 1024      # winget export's JSON for the person (whole IDs of shortened rows)
ROW_KEYS = ("id", "kind", "store_app_id", "app_name", "minutes_asked", "minutes_given", "reason", "status",
            "status_text", "ok", "result", "job_status", "created_utc", "decided_utc", "decision_note", "entry_key",
            "source", "ticket", "why", "retry", "fixed")

TEXT_OFFLINE = ("The IO Store server can't be reached right now. Check your internet connection and try again "
                "in a minute.")
# why the server cannot be reached (netcheck.py), in words for the person. "office" uses the message IT set in
# the panel (sent with each heartbeat and kept), so a change there reaches every laptop.
TEXT_NET = {
    "offline": ("This laptop is not connected to any network. Connect to Wi-Fi or a network cable. Outside the "
                "office, also connect to the company VPN."),
    "down": "The IO Store server is not answering right now. Try again in a few minutes. If it keeps happening, tell IT.",
    "tls": ("This laptop does not trust the IO Store server's certificate, so it does not connect to it. "
            "Please tell IT."),
}
TITLE_NET = {"office": "Not connected to the office network", "offline": "No network connection",
             "down": "IO Store server not answering", "tls": "Connection not trusted"}
DEFAULT_OFFICE = ("You are not connected to the office network. If you are working from home or outside the "
                  "office, connect to the company VPN, then press Try again.")
TEXT_NOT_REGISTERED = "This laptop is not connected to IT yet. Please tell IT."
TEXT_JOIN_WAITING = ("This laptop is waiting for IT to allow it. It connects by itself within a few minutes after IT "
                     "does; there is nothing to do here.")
TEXT_JOIN_REFUSED = "IT has not allowed this laptop to use the IO Store. Please tell IT if you need it."
TEXT_REFUSED = "The IO Store server does not accept this laptop at the moment. Please tell IT."
TEXT_SERVER = "The IO Store server had a problem. Try again in a few minutes."
TEXT_INTERNAL = "Something went wrong in the IO Store service on this laptop. Try again; if it keeps happening, tell IT."
TEXT_NO_WORK_ACCOUNT = ("Your Windows account is not an Info Origin work account, so it can't send requests to IT. "
                        "Sign in to Windows with your work account.")


class AppError(Exception):
    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.message, self.code = message, code


def _text(value, max_len: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise AppError("Please type plain text.", "bad_text")
    return " ".join(value.split())[:max_len]


def newer(store_version: str, installed_version: str) -> bool:
    """Whether the version IT put in the IO Store is newer than the one Windows lists ("24.09" > "24.08.00.0").
    Only numbers count; when either has none, it is not newer (no Update button for a version nobody can read)."""
    return version_newer(store_version, installed_version)


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mime(raw: bytes) -> str:
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if raw[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    if raw[:4] == b"\x00\x00\x01\x00":
        return "image/x-icon"
    return ""


def _row(r: dict) -> dict:
    return {k: r.get(k) for k in ROW_KEYS}


def _app(a: dict) -> dict | None:
    if not isinstance(a, dict) or _int(a.get("id")) is None or not isinstance(a.get("name"), str):
        return None
    out = {k: a.get(k) for k in APP_KEYS}
    out["needs_approval"] = bool(out["needs_approval"])
    sha = str(out.get("icon_sha256") or "").lower()
    out["icon_sha256"] = sha if SHA_RE.match(sha) else None
    for k in ("publisher", "description", "category", "version"):
        out[k] = str(out[k] or "")[:2000]
    # for the app's Popular and New rows and its details page (an older server sends none of them)
    out["installs"] = max(0, _int(out.get("installs")) or 0)
    out["added_utc"] = str(out.get("added_utc") or "")[:40]
    size = _int(out.get("file_size"))
    out["file_size"] = size if size is not None and size >= 0 else None
    notes = out.get("whats_new") if isinstance(out.get("whats_new"), str) else ""
    out["whats_new"] = "\n".join(" ".join(line.split()) for line in notes.replace("\r\n", "\n").split("\n")).strip()[:2000]
    out["can_uninstall"] = a.get("user_can_uninstall") is not False
    out["testing"] = a.get("testing") is True          # being tested by IT: only test laptops see it
    out["for_person"] = a.get("for_person") is True    # installs only for the person who asks (into their profile)
    out["detect"] = [str(d)[:120] for d in (a.get("detect") or []) if isinstance(d, str)][:5]   # kept in the agent
    out["winget_id"] = str(a.get("winget_id") or "")[:128]     # kept in the agent only (see _for_app)
    out["from_file"] = a.get("source") == "file"         # kept in the agent: an installer file's update is IT's version
    # how a newer version reaches this laptop (updates.py on the server); an older server sends none: Update button
    out["updates"] = a.get("updates") if a.get("updates") in ("auto", "person", "hold", "self") else "person"
    ro = a.get("rollout") if isinstance(a.get("rollout"), dict) else None
    out["rollout"] = {"version": str(ro.get("version") or "")[:60], "when_utc": str(ro.get("when_utc") or "")[:40],
                      "stopped": ro.get("stopped") is True} if ro else None
    return out


def health_items(h: dict) -> dict:
    """The laptop's health as the My laptop page shows it: each part is good, warn (something to do) or bad, with
    what to do in plain words. Parts the agent could not read are left out."""
    items = []

    def add(key, title, state, text, todo=""):
        items.append({"key": key, "title": title, "state": state, "text": text, "todo": todo})
    d = h.get("defender") if isinstance(h.get("defender"), dict) else None
    if d and d.get("on") is not None:
        upd = str(d.get("updated") or "")
        add("defender", "Microsoft Defender", "good" if d.get("on") else "bad",
            ("On" + (f", updated {upd}" if upd else "")) if d.get("on") else "Off",
            "" if d.get("on") else "Open Windows Security, Virus and threat protection, and turn on Real-time "
            "protection. If you can't, contact IT.")
    b = h.get("bitlocker") if isinstance(h.get("bitlocker"), dict) else None
    if b and b.get("on") is not None:
        status = str(b.get("status") or "").lower()
        paused = bool(b.get("on")) and ("suspend" in status or "pause" in status)
        add("bitlocker", "BitLocker (disk encryption)", "warn" if paused else ("good" if b.get("on") else "bad"),
            ("Paused" if paused else "On") if b.get("on") else "Off",
            "Restart the laptop: protection comes back after a restart." if paused else
            ("" if b.get("on") else "The disk is not encrypted. Contact IT to turn BitLocker on."))
    f = h.get("firewall") if isinstance(h.get("firewall"), dict) else None
    if f and f.get("on") is not None:
        # rc.37: another company's firewall program that protects the laptop is named (Windows Security knows it)
        others = [str(x) for x in (f.get("others") or []) if str(x).strip()]
        prof = f.get("profiles") if isinstance(f.get("profiles"), dict) else {}
        by_other = bool(f.get("on")) and bool(others) and not all(v is True for v in prof.values())
        add("firewall", "Firewall" if by_other else "Windows Firewall", "good" if f.get("on") else "bad",
            ("On (" + ", ".join(others) + ")") if by_other else ("On" if f.get("on") else "Off"),
            "" if f.get("on") else "Open Windows Security, Firewall and network protection, and turn it on. If you "
            "can't, contact IT.")
    free, total = h.get("disk_free_gb"), h.get("disk_total_gb")
    if isinstance(free, int) and isinstance(total, int) and total > 0:
        low = free < 10 or free * 100 < total * 8
        add("disk", "Disk space", "warn" if low else "good", f"{free} GB free of {total} GB",
            "Empty the Recycle Bin and remove big files you don't need: installs can fail when the disk is "
            "nearly full." if low else "")
    boot = str(h.get("last_boot_utc") or "")
    try:
        from datetime import datetime, timezone
        when = datetime.strptime(boot[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) if boot else None
    except ValueError:
        when = None
    if when is not None:
        days = (datetime.now(timezone.utc) - when).days
        add("restart", "Last restart", "warn" if days >= 7 else "good",
            "Today" if days < 1 else ("1 day ago" if days == 1 else f"{days} days ago"),
            "Restart the laptop at least once a week, so Windows updates can finish." if days >= 7 else "")
    if h.get("windows"):
        add("windows", "Windows", "good", f"{h.get('windows')}" + (f" (build {h.get('build')})" if h.get("build") else ""))
    return {"items": items, "read": bool(items)}


class AppApi:
    def __init__(self, agent, work):
        self.agent = agent
        self.work = work
        self.lock = threading.Lock()
        self.icon_lock = threading.Lock()
        self._store: tuple[float, list[dict] | None] = (0.0, None)
        self._other_rules: dict = {}       # IT's rule for apps that are not in the IO Store, from the server
        self._requests: dict[str, tuple[float, list[dict], dict | None]] = {}
        self._writes: dict[str, list[float]] = {}
        self.icon_dir = agent.files.dir / "icons"
        self.changes = threading.Condition()
        self.version = 1
        self.store_version = 1

    # ------------------------------------------------------------------ telling the app at once
    def bump(self, store: bool = False) -> None:
        with self.changes:
            self.version += 1
            if store:
                self.store_version = self.version
            self.changes.notify_all()

    def server_changed(self, store: bool = False) -> None:
        """The server said something changed for this laptop: forget what was kept, and tell the app."""
        with self.lock:
            self._requests.clear()
            if store:
                self._store = (0.0, self._store[1])
        self.bump(store)

    # ------------------------------------------------------------------ entry point
    def handle(self, request: dict, caller: dict) -> dict:
        """One question from the app. `caller` comes from Windows (pipe.py): sid, account, upn, display_name."""
        op = request.get("op") if isinstance(request, dict) else None
        data = request.get("data") if isinstance(request, dict) and isinstance(request.get("data"), dict) else {}
        fn = OPS.get(op) if isinstance(op, str) else None
        if fn is None:
            return {"ok": False, "error": "The IO Store app asked something this agent does not know. "
                                          "Update the app.", "code": "bad_op"}
        if not USER_SID.match(str(caller.get("sid") or "")):
            return {"ok": False, "error": "Only a person signed in to this laptop can use the IO Store.",
                    "code": "not_a_person"}
        keeper = getattr(self.agent, "keeper", None)
        if keeper is not None:
            keeper.contact(str(caller["sid"]))       # this person's app is running (appkeeper.py)
        try:
            out = fn(self, data, caller)
        except AppError as exc:
            return {"ok": False, "error": exc.message, "code": exc.code}
        except ServerError as exc:
            note = getattr(self.agent, "note_failure", None)
            if note is not None and (exc.code in ("network", "tls") or exc.status >= 500):
                note(exc)
            return self._server_error(exc)
        except Exception:  # noqa: BLE001 - the app always gets an answer
            log.exception("IO Store app request %s failed", op)
            return {"ok": False, "error": TEXT_INTERNAL, "code": "internal"}
        out["ok"] = True
        return out

    def notice(self) -> dict:
        n = (getattr(self.agent, "state", None) or {}).get("notice")
        return dict(n) if isinstance(n, dict) else {}

    def net_status(self) -> dict:
        """The connection as the app shows it: state, title and text (None when connected)."""
        net = self.agent.net() if hasattr(self.agent, "net") else {}
        state = net.get("state") or "unknown"
        if state in ("ok", "unknown"):
            return {"state": state, "since_utc": net.get("since_utc"), "title": None, "text": None}
        text = (self.notice().get("offline_message") or DEFAULT_OFFICE) if state == "office" else TEXT_NET.get(state)
        return {"state": state, "since_utc": net.get("since_utc"), "checked_utc": net.get("checked_utc"),
                "title": TITLE_NET.get(state), "text": text or TEXT_OFFLINE}

    def _server_error(self, exc: ServerError) -> dict:
        if exc.code in ("network", "tls"):
            net = self.net_status()
            return {"ok": False, "error": net.get("text") or TEXT_OFFLINE, "code": "offline",
                    "net": net.get("state")}
        if exc.code == "not_registered":
            return {"ok": False, "error": self._not_joined_text(), "code": "not_registered"}
        if exc.code in ("removed", "unknown_device", "bad_signature", "clock"):
            return {"ok": False, "error": TEXT_REFUSED, "code": "refused"}
        if exc.status == 429:
            return {"ok": False, "error": "Too many requests at once. Wait a minute and try again.", "code": "slow_down"}
        if exc.status >= 500 or exc.status == 0:
            return {"ok": False, "error": TEXT_SERVER, "code": "server"}
        # the server's own messages for people (for example "You already asked for ...") are shown as they are
        return {"ok": False, "error": str(exc.message)[:300], "code": str(exc.code)[:40]}

    # ------------------------------------------------------------------ helpers
    def _not_joined_text(self) -> str:
        """Why this laptop is not connected yet: waiting for IT, refused by IT, or not set up."""
        try:
            state = (self.agent.files.read_join() or {}).get("state")
        except Exception:  # noqa: BLE001
            state = None
        return {"waiting": TEXT_JOIN_WAITING, "refused": TEXT_JOIN_REFUSED}.get(state or "", TEXT_NOT_REGISTERED)

    def _client(self):
        client = self.agent.client
        if client is None:
            raise AppError(self._not_joined_text(), "not_registered")
        return client

    @staticmethod
    def _user(caller: dict) -> dict:
        upn = str(caller.get("upn") or "").strip().lower()
        if "@" not in upn:
            raise AppError(TEXT_NO_WORK_ACCOUNT, "no_work_account")
        return {"account": str(caller.get("account") or "")[:200], "sid": caller["sid"], "upn": upn[:200],
                "display_name": str(caller.get("display_name") or "")[:200]}

    def _limit(self, sid: str) -> None:
        now = time.monotonic()
        with self.lock:
            times = [t for t in self._writes.get(sid, []) if now - t < WRITE_WINDOW_SECONDS]
            if len(times) >= WRITES_PER_WINDOW:
                raise AppError("You sent many requests in the last few minutes. Wait a few minutes and try again.",
                               "slow_down")
            times.append(now)
            self._writes[sid] = times

    def _changed(self, sid: str) -> None:
        with self.lock:
            self._requests.pop(sid, None)

    def _laptop(self) -> str:
        return str(self.agent.files.config().get("name") or self.agent.device.get("name") or "")

    # ------------------------------------------------------------------ questions
    def op_hello(self, data: dict, caller: dict) -> dict:
        return {"agent_version": VERSION, "laptop": self._laptop(), "registered": self.agent.client is not None,
                "user": {"account": caller.get("account") or "", "display_name": caller.get("display_name") or "",
                         "upn": caller.get("upn") or "", "work_account": "@" in str(caller.get("upn") or "")}}

    def op_status(self, data: dict, caller: dict) -> dict:
        out = self.op_hello(data, caller)
        st = self.agent.state
        out["server"] = {"last_ok_utc": st.get("last_ok_utc"), "problem": bool(st.get("last_error"))
                         and (st.get("last_error") or "") > (st.get("last_ok_utc") or "")}
        out["net"] = self.net_status()
        n = self.notice()
        out["support"] = {k: str(n.get(k) or "") for k in ("support_email", "support_phone", "support_url")}
        a = self.work.admin()
        if a and a.get("sid") == caller["sid"]:
            out["admin"] = {"running": True, "started_utc": a.get("started_utc"), "ends_utc": a.get("ends_utc"),
                            "minutes": a.get("minutes"), "account": a.get("account"),
                            "changed_by": a.get("changed_by"), "changed_utc": a.get("changed_utc")}
        elif a:
            out["admin"] = {"running": False, "someone_else": True}
        else:
            out["admin"] = None
        last = st.get("admin_last") if isinstance(st.get("admin_last"), dict) else {}
        out["admin_last"] = ({"ended_utc": last.get("ended_utc"), "watch_until_utc": last.get("watch_until_utc")}
                             if last.get("sid") == caller["sid"] else None)
        pol = self.work.policy
        out["rules"] = {"watch_after_minutes": int(pol.get("watch_after_minutes") or 10),
                        "reset_tools": [str(x) for x in (pol.get("reset_tools") or [])][:20],
                        "admin_minutes": self._minutes(), "admin_warn_minutes": self._warn(),
                        "admin_close_at_end": pol.get("admin_close_at_end") is not False,
                        "requests": self._request_rules()}
        out["installing"] = bool(self.work.busy.startswith("install"))
        info = getattr(self.work, "restart_info", None)
        out["restart"] = info() if info else {"needed": False, "apps": [], "windows": False}
        notes = getattr(self.work, "uninstall_notes", None)
        out["uninstalls"] = notes() if notes else []
        upd_notes = getattr(self.work, "update_notes", None)
        out["updates_done"] = upd_notes(caller["sid"]) if callable(upd_notes) else []   # other apps you updated
        job_for = getattr(self.work, "person_job_for", None)
        out["person_job"] = job_for(caller["sid"]) if job_for else None   # an install the IO Store app does as you
        check_for = getattr(self.work, "person_check_for", None)
        out["person_check"] = check_for(caller["sid"]) if check_for else None   # read your own apps' updates now
        reg_for = getattr(self.work, "register_for", None)
        out["person_register"] = reg_for(caller["sid"]) if reg_for else []      # app packages IT installed for everyone
        # updates that wait for an app to close: what to close now (Close and update, IT's deadline), what ended
        # (the small icon next to the clock opens the app again), and the updates waiting (one notification each)
        now_for = getattr(self.work, "close_now_for", None)
        out["close_now"] = now_for(caller["sid"]) if callable(now_for) else []
        done_for = getattr(self.work, "close_done_for", None)
        out["close_done"] = done_for(caller["sid"]) if callable(done_for) else []
        waits_for = getattr(self.work, "close_waits_for", None)
        waits = waits_for(caller["sid"]) if callable(waits_for) else {}
        out["close_waits"] = [{"job_id": w["job_id"], "since_utc": w["since_utc"], "close_at": w["close_at"],
                               "auto": w.get("auto", False), "name": self._wait_name(ui)} for ui, w in waits.items()]
        return out

    def _wait_name(self, ui) -> str:
        """The name of an app whose update waits (its row in the Updates page)."""
        rec = next((r for r in (self.agent.state.get("close_waits") or {}).values()
                    if isinstance(r, dict) and r.get("ui") == ui), None)
        return _text((rec or {}).get("name"), 120)

    def op_close_for_update(self, data: dict, caller: dict) -> dict:
        """Close and update: the person's own IO Store app closes the app (the normal way, so it can ask to save
        work), the update runs, and the app opens again."""
        jid = data.get("job_id")
        if not isinstance(jid, int) or isinstance(jid, bool):
            raise AppError("Choose the update.", "bad_request")
        fn = getattr(self.work, "ask_close", None)
        r = fn(jid, caller["sid"]) if callable(fn) else {"ok": False, "code": "gone", "error": "Not possible here."}
        if not r.get("ok"):
            raise AppError(str(r.get("error") or "Not possible now."), str(r.get("code") or "gone"))
        self.bump(store=True)
        return {"updating": bool(r.get("updating"))}

    def op_closed_for_update(self, data: dict, caller: dict) -> dict:
        """The person's IO Store app closed the app for its update (still_open: programs it could not close)."""
        jid = data.get("job_id")
        if not isinstance(jid, int) or isinstance(jid, bool):
            raise AppError("Choose the update.", "bad_request")
        still = data.get("still_open") if isinstance(data.get("still_open"), list) else []
        fn = getattr(self.work, "closed_for_close", None)
        r = fn(jid, _text(data.get("token"), 40), still, caller["sid"]) if callable(fn) else {"ok": False}
        if not r.get("ok"):
            raise AppError(str(r.get("error") or "Not possible now."), str(r.get("code") or "gone"))
        self.bump(store=True)
        return {}

    def op_web_logo(self, data: dict, caller: dict) -> dict:
        """The picture an app's website gives, for an app with no icon in Windows (the agent fetched it): an app for
        everyone, an app package, or one of your own apps (not another person's)."""
        key = _text(data.get("key"), 260)
        m = re.match(r"^u:(s-1-[0-9-]{3,120}):", key, re.IGNORECASE)
        if not re.match(r"^(m64|m32|u|pkg|store):", key) or (m and m.group(1).lower() != caller["sid"].lower()):
            raise AppError("This is not an app of yours on this laptop.", "not_yours")
        fn = getattr(self.work, "web_logo", None)
        return dict(fn(key) if fn else {})

    def op_person_registered(self, data: dict, caller: dict) -> dict:
        """Your IO Store app added an app package that IT installed for everyone (or could not)."""
        fn = getattr(self.work, "register_done", None)
        family = _text(data.get("family"), 80)
        if fn is None or not re.fullmatch(r"[A-Za-z0-9.\-]{2,50}_[a-z0-9]{13}", family, re.IGNORECASE) or \
                not fn(caller["sid"], family, _text(data.get("token"), 100), data.get("ok") is True,
                       _text(data.get("message"), 300)):
            raise AppError("This app is not waiting to be added for you.", "no_register")
        return {"done": True}

    def op_person_updates(self, data: dict, caller: dict) -> dict:
        """Your IO Store app read which apps in your own profile have a newer version (winget, as you)."""
        fn = getattr(self.work, "person_updates_in", None)
        code = data.get("exit_code")
        got = {"token": _text(data.get("token"), 40),
               "exit_code": code if isinstance(code, int) and not isinstance(code, bool) else None,
               "list": str(data.get("list") or "")[-PERSON_LIST_MAX:], "export": str(data.get("export") or "")[:EXPORT_MAX],
               "no_winget": data.get("no_winget") is True}
        if fn is None or not fn(caller["sid"], got):
            raise AppError("This update check is not waiting for you.", "no_check")
        return {"done": True}

    # an app that installs only for the person who asks: their IO Store app (the small icon next to the clock) runs
    # winget as them and tells the agent how it goes. Only that person's own IO Store app can do it.
    def _person_job(self, data: dict, caller: dict, state: str, extra: dict | None = None) -> dict:
        jid = _int(data.get("id"))
        update = getattr(self.work, "person_job_update", None)
        if jid is None or update is None or not update(jid, caller["sid"], state, extra):
            raise AppError("This install is not waiting for you.", "no_job")
        stopping = getattr(self.work, "person_job_stopping", None)
        return {"done": True, "stop": bool(callable(stopping) and stopping(jid, caller["sid"]))}   # Cancel (rc.39)

    def op_open_target(self, data: dict, caller: dict) -> dict:
        """Open (rc.40): what the person's IO Store app starts for an installed app (it starts it as them, after its
        own check: an app package's app, or a shortcut in the Start menu). app_id: an IO Store app; key: an app on
        the Installed page (one this person can see)."""
        sid = caller["sid"]
        aid = _int(data.get("app_id"))
        if aid is not None and aid > 0:
            a = next((x for x in self.work.catalog() if x.get("id") == aid), None)
            if a is None:
                raise AppError("This app is not in the IO Store any more. Refresh the page.", "not_found")
            keys = self._open_keys(self.work.entries(a, sid))
            name = str(a.get("name") or "")
        else:
            key = str(data.get("key") or "").lower()
            mine = {str(x.get("key") or "").lower(): x for x in (self.work.laptop_apps(sid) or [])}
            if not key or key not in mine:
                raise AppError("This app is not on this laptop's list (any more). Refresh the page.", "not_installed")
            a, keys, name = mine[key], [key], str(mine[key].get("name") or "")
        if not keys:
            raise AppError(f"{name} is not installed on this laptop.", "not_installed")
        target = self._open_target(keys, a, sid)
        if not target:
            raise AppError(f"{name} has no app in the Start menu to open. Start it the way you usually do.", "no_open")
        return {"target": target, "name": name}

    def op_cancel_install(self, data: dict, caller: dict) -> dict:
        """Cancel (rc.39), like the Microsoft Store: stop the install or update of an app on this laptop. app_id: an
        IO Store app; winget_id (+ mine: the copy in your own profile): an app that is not in the IO Store."""
        aid = _int(data.get("app_id"))
        wid = data.get("winget_id")
        if aid is not None and aid > 0:
            key = aid
        elif isinstance(wid, str) and WINGET_ID.fullmatch(wid):
            key = self.work.other_key(wid, caller["sid"] if data.get("mine") is True else "")
        else:
            raise AppError("Choose the app.", "bad_request")
        fn = getattr(self.work, "cancel", None)
        if not callable(fn):
            raise AppError("This agent can't cancel installs. Update the IO Store.", "bad_op")
        user = self._user(caller)
        r = fn(key, caller["sid"], user["display_name"] or user["account"])
        if not r.get("ok"):
            raise AppError(str(r.get("error") or "It can't be cancelled now."), str(r.get("code") or "nothing"))
        log.info("Cancel pressed in the IO Store app by %s (%s): %s", user["account"], key, r.get("state"))
        self.bump(store=True)
        return {"state": str(r.get("state") or "")}

    def op_person_job_start(self, data: dict, caller: dict) -> dict:
        return self._person_job(data, caller, "running")

    def op_person_job_progress(self, data: dict, caller: dict) -> dict:
        return self._person_job(data, caller, "progress", {"text": _text(data.get("text"), 80)})

    def op_person_job_done(self, data: dict, caller: dict) -> dict:
        code = data.get("exit_code")
        steps = [{"step": _text(x.get("step"), 40), "seconds": max(0, min(_int(x.get("seconds")) or 0, 86400))}
                 for x in (data.get("steps") or []) if isinstance(x, dict)][:6]
        return self._person_job(data, caller, "done", {
            "exit_code": code if isinstance(code, int) and not isinstance(code, bool) else None,
            "output": _text(data.get("output"), 4000), "steps": steps, "no_winget": data.get("no_winget") is True})

    def _warn(self) -> int:
        w = self.work.policy.get("admin_warn_minutes")
        return w if isinstance(w, int) and not isinstance(w, bool) and 1 <= w <= 30 else 5

    def _request_rules(self) -> dict:
        """What IT set for requests (Settings, Requests in the panel), for the IO Store app's forms. The server
        checks every request again."""
        r = self.work.policy.get("requests") if isinstance(self.work.policy.get("requests"), dict) else {}
        w = r.get("window") if isinstance(r.get("window"), dict) else {}
        return {"window": {"open": w.get("open") is not False, "paused": bool(w.get("paused")),
                           "outside": bool(w.get("outside")), "text": _text(w.get("text"), 400)},
                "ticket": r.get("ticket") if r.get("ticket") in ("off", "optional", "required") else "off",
                "conduct": str(r.get("conduct") or "")[:2000] if isinstance(r.get("conduct"), str) else "",
                "conduct_version": _text(r.get("conduct_version"), 20)}

    @staticmethod
    def _extras(data: dict) -> dict:
        """The ticket number and "I accept IT's rules" from a request form."""
        out = {}
        if data.get("ticket") not in (None, ""):
            out["ticket"] = _text(data.get("ticket"), 40)
        if data.get("accepted") is True:
            out["accepted"] = True
            out["conduct_version"] = _text(data.get("conduct_version"), 20)
        return out

    def _minutes(self) -> list[int]:
        found = [m for m in (self.work.policy.get("admin_minutes") or [])
                 if isinstance(m, int) and not isinstance(m, bool) and 0 < m <= 480]
        return sorted(set(found)) or [15, 30]

    def op_store(self, data: dict, caller: dict) -> dict:
        warm = getattr(self.work, "warm_winget", None)
        if warm is not None:              # the window is open: an install may come, so winget's list gets ready now
            warm("the IO Store window is open", WARM_APP_SECONDS)
        with self.lock:
            when, apps = self._store
        keep = FRESH_SECONDS if data.get("fresh") is True else STORE_SECONDS
        if apps is not None and time.monotonic() - when < keep:
            return {"apps": self._for_app(apps, caller["sid"]), "updates": self.update_state(caller["sid"]),
                    "others": self._others(caller["sid"]), "recent": self._recent(caller["sid"])}
        try:
            answer = self._client().post("/api/agent/store", {})
        except ServerError as exc:
            if apps is not None and exc.code in ("network", "tls"):
                return {"apps": self._for_app(apps, caller["sid"]), "offline": True,   # the last list, while the server is away
                        "updates": self.update_state(caller["sid"]), "others": self._others(caller["sid"]),
                        "recent": self._recent(caller["sid"])}
            raise
        raw = answer.get("apps", [])
        apps = [a for a in (_app(x) for x in (raw if isinstance(raw, list) else [])) if a]
        other = answer.get("other_updates") if isinstance(answer.get("other_updates"), dict) else None
        with self.lock:
            self._store = (time.monotonic(), apps)
            if other is not None:
                self._other_rules = other
        self.work.set_catalog(apps)
        return {"apps": self._for_app(apps, caller["sid"]), "updates": self.update_state(caller["sid"]),
                "others": self._others(caller["sid"]), "recent": self._recent(caller["sid"])}

    def update_state(self, sid: str | None = None) -> dict:
        """The update check, for the Updates page: running now (the agent's, or your IO Store app's for your own
        apps), and when it last ran and how."""
        found = self.work.updates_found() if hasattr(self.work, "updates_found") else {}
        upd = getattr(self.work, "upd", None) or {}
        mine = getattr(self.work, "person_checking", None)
        return {"running": bool(upd.get("running")) or bool(sid and callable(mine) and mine(sid)),
                "checked_utc": str(found.get("utc") or ""),
                "ok": found.get("ok") is not False, "message": str(found.get("message") or "")}

    def _recent(self, sid: str) -> list[dict]:
        """Recently updated on the Updates page (work.recent_updates): what was updated here, when, from and to
        which version, or why not."""
        fn = getattr(self.work, "recent_updates", None)
        return fn(sid) if callable(fn) else []

    def _others(self, sid: str) -> dict:
        """The apps that are not in the IO Store with a newer version here, for the Updates page: those for everyone
        and those in your own profile (not other people's), with IT's rule. A held app is not shown; with the
        rule "it" none is (IT updates them). Each: id, name, installed, available, mine (in your profile), busy,
        progress, when_utc (automatic rule: when it comes by itself), stopped, last (how the last update ended)."""
        rules = getattr(self, "_other_rules", None) or {}
        pol = (self.work.policy.get("updates") or {}).get("others") if isinstance(self.work.policy.get("updates"), dict) \
            else None
        pol = pol if isinstance(pol, dict) else {}
        rule = rules.get("rule") if rules.get("rule") in ("person", "auto", "it") else \
            pol.get("rule") if pol.get("rule") in ("person", "auto", "it") else "person"
        if callable(getattr(self.work, "auto_held", None)) and self.work.auto_held() == "auto_off":
            rule = "person"                      # the person turned automatic updates off: they decide here (rc.30)
        held = {str(h).lower() for h in (rules.get("hold") or pol.get("hold") or []) if isinstance(h, str)}
        rows_fn = getattr(self.work, "other_rows", None)
        if rule == "it" or not callable(rows_fn):
            return {"rule": rule, "apps": []}
        when = rules.get("rows") if isinstance(rules.get("rows"), dict) else {}
        busy = self.work.busy_others() if hasattr(self.work, "busy_others") else {}
        progress = getattr(self.work, "progress", None) or {}
        waits_for = getattr(self.work, "close_waits_for", None)
        waits = waits_for(sid) if callable(waits_for) else {}
        me = sid.lower()
        out = []
        for r in rows_fn():
            rs = str(r.get("sid") or "").lower()
            wid = str(r.get("id") or "")
            if (rs and rs != me) or wid.lower() in held:
                continue
            key = self.work.other_key(wid, rs)
            w_close = waits.get(key)
            w = when.get(f"{wid.lower()}|{rs}") if isinstance(when.get(f"{wid.lower()}|{rs}"), dict) else {}
            same = w.get("version") == r.get("available")
            out.append({"id": wid, "name": _text(r.get("name"), 120) or wid, "installed": _text(r.get("installed"), 60),
                        "available": _text(r.get("available"), 60), "mine": bool(rs), "busy": busy.get(key),
                        "key": _text(r.get("key"), 260),           # its entry in Windows' list: the app shows its icon
                        "progress": progress.get(key, "") if busy.get(key) else "",
                        "can_cancel": bool(busy.get(key) or w_close) and self._can_cancel(key, sid),
                        "when_utc": str(w.get("when_utc") or "") if same and rule == "auto" else "",
                        "stopped": bool(w.get("stopped")) if same else False, "last": self.work.note(key),
                        "wait_close": waits.get(key)})
        out.sort(key=lambda a: a["name"].lower())
        return {"rule": rule, "apps": out}

    def op_update_other(self, data: dict, caller: dict) -> dict:
        """Update apps that are not in the IO Store (Update, or Update all): the server makes the jobs (no
        approval), the agent fetches them at once."""
        ids = data.get("ids")
        if not isinstance(ids, list) or not ids:
            raise AppError("Choose the apps to update.", "bad_request")
        mine = {a["id"].lower(): a for a in self._others(caller["sid"])["apps"]}
        want = [mine[str(i).lower()] for i in ids[:MANY_MAX] if isinstance(i, str) and str(i).lower() in mine]
        want = [a for a in want if not a["busy"] and not a.get("wait_close")]    # not twice
        if not want:
            raise AppError("These apps are already up to date or updating. Press Check now to look again.", "none")
        user = self._user(caller)
        self._limit(caller["sid"])
        r = self._client().post("/api/agent/other-updates", {"winget_ids": [a["id"] for a in want], "user": user})
        started = [x for x in (r.get("started") or []) if isinstance(x, dict)]
        refused = [x for x in (r.get("refused") or []) if isinstance(x, dict)]
        now = time.monotonic()
        for x in started:
            a = mine.get(str(x.get("winget_id") or "").lower())
            if a:
                k = self.work.other_key(a["id"], caller["sid"] if a["mine"] else "")
                self.work.asked_others[k] = now
                if hasattr(self.work, "asked_by"):
                    self.work.asked_by[k] = caller["sid"]      # told how it ended (a notification)
        self.work.next_poll = 0.0
        log.info("Update of %d app(s) that are not in the IO Store asked in the IO Store app by %s", len(started),
                 user["account"])
        self.bump(store=True)
        return {"started": len(started), "refused": [{"id": _text(x.get("winget_id"), 128), "why": _text(x.get("why"), 300)}
                                                     for x in refused][:MANY_MAX]}

    def op_fix(self, data: dict, caller: dict) -> dict:
        """My laptop, Fix a problem (selffix.py): one of a few fixed repairs, as SYSTEM; or, with "report", what the
        IO Store app did as the person (only for the activity log). At most once in 5 minutes per repair."""
        from . import changes, selffix
        action = str(data.get("action") or "")
        report = data.get("report") if isinstance(data.get("report"), dict) else None
        if action not in selffix.ACTIONS + selffix.PERSON_ACTIONS:
            raise AppError("This repair is not known.", "bad_action")
        who = caller.get("account") or caller.get("sid") or "someone"
        if report is not None:
            if action not in selffix.PERSON_ACTIONS:
                raise AppError("This repair is not known.", "bad_action")
            msg = _text(report.get("message"), 300)
            self.agent.files.add_events([changes.event(
                "SELF_FIX", f"{who} used {selffix.TEXT[action]} in the IO Store app: {msg}",
                {"action": action, "account": who, "ok": bool(report.get("ok")), "part": "person"})])
            return {"ok": True}
        if action not in selffix.ACTIONS:
            raise AppError("This repair is not known.", "bad_action")
        last = getattr(self, "_fixed", {})
        now = time.monotonic()
        if action in last and now - last[action] < selffix.AGAIN_SECONDS:
            raise AppError("This was just done. Try again in a few minutes.", "too_soon")
        last[action] = now
        self._fixed = last
        from . import winact
        result = selffix.run(action, winact.run_as_system)
        self.agent.files.add_events([changes.event(
            "SELF_FIX", f"{who} used {selffix.TEXT[action]} in the IO Store app: {result['message']}",
            {"action": action, "account": who, "ok": bool(result.get("ok")), "freed": result.get("freed", 0)})])
        return {"ok": bool(result.get("ok")), "message": result["message"], "freed": result.get("freed", 0)}

    def op_check_updates(self, data: dict, caller: dict) -> dict:
        """Check now on the Updates page: ask winget at once (at most every 2 minutes); the page hears the end."""
        fn = getattr(self.work, "check_updates", None)
        started = bool(fn("the person asked", UPDATE_ASK_SECONDS)) if callable(fn) else False
        return {"started": started, "updates": self.update_state(caller["sid"])}

    def _for_app(self, apps: list[dict], sid: str | None = None) -> list[dict]:
        """The store list with what is true on this laptop right now (not kept: it changes by the second).
        installed_for: "everyone" (installed for all users) or "you" (only in this person's profile, so the
        IO Store app uninstalls it as the person); mine_key: that entry in the person's profile."""
        busy = self.work.busy_apps()
        found_for = getattr(self.work, "update_for", None)
        waits_for = getattr(self.work, "close_waits_for", None)
        waits = waits_for(sid or "") if callable(waits_for) else {}
        held_fn = getattr(self.work, "auto_held", None)
        mine_rules = callable(held_fn) and held_fn() == "auto_off"     # automatic updates off here (Settings)
        out = []
        for a in apps:
            b = {k: v for k, v in a.items() if k not in ("winget_id", "detect", "rollout", "from_file")}
            e = self.work.entries(a, sid)
            b["installed"] = None if e is None else bool(e["machine"] or e["user"])
            b["installed_for"] = None if not b["installed"] else ("everyone" if e["machine"] else "you")
            b["installed_version"] = self._installed_version(e, sid) if b["installed"] else ""
            # a newer version: what the update check found (winget), or for an installer file IT's version
            f = found_for(a["id"], sid) if callable(found_for) else None
            if f and not self._still_newer(f, e, sid):
                f = None                     # updated since the check (here or another way): nothing to offer
            avail = str((f or {}).get("available") or "")
            if not avail and (a.get("from_file") or not callable(found_for)) and \
                    newer(str(a.get("version") or ""), b["installed_version"]):
                avail = str(a.get("version") or "")
            rule = a.get("updates") or "person"
            if rule == "auto" and mine_rules:
                rule = "person"                  # automatic updates turned off here: the person presses Update
            b["available_version"] = avail if b["installed"] else ""
            b["update"] = bool(b["available_version"]) and rule == "person"          # the person clicks Update
            b["update_auto"] = bool(b["available_version"]) and rule == "auto"       # it comes by itself
            ro = a.get("rollout") or {}
            same = bool(b["update_auto"]) and ro.get("version") == avail
            b["update_when"] = (ro.get("when_utc") or "") if same else ""
            b["update_stopped"] = bool(ro.get("stopped")) if same else False
            b["mine_key"] = e["user"][0] if e and not e["machine"] and e["user"] else None
            b["busy"] = busy.get(a["id"])
            b["progress"] = (getattr(self.work, "progress", None) or {}).get(a["id"], "") if b["busy"] else ""

            b["last"] = self.work.note(a["id"])
            b["wait_close"] = waits.get(a["id"]) if b["installed"] else None   # its update waits for it to close
            b["can_cancel"] = (b["busy"] == "installing" or bool(b["wait_close"])) and \
                self._can_cancel(a["id"], sid or "")
            # Open (rc.40), like the Microsoft Store: installed here and something in the Start menu to start
            b["open"] = bool(b["installed"] and not b["busy"]) and bool(self._open_target(self._open_keys(e), a, sid))
            out.append(b)
        return out

    def _open_keys(self, e: dict | None) -> list[str]:
        """An IO Store app's entries in Windows' list: in the person's profile first, then for everyone."""
        e = e or {}
        return [k for k in list(e.get("user") or []) + list(e.get("machine") or []) if isinstance(k, str)]

    def _open_target(self, keys: list[str], a: dict, sid: str | None) -> str:
        fn = getattr(self.work, "open_target", None)
        if not callable(fn) or not keys:
            return ""
        names = [str(a.get("name") or "")] + [str(x) for x in (a.get("detect") or []) if isinstance(x, str)]
        return fn(keys, names, sid)

    def _can_cancel(self, key, sid: str) -> bool:
        """Cancel is shown for an install or update the person may stop (not what IT started, not IT's setup)."""
        fn = getattr(self.work, "can_cancel", None)
        if not callable(fn):
            return False
        if fn(key, sid):
            return True
        waits_for = getattr(self.work, "close_waits_for", None)        # an update waiting for its app to close
        w = waits_for(sid) if callable(waits_for) else {}
        return bool(isinstance(w.get(key), dict) and w[key].get("can_cancel"))

    def _still_newer(self, row: dict, e: dict | None, sid: str | None) -> bool:
        """An update the check found is still to be had (the version Windows lists for that copy, for everyone or
        in the person's profile, is still the one it listed then, and is not the newer one)."""
        from .work import still_newer
        listed = getattr(self.work, "listed_version", None)
        if not e or not callable(listed):
            return True
        return still_newer(row, listed(e, str(sid or "") if row.get("sid") else ""))

    def _installed_version(self, e: dict, sid: str | None) -> str:
        """The version Windows lists for this app on this laptop (the first entry that has one)."""
        machine = getattr(self.work, "machine", None) or {}
        apps_of = getattr(self.work, "apps_of", None)
        own = (apps_of(sid) if sid and callable(apps_of) else None) or {}
        for k in (e.get("machine") or []):
            v = str((machine.get(k) or {}).get("version") or "").strip()
            if v:
                return v[:100]
        for k in (e.get("user") or []):
            v = str((own.get(k) or {}).get("version") or "").strip()
            if v:
                return v[:100]
        return ""

    def op_icon(self, data: dict, caller: dict) -> dict:
        sha = str(data.get("sha256") or "").lower()
        if not SHA_RE.match(sha):
            raise AppError("This is not an app icon.", "bad_icon")
        path = self.icon_dir / sha
        with self.icon_lock:
            if not path.is_file():
                known = {a.get("icon_sha256") for a in self.op_store({}, caller)["apps"]}
                if sha not in known:
                    raise AppError("This icon is not in the IO Store.", "no_icon")
                self.icon_dir.mkdir(exist_ok=True)
                self._prune_icons()
                self._client().download("/api/agent/icon", {"sha256": sha}, path, sha, ICON_MAX_BYTES)
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != sha or not _mime(raw):
                path.unlink(missing_ok=True)
                raise AppError("The icon could not be read.", "bad_icon")
        return {"mime": _mime(raw), "b64": base64.b64encode(raw).decode("ascii")}

    def _prune_icons(self) -> None:
        try:
            files = sorted(self.icon_dir.iterdir(), key=lambda p: p.stat().st_mtime)
        except OSError:
            return
        for p in files[:-ICON_KEEP] if len(files) > ICON_KEEP else []:
            p.unlink(missing_ok=True)

    def op_requests(self, data: dict, caller: dict) -> dict:
        sid = caller["sid"]
        user = self._user(caller)
        now = time.monotonic()
        with self.lock:
            cached = self._requests.get(sid)
        if cached and (now - cached[0] < (FRESH_SECONDS if data.get("fresh") is True else REQUESTS_SECONDS)):
            return {"rows": cached[1], "admin_today": cached[2]}
        answer = self._client().post("/api/agent/my-requests", {"user": user})
        raw = answer.get("rows", [])
        rows = [_row(r) for r in (raw if isinstance(raw, list) else []) if isinstance(r, dict)]
        t = answer.get("admin_today") if isinstance(answer.get("admin_today"), dict) else None
        today = ({k: (bool(t.get(k)) if k in ("standard", "allowed") else int(t.get(k) or 0))
                  for k in ("limit", "used", "left", "standard", "allowed")} if t else None)
        with self.lock:
            self._requests[sid] = (time.monotonic(), rows, today)
        return {"rows": rows, "admin_today": today}

    def _send_request(self, caller: dict, body: dict) -> dict:
        user = self._user(caller)
        self._limit(caller["sid"])
        body["user"] = user
        nxt = getattr(self.work, "cancel_next", None)
        if isinstance(nxt, dict) and isinstance(body.get("store_app_id"), int):
            nxt.pop(body["store_app_id"], None)       # asked again after a Cancel: this one is not cancelled
        r = self._client().post("/api/agent/requests", body).get("request", {})
        self._changed(caller["sid"])
        r = r if isinstance(r, dict) else {}
        if r.get("status") == "approved":
            self.work.next_poll = 0.0           # an install that needs no approval: fetch the job now
        log.info("Request from the IO Store app by %s: %s %s -> %s", user["account"], body.get("kind"),
                 body.get("store_app_id") or body.get("minutes") or body.get("app_name") or "", r.get("status"))
        return {"request": _row(r)}

    def op_request_app(self, data: dict, caller: dict) -> dict:
        app_id = _int(data.get("app_id"))
        if app_id is None or app_id <= 0:
            raise AppError("Choose an app from the IO Store.", "bad_app")
        body = {"kind": "app", "store_app_id": app_id, "reason": _text(data.get("reason"), 500), **self._extras(data)}
        if data.get("update") is True:
            body["update"] = True           # the server checks that the app is on this laptop
        return self._send_request(caller, body)

    def op_request_many(self, data: dict, caller: dict) -> dict:
        """Several apps at once ("Install selected", "Update all", "Put back all"): one write for the limit, then
        each app is asked from the server on its own. Each answer says how it went."""
        items = data.get("items") if isinstance(data.get("items"), list) else []
        clean, seen = [], set()
        for i in items:
            aid = _int(i.get("app_id")) if isinstance(i, dict) else None
            if aid is None or aid <= 0 or aid in seen:
                continue
            seen.add(aid)
            body = {"kind": "app", "store_app_id": aid, "reason": _text(i.get("reason"), 500), **self._extras(i)}
            if i.get("update") is True:
                body["update"] = True
            clean.append(body)
        if not clean:
            raise AppError("Choose at least one app.", "bad_app")
        if len(clean) > MANY_MAX:
            raise AppError(f"Choose at most {MANY_MAX} apps at once.", "too_many")
        user = self._user(caller)
        self._limit(caller["sid"])
        results, approved = [], False
        for body in clean:
            body["user"] = user
            try:
                r = self._client().post("/api/agent/requests", body).get("request", {})
                r = r if isinstance(r, dict) else {}
                approved = approved or r.get("status") == "approved"
                results.append({"app_id": body["store_app_id"], "ok": True, "request": _row(r)})
            except ServerError as exc:
                if exc.code in ("network", "tls") or exc.status >= 500 or exc.code == "not_registered":
                    err = self._server_error(exc)
                    results.append({"app_id": body["store_app_id"], "ok": False, "error": err["error"], "code": err["code"]})
                    break                       # the server is away: the others would fail the same way
                results.append({"app_id": body["store_app_id"], "ok": False, "error": str(exc.message)[:300],
                                "code": str(exc.code)[:40]})
        self._changed(caller["sid"])
        if approved:
            self.work.next_poll = 0.0
        log.info("Several apps from the IO Store app by %s: %d asked, %d sent", user["account"], len(clean),
                 sum(1 for x in results if x["ok"]))
        return {"results": results}

    def op_library(self, data: dict, caller: dict) -> dict:
        """My apps: the IO Store apps this person installed before, on any of their laptops (the server knows)."""
        sid = caller["sid"]
        user = self._user(caller)
        now = time.monotonic()
        with self.lock:
            cached = getattr(self, "_library", {}).get(sid)
        if cached and now - cached[0] < (FRESH_SECONDS if data.get("fresh") is True else LIBRARY_SECONDS):
            return {"rows": cached[1]}
        raw = self._client().post("/api/agent/library", {"user": user}).get("rows", [])
        rows = []
        for r in raw if isinstance(raw, list) else []:
            aid = _int(r.get("app_id")) if isinstance(r, dict) else None
            if aid is None:
                continue
            rows.append({"app_id": aid, "last_utc": str(r.get("last_utc") or "")[:40], "times": max(0, _int(r.get("times")) or 0),
                         "laptops": [str(x)[:60] for x in (r.get("laptops") or []) if isinstance(x, str)][:10]})
        with self.lock:
            if not hasattr(self, "_library"):
                self._library = {}
            self._library[sid] = (time.monotonic(), rows)
        return {"rows": rows}

    def op_health(self, data: dict, caller: dict) -> dict:
        """My laptop: what the agent last read about this laptop's health, in words for the person. With
        recheck, the agent reads it again now (at most every 30 seconds) and tells the server."""
        checking = False
        if data.get("recheck") is True:
            now = time.monotonic()
            last = getattr(self, "_rechecked", 0.0)
            if now - last >= HEALTH_RECHECK_SECONDS or not last:
                self._rechecked = now
                nxt = getattr(self.agent, "next", None)
                if isinstance(nxt, dict):
                    nxt["health"] = 0.0
                    nxt["heartbeat"] = 0.0
                checking = True
        h = getattr(self.agent, "health", None)
        h = h if isinstance(h, dict) else {}
        info = getattr(self.work, "restart_info", None)
        mode = self.work.policy.get("admin_health")
        keep = self.work.policy.get("log_keep_months")
        return {"laptop": self._laptop(), "checking": checking, "health": health_items(h),
                "log_keep_months": keep if isinstance(keep, int) and not isinstance(keep, bool) else 24,
                "restart": info() if info else {"needed": False, "apps": [], "windows": False},
                "admin_rule": mode if mode in ("flag", "block", "off") else "flag"}

    def op_request_admin(self, data: dict, caller: dict) -> dict:
        minutes = _int(data.get("minutes"))
        if minutes not in self._minutes():
            raise AppError(f"Choose how long you need admin rights: {' or '.join(map(str, self._minutes()))} minutes.",
                           "bad_minutes")
        reason = _text(data.get("reason"), 500)
        if len(reason) < 5:
            raise AppError("Write what you need admin rights for, so IT can decide.", "reason_needed")
        a = self.work.admin()
        if a:
            raise AppError("You already have admin time on this laptop." if a.get("sid") == caller["sid"]
                           else "Someone else has admin time on this laptop right now.", "admin_time_running")
        return self._send_request(caller, {"kind": "admin_time", "minutes": minutes, "reason": reason,
                                           **self._extras(data)})

    def op_suggest(self, data: dict, caller: dict) -> dict:
        name = _text(data.get("name"), 100)
        if len(name) < 2:
            raise AppError("Write the name of the app.", "name_needed")
        return self._send_request(caller, {"kind": "suggestion", "app_name": name,
                                           "reason": _text(data.get("reason"), 500)})

    def op_cancel(self, data: dict, caller: dict) -> dict:
        rid = _int(data.get("request_id"))
        if rid is None or rid <= 0:
            raise AppError("Choose one of your requests.", "bad_request")
        user = self._user(caller)
        self._limit(caller["sid"])
        r = self._client().post(f"/api/agent/requests/{rid}/cancel", {"user": user}).get("request", {})
        self._changed(caller["sid"])
        log.info("Request %s cancelled in the IO Store app by %s", rid, user["account"])
        return {"request": _row(r if isinstance(r, dict) else {})}

    def op_uninstall(self, data: dict, caller: dict) -> dict:
        app_id = _int(data.get("app_id"))
        self.op_store({}, caller)                          # the list (kept 15 s) says whether IT allows it
        with self.lock:
            apps = self._store[1] or []
        app = next((a for a in apps if a["id"] == app_id), None) if app_id else None
        if app is None:
            raise AppError("Choose an app from the IO Store.", "bad_app")
        if not app["can_uninstall"]:
            raise AppError(f"IT keeps {app['name']} on every laptop, so it can't be uninstalled here. Ask IT if you "
                           "need it removed.", "it_only")
        busy = self.work.busy_apps().get(app_id)
        if busy:
            raise AppError(f"{app['name']} is already being {'installed' if busy == 'installing' else 'uninstalled'}. "
                           "Wait until it has finished.", "busy")
        e = self.work.entries(app, caller["sid"])
        if e is not None and not e["machine"]:
            if e["user"]:
                raise AppError(f"{app['name']} is installed only in your own profile: the IO Store app uninstalls it "
                               "for you.", "mine")
            raise AppError(f"{app['name']} is not installed on this laptop.", "not_installed")
        user = self._user(caller)
        self._limit(caller["sid"])
        self._client().post("/api/agent/uninstall", {"app_id": app_id, "user": user})
        self.work.asked[app_id] = time.monotonic()         # the app shows "Uninstalling" at once
        self.work.next_poll = 0.0                          # fetch the job now (the server also tells the agent)
        log.info("Uninstall of %s asked in the IO Store app by %s", app["name"], user["account"])
        self.bump(store=True)
        return {"uninstalling": True}

    # ------------------------------------------------------------------ apps that are not from the IO Store
    def op_installed(self, data: dict, caller: dict) -> dict:
        """The "Installed" page: every app on this laptop the person can see, and what they can do with it."""
        apps = self.work.laptop_apps(caller["sid"])
        if apps is None:
            return {"apps": None, "allowed": self.work.others_allowed()}
        busy = self.work.busy_entries()
        allowed = self.work.others_allowed()
        for a in apps:
            a["busy"] = busy.get(a["key"])
            a["open"] = not a["busy"] and bool(self._open_target([a["key"]], a, caller["sid"]))    # Open (rc.40)
            a["last"] = self.work.note("e:" + a["key"]) if a["scope"] == "machine" else None
            if a["store_app_id"]:
                a["action"] = "store"          # the IO Store app shows the store's own button
            elif a["scope"] == "user":
                a["action"] = "mine"           # in the person's profile: the IO Store app uninstalls it as them
            elif allowed and not a["protected"]:
                a["action"] = "uninstall"      # the agent uninstalls it silently as SYSTEM
            else:
                a["action"] = "ask"            # IT decides (Approvals in the panel)
        return {"apps": apps, "allowed": allowed}

    def _machine_app(self, key) -> dict:
        key = str(key or "").lower()
        a = (self.work.machine or {}).get(key)
        if a is None or not re.fullmatch(r"m(64|32):[^\\/]{1,190}", key):
            raise AppError("This app is not on this laptop's list (any more). Refresh the page.", "not_installed")
        return dict(a, key=key)

    def op_uninstall_other(self, data: dict, caller: dict) -> dict:
        """Uninstall an app that is not from the IO Store (for all users) at once, when IT allows it."""
        a = self._machine_app(data.get("key"))
        if not self.work.others_allowed() or self.work.protected(a.get("name", ""), a.get("publisher", "")):
            raise AppError(f"IT decides about uninstalling {a.get('name')}. Use Ask IT to uninstall.", "ask_it")
        if self.work.busy_entries().get(a["key"]):
            raise AppError(f"{a.get('name')} is already being uninstalled.", "busy")
        user = self._user(caller)
        self._limit(caller["sid"])
        self._client().post("/api/agent/uninstall-other", {"key": a["key"], "user": user})
        self.work.asked_entries[a["key"]] = time.monotonic()
        self.work.next_poll = 0.0
        log.info("Uninstall of %s (not from the IO Store) asked in the IO Store app by %s", a.get("name"), user["account"])
        self.bump(store=True)
        return {"uninstalling": True}

    def op_ask_uninstall(self, data: dict, caller: dict) -> dict:
        """Ask IT to uninstall an app that is not from the IO Store (for all users)."""
        a = self._machine_app(data.get("key"))
        return self._send_request(caller, {"kind": "uninstall", "entry_key": a["key"], "app_name": a.get("name", ""),
                                           "reason": _text(data.get("reason"), 500), **self._extras(data)})

    # ------------------------------------------------------------------ Settings (rc.30): the laptop's update choices
    def _settings(self) -> dict:
        with self.agent.state_lock:
            p = laptopprefs.report(self.work.state)
            p["held"] = laptopprefs.held(self.work.state)
        p["held_text"] = laptopprefs.WHY.get(p["held"], "")
        return p

    def op_settings(self, data: dict, caller: dict) -> dict:
        """The Settings page: automatic updates, waiting on a metered connection, and whether it is metered now."""
        return {"laptop": self._settings()}

    def op_set_settings(self, data: dict, caller: dict) -> dict:
        """The person changed a choice for this laptop (any person signed in here may: it is their laptop)."""
        want = {k: data[k] for k in ("auto_updates", "hold_metered") if isinstance(data.get(k), bool)}
        if not want:
            raise AppError("Nothing to change.", "bad_value")
        who = str(caller.get("display_name") or caller.get("account") or "")
        _cur, changed = self.work.change_prefs(want, who)
        for k in changed:
            log.info("Settings: %s turned %s by %s", "automatic updates" if k == "auto_updates" else
                     "waiting on a metered connection", "on" if want[k] else "off", caller.get("account"))
        self.bump(store=True)                  # Update buttons come (or go) on the Updates page at once
        return {"laptop": self._settings(), "changed": changed}

    def op_net_cost(self, data: dict, caller: dict) -> dict:
        """The person's IO Store app read whether the connection is metered (Windows' connection cost)."""
        kind = str(data.get("kind") or "")[:40]
        value = data.get("metered") if isinstance(data.get("metered"), bool) else None
        if self.work.set_metered(value, kind):
            log.info("Connection: %s (%s)", "metered" if value else "not metered" if value is False else "not known", kind)
            self.bump(store=True)
        return {}

    def op_apps_changed(self, data: dict, caller: dict) -> dict:
        """The IO Store app uninstalled an app from the person's profile: read the installed apps again now."""
        self.agent.next["apps"] = 0.0
        return {}

    def op_retry(self, data: dict, caller: dict) -> dict:
        """ "Try again" in the app: try the server now and say how it went."""
        probe = getattr(self.agent, "probe", None)
        if probe is not None:
            probe()
        return {"net": self.net_status()}

    def op_wait(self, data: dict, caller: dict) -> dict:
        since = _int(data.get("since"))
        with self.changes:
            changed = self.changes.wait_for(lambda: self.version != since, timeout=WAIT_SECONDS)
            return {"changed": bool(changed), "version": self.version, "store": self.store_version}

    def op_end_admin(self, data: dict, caller: dict) -> dict:
        a = self.work.admin()
        if not a or a.get("sid") != caller["sid"]:
            raise AppError("You don't have admin time running on this laptop.", "no_admin_time")
        log.info("Admin time ended early by %s in the IO Store app", caller.get("account"))
        result = self.work.end_admin("employee") or {"removed": [], "problems": []}
        self._changed(caller["sid"])
        if result["problems"]:
            return {"ended": True, "clean": False,
                    "message": "Admin time ended. Windows did not remove every account yet; the IO Store service "
                               "tries again every minute and IT has been told."}
        return {"ended": True, "clean": True, "message": "Admin time ended. Your account is a standard account again."}


OPS = {
    "hello": AppApi.op_hello,
    "status": AppApi.op_status,
    "person_job_start": AppApi.op_person_job_start,
    "person_job_progress": AppApi.op_person_job_progress,
    "person_job_done": AppApi.op_person_job_done,
    "store": AppApi.op_store,
    "update_other": AppApi.op_update_other,
    "person_updates": AppApi.op_person_updates,
    "person_registered": AppApi.op_person_registered,
    "web_logo": AppApi.op_web_logo,
    "close_for_update": AppApi.op_close_for_update,
    "cancel_install": AppApi.op_cancel_install,
    "open_target": AppApi.op_open_target,
    "closed_for_update": AppApi.op_closed_for_update,
    "icon": AppApi.op_icon,
    "requests": AppApi.op_requests,
    "request_app": AppApi.op_request_app,
    "request_many": AppApi.op_request_many,
    "library": AppApi.op_library,
    "health": AppApi.op_health,
    "uninstall": AppApi.op_uninstall,
    "request_admin": AppApi.op_request_admin,
    "suggest": AppApi.op_suggest,
    "cancel": AppApi.op_cancel,
    "end_admin": AppApi.op_end_admin,
    "wait": AppApi.op_wait,
    "retry": AppApi.op_retry,
    "installed": AppApi.op_installed,
    "uninstall_other": AppApi.op_uninstall_other,
    "ask_uninstall": AppApi.op_ask_uninstall,
    "apps_changed": AppApi.op_apps_changed,
    "check_updates": AppApi.op_check_updates,
    "fix": AppApi.op_fix,
    "settings": AppApi.op_settings,
    "set_settings": AppApi.op_set_settings,
    "net_cost": AppApi.op_net_cost,
}
