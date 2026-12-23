"""The IO Store window (Windows only): a normal app window drawn with Microsoft Edge WebView2
(through pywebview). The page in it is inside this app (ui folder); it loads nothing from the internet.

The page asks Python (class Api below), and Python asks the agent over the local pipe. Every answer is
plain data; the page shows it with textContent only, so nothing from the server can run as code.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import subprocess
import sys
import threading
import time

import win32con
import win32event
import win32gui
import win32process

from . import PRODUCT, VERSION, selffix, winbits
from .pipeclient import safe_ask

TITLE = "IO Store"
PAGES = ("store", "installed", "updates", "admin", "requests", "laptop", "suggest", "settings")
PAGE_SECONDS = 120                  # a page asked for by the small icon is used if it is this recent
WEB_KINDS = ("image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml")   # pictures from a website


def take_page() -> str:
    path = winbits.app_dir() / "open-page.json"
    data = winbits.read_json(path)
    try:
        path.unlink()
    except OSError:
        pass
    page = data.get("page")
    if page in PAGES and time.time() - float(data.get("at") or 0) < PAGE_SECONDS:
        return page
    return ""


REPAIR_TASK = r"\IO Store\IO Store Watchdog"
TEXT_REPAIR_LATER = ("IO Store repairs itself within 5 minutes. If it still does not work after that, restart the "
                     "laptop; if that does not help, tell IT.")


class Api:
    """What the page may ask. Each method returns plain data and never raises."""

    def __init__(self, log):
        self._log = log
        self._window = None
        self._prefs_path = winbits.app_dir() / "app.json"
        self._check = None
        self._mine = None           # own-profile uninstalls in the background (minejobs.py)
        self._mine_lock = threading.Lock()

    # the agent
    def status(self):
        return safe_ask("status", timeout=10)

    def store(self, fresh=False):
        return safe_ask("store", {"fresh": bool(fresh)}, timeout=45)

    def icon(self, sha256):
        return safe_ask("icon", {"sha256": str(sha256 or "")}, timeout=45)

    def requests(self, fresh=False):
        return safe_ask("requests", {"fresh": bool(fresh)}, timeout=45)

    @staticmethod
    def _extra(extra) -> dict:
        """The ticket number and "I accept IT's rules" from a request form (Settings, Requests in the panel)."""
        if not isinstance(extra, dict):
            return {}
        out = {}
        if isinstance(extra.get("ticket"), str) and extra["ticket"].strip():
            out["ticket"] = extra["ticket"][:60]
        if extra.get("accepted") is True:
            out["accepted"] = True
            out["conduct_version"] = str(extra.get("conduct_version") or "")[:20]
        return out

    def request_app(self, app_id, reason="", extra=None, update=False):
        data = {"app_id": app_id, "reason": reason, **self._extra(extra)}
        if update is True:
            data["update"] = True
        return safe_ask("request_app", data, timeout=45)

    def request_many(self, items):
        """Several apps at once (Install selected, Update all, Put back all)."""
        clean = []
        for i in items if isinstance(items, list) else []:
            if isinstance(i, dict):
                one = {"app_id": i.get("app_id"), "reason": str(i.get("reason") or "")[:500], **self._extra(i.get("extra"))}
                if i.get("update") is True:
                    one["update"] = True
                clean.append(one)
        return safe_ask("request_many", {"items": clean[:20]}, timeout=180)

    def library(self, fresh=False):
        return safe_ask("library", {"fresh": bool(fresh)}, timeout=45)

    def check_updates(self):
        """Check now on the Updates page: the agent asks winget which IO Store apps have a newer version."""
        return safe_ask("check_updates", {}, timeout=20)

    def update_other(self, ids):
        """Update apps that are not in the IO Store (Updates page): their winget IDs."""
        clean = [str(i)[:128] for i in (ids if isinstance(ids, list) else []) if isinstance(i, str)][:20]
        return safe_ask("update_other", {"ids": clean}, timeout=45)

    def close_for_update(self, job_id):
        """Close and update (Updates page): the app's update waits because it is open; the small icon next to the
        clock closes it the normal way, the update runs, and the app opens again."""
        if not isinstance(job_id, int) or isinstance(job_id, bool):
            return {"ok": False, "error": "Choose the update.", "code": "bad_request"}
        return safe_ask("close_for_update", {"job_id": job_id}, timeout=20)

    def open_app(self, app_id=None, key=None):
        """Open (rc.40), like the Microsoft Store: start an installed app as the person. The agent says what (it
        knows the app's entry and folders); only an app package's app or a shortcut in the Start menu is started."""
        from . import appicons, appopen
        if isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0:
            r = safe_ask("open_target", {"app_id": app_id}, timeout=20)
        elif isinstance(key, str) and 0 < len(key) <= 300:
            r = safe_ask("open_target", {"key": key}, timeout=20)
        else:
            return {"ok": False, "error": "Choose the app.", "code": "bad_request"}
        if not r.get("ok"):
            return r
        target, name = str(r.get("target") or ""), str(r.get("name") or "The app")
        if not appopen.allowed(target, appicons.start_menus(None, True)):
            self._log.warning("Open: not started (not an app or a Start menu shortcut): %s", target)
            return {"ok": False, "error": f"{name} could not be opened from here. Open it from the Start menu.",
                    "code": "not_allowed"}
        try:
            if target.startswith(appopen.APPS_FOLDER):
                subprocess.Popen(["explorer.exe", target], close_fds=True)
            else:
                os.startfile(target)
        except OSError as exc:
            self._log.warning("Open of %s failed: %s", name, exc)
            return {"ok": False, "error": f"{name} could not be opened ({exc.strerror or exc}).", "code": "open_failed"}
        self._log.info("Open: %s started (%s)", name, os.path.basename(target) if not target.startswith("shell:") else target)
        return {"ok": True}

    def cancel_install(self, app_id=None, winget_id=None, mine=False):
        """Cancel (rc.39), like the Microsoft Store: stop an install or update. app_id: an IO Store app; winget_id
        and mine: an app that is not in the IO Store (mine: the copy in your own profile)."""
        if isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0:
            return safe_ask("cancel_install", {"app_id": app_id}, timeout=20)
        if isinstance(winget_id, str) and 0 < len(winget_id) <= 128:
            return safe_ask("cancel_install", {"winget_id": winget_id, "mine": mine is True}, timeout=20)
        return {"ok": False, "error": "Choose the app.", "code": "bad_request"}

    def health(self, recheck=False):
        return safe_ask("health", {"recheck": bool(recheck)}, timeout=20)

    def fix(self, action):
        """My laptop, Fix a problem: the person's own part here (selffix.py), the rest by the agent as SYSTEM."""
        action = str(action or "")
        if action not in ("disk", "network", "printing", "teams"):
            return {"ok": False, "error": "This repair is not known.", "code": "bad_action"}
        messages, ok = [], True
        if action in ("disk", "teams"):
            try:
                mine = selffix.person_part(action)
            except Exception as exc:  # noqa: BLE001 - shown to the person, in plain words
                mine = {"ok": False, "message": f"It could not be done: {exc}"}
            messages.append(mine["message"])
            ok = ok and bool(mine.get("ok"))
            safe_ask("fix", {"action": action, "report": {"ok": bool(mine.get("ok")), "message": mine["message"]}},
                     timeout=20)
        if action in ("disk", "network", "printing"):
            r = safe_ask("fix", {"action": action}, timeout=420)
            if not r.get("ok") and r.get("error"):
                if not messages:
                    return {"ok": False, "error": r["error"], "code": r.get("code", "")}
                messages.append(r["error"])
            else:
                messages.append(r.get("message", ""))
                ok = ok and bool(r.get("ok"))
        return {"ok": ok, "message": " ".join(m for m in messages if m)}

    def notifications(self):
        """Whether Windows lets IO Store show notifications (the Updates page says so when it does not)."""
        from . import toast
        res = toast.run_helper("check", None, winbits.pythonw(), timeout=15)
        return {"ok": True, "setting": str(res.get("setting") or "unknown"), "quiet": str(res.get("quiet") or ""),
                "text": toast.SETTING_TEXT.get(str(res.get("setting") or ""), "")}

    def notification_settings(self):
        """Open Windows' notification settings (Settings, System, Notifications)."""
        try:
            os.startfile("ms-settings:notifications")
            return {"ok": True}
        except OSError as exc:
            return {"ok": False, "error": f"Windows Settings could not be opened: {exc}"}

    def restart_now(self):
        """Restart the laptop in one minute (to finish an install). The person can still stop it."""
        try:
            r = subprocess.run(["shutdown.exe", "/r", "/t", "60", "/c",
                                "IO Store: Windows restarts in 1 minute to finish installing. Save your work now."],
                               capture_output=True, text=True, timeout=30, creationflags=0x08000000)
        except (OSError, subprocess.SubprocessError) as exc:
            self._log.warning("Restart could not be started: %s", exc)
            return {"ok": False, "error": "Windows did not start the restart. Restart from the Start menu.", "code": "restart"}
        if r.returncode != 0:
            self._log.warning("Restart could not be started: %s", (r.stdout + r.stderr).strip()[:200])
            return {"ok": False, "error": "Windows did not start the restart. Restart from the Start menu.", "code": "restart"}
        self._log.info("Restart in 1 minute started by the person (to finish installing)")
        return {"ok": True}

    def restart_cancel(self):
        try:
            r = subprocess.run(["shutdown.exe", "/a"], capture_output=True, text=True, timeout=30, creationflags=0x08000000)
        except (OSError, subprocess.SubprocessError):
            return {"ok": False, "error": "The restart could not be stopped.", "code": "restart"}
        return {"ok": r.returncode == 0} if r.returncode == 0 else {"ok": False, "error": "No restart was waiting.", "code": "restart"}

    def request_admin(self, minutes, reason, extra=None):
        return safe_ask("request_admin", {"minutes": minutes, "reason": reason, **self._extra(extra)}, timeout=45)

    def suggest(self, name, reason=""):
        return safe_ask("suggest", {"name": name, "reason": reason}, timeout=45)

    def cancel(self, request_id):
        return safe_ask("cancel", {"request_id": request_id}, timeout=45)

    def uninstall(self, app_id):
        return safe_ask("uninstall", {"app_id": app_id}, timeout=45)

    def end_admin(self):
        return safe_ask("end_admin", {}, timeout=60)

    # apps on this laptop ("Installed" page)
    def installed(self):
        return safe_ask("installed", {}, timeout=45)

    def uninstall_other(self, key):
        return safe_ask("uninstall_other", {"key": str(key or "")}, timeout=45)

    def ask_uninstall(self, key, reason="", extra=None):
        return safe_ask("ask_uninstall", {"key": str(key or ""), "reason": reason, **self._extra(extra)}, timeout=45)

    def app_icon(self, key):
        """The real icon of an app on this laptop (appicons.py), as a picture the page can show. An app with no
        icon in Windows: the picture its website gives (the agent fetches and keeps it); pending: asked for now,
        the page asks once more a little later."""
        from . import appicons, mine
        key = str(key or "")[:260]
        try:
            data = appicons.icon_for(key, mine.my_sid() or "", self._log)
        except Exception:  # noqa: BLE001 - the page keeps the letter tile
            data = None
        if data:
            return {"ok": True, "data": data}
        web = safe_ask("web_logo", {"key": key}, timeout=10)
        if web.get("ok") and web.get("b64") and web.get("mime") in WEB_KINDS:
            return {"ok": True, "data": "data:" + web["mime"] + ";base64," + str(web["b64"]), "from": "website"}
        return {"ok": False, "data": None, "pending": bool(web.get("ok") and web.get("pending"))}

    def _mine_jobs(self):
        with self._mine_lock:
            if self._mine is None:
                from . import mine
                from .minejobs import MineJobs
                self._mine = MineJobs(mine.uninstall, self._log, after=self._mine_ended)
            return self._mine

    def _mine_ended(self, key, name, answer):
        """An uninstall from the person's own profile has ended: the agent reads the installed apps again now, and
        Windows shows a notification (the same words as when the agent uninstalls an app)."""
        from . import toast
        from .minejobs import notice_for
        safe_ask("apps_changed", {}, timeout=10)
        answer = answer if isinstance(answer, dict) else {}
        n = notice_for(name, answer)
        if answer.get("ok") and winbits.read_json(self._prefs_path).get("notify_apps") is False:
            self._log.info("Notification not shown (notifications for apps are off in Settings): %s", n["title"])
            return
        res = toast.run_helper("show", n, winbits.pythonw())
        if res.get("ok"):
            self._log.info("Notification shown: %s", n["title"])
        else:
            self._log.warning("Windows did not show the notification %s: %s", n["title"], str(res.get("error"))[:200])

    def uninstall_mine(self, key, name=""):
        """An app only in the person's own profile: uninstalled here, as the person (mine.py), in the background.
        The answer comes at once ({"started": true}); the page asks mine_state() until it has ended (minejobs.py)."""
        try:
            return self._mine_jobs().start(str(key or ""), str(name or ""))
        except Exception as exc:  # noqa: BLE001 - the page always gets an answer
            self._log.exception("Uninstall from the person's own profile could not start")
            return {"ok": False, "error": f"It did not work ({type(exc).__name__}).", "code": "internal"}

    def mine_state(self):
        """Own-profile uninstalls still running, and the ones that ended since the page last asked."""
        try:
            return self._mine_jobs().state()
        except Exception as exc:  # noqa: BLE001
            self._log.exception("Own-profile uninstall state could not be read")
            return {"ok": False, "error": f"It did not work ({type(exc).__name__}).", "code": "internal"}

    def repair(self):
        """ "Repair" when the IO Store service does not answer: start the laptop package's watchdog now (it runs as
        SYSTEM and repairs the service). Everyone may start it; it does nothing else."""
        try:
            r = subprocess.run(["schtasks.exe", "/run", "/tn", REPAIR_TASK], capture_output=True, text=True,
                               timeout=30, creationflags=0x08000000)
        except (OSError, subprocess.SubprocessError) as exc:
            self._log.warning("Repair could not be started: %s", exc)
            return {"ok": False, "error": TEXT_REPAIR_LATER, "code": "repair_unavailable"}
        if r.returncode == 0:
            self._log.info("Repair started (the IO Store watchdog)")
            return {"ok": True}
        self._log.warning("Repair could not be started: %s", (r.stdout + r.stderr).strip()[:200])
        return {"ok": False, "error": TEXT_REPAIR_LATER, "code": "repair_unavailable"}

    def retry(self):
        """ "Try again": the agent tries the server now (up to about 20 seconds when it is away)."""
        return safe_ask("retry", {}, timeout=40)

    def wait(self, since=-1):
        """Answered as soon as something changes (or after about 25 seconds)."""
        return safe_ask("wait", {"since": since if isinstance(since, int) else -1}, timeout=40)

    # the app itself
    def about(self):
        def data_url(name: str) -> str:
            f = winbits.UI / name
            try:
                return "data:image/png;base64," + base64.b64encode(f.read_bytes()).decode("ascii")
            except OSError:
                return ""
        logo_url, logo_day = data_url("logo-white.png"), data_url("logo-navy.png")      # dark mode, light mode
        return {"ok": True, "version": VERSION, "product": PRODUCT, "logo": logo_url, "logo_day": logo_day,
                "page": take_page(), "prefs": winbits.read_json(self._prefs_path)}

    PREF_VALUES = {"theme": ("dark", "light", "system"), "notify_apps": (True, False)}

    def set_pref(self, key, value):
        """This person's own choices (Settings): colours, and notifications for apps. Kept in app.json; the small
        icon next to the clock reads notify_apps before it shows an app's notification."""
        allowed = self.PREF_VALUES.get(key)
        if allowed is None or value not in allowed or (key == "notify_apps" and not isinstance(value, bool)):
            return {"ok": False}
        prefs = winbits.read_json(self._prefs_path)
        prefs[key] = value
        try:
            winbits.write_json(self._prefs_path, prefs)
        except OSError:
            return {"ok": False}
        return {"ok": True, "prefs": prefs}

    # Settings (rc.30): the laptop's update choices are the agent's (it tells IT, and no update starts by itself)
    def settings(self):
        return safe_ask("settings", {}, timeout=15)

    def set_settings(self, data):
        d = data if isinstance(data, dict) else {}
        return safe_ask("set_settings", {k: d[k] for k in ("auto_updates", "hold_metered") if isinstance(d.get(k), bool)},
                        timeout=15)

    def ready(self, report=None):
        """The page says it has loaded (used by the self-test: python IOStore.pyw --check)."""
        if self._check is not None:
            self._check["report"] = report if isinstance(report, dict) else {}
            self._check["done"].set()
        return {"ok": True}


def _page_html() -> str:
    html = (winbits.UI / "index.html").read_text(encoding="utf-8")
    css = (winbits.UI / "app.css").read_text(encoding="utf-8")
    js = (winbits.UI / "app.js").read_text(encoding="utf-8")
    return html.replace("/*APP_CSS*/", css).replace("/*APP_JS*/", js)


def _my_window() -> int:
    """The handle of this process's IO Store window (0 when not found yet)."""
    found = []
    pid = ctypes.windll.kernel32.GetCurrentProcessId()

    def each(hwnd, _):
        if win32gui.IsWindowVisible(hwnd) and win32gui.GetWindowText(hwnd) == TITLE:
            if win32process.GetWindowThreadProcessId(hwnd)[1] == pid:
                found.append(hwnd)
        return True
    win32gui.EnumWindows(each, None)
    return found[0] if found else 0


def _set_icon(hwnd: int) -> None:
    for which, metric in ((win32con.ICON_SMALL, win32con.SM_CXSMICON), (win32con.ICON_BIG, win32con.SM_CXICON)):
        size = ctypes.windll.user32.GetSystemMetrics(metric)
        try:
            h = win32gui.LoadImage(0, str(winbits.ICON), win32con.IMAGE_ICON, size, size, win32con.LR_LOADFROMFILE)
            win32gui.SendMessage(hwnd, win32con.WM_SETICON, which, int(h))
        except Exception:  # noqa: BLE001 - only the icon
            pass


def _size() -> tuple[int, int]:
    """1080 x 720, or less on a small screen (in the screen's own scale, like pywebview)."""
    try:
        from ctypes import wintypes
        rect = wintypes.RECT()
        ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0)      # SPI_GETWORKAREA
        scale = (ctypes.windll.user32.GetDpiForSystem() or 96) / 96
        w = (rect.right - rect.left) / scale
        h = (rect.bottom - rect.top) / scale
        return max(760, min(1080, int(w * 0.92))), max(520, min(720, int(h * 0.94)))
    except Exception:  # noqa: BLE001
        return 1080, 720


def _front(hwnd: int) -> None:
    if not hwnd:
        return
    try:
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        else:
            win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
        win32gui.SetForegroundWindow(hwnd)
    except Exception:  # noqa: BLE001 - Windows may refuse the focus; the taskbar button then flashes
        pass


def main(check: bool = False) -> int:
    log = winbits.setup_log("window")
    winbits.set_app_id()
    single = winbits.Single(winbits.WINDOW_MUTEX)
    if not single.ok:
        winbits.ask_window_to_show()
        return 0
    try:
        import webview
    except ImportError:
        log.error("pywebview is missing, so the IO Store window cannot open")
        ctypes.windll.user32.MessageBoxW(0, "The IO Store window could not open (a part is missing). Please tell IT.",
                                         "IO Store", 0x10)
        return 2

    api = Api(log)
    if check:
        api._check = {"done": threading.Event(), "report": None}
    width, height = _size()
    window = webview.create_window(TITLE, html=_page_html(), js_api=api, width=width, height=height,
                                   min_size=(760, 520), background_color="#011219")      # the dark Mica ground (app.css --bg, Ocean)
    api._window = window
    show = winbits.show_event()
    closed = threading.Event()
    try:
        window.events.closed += closed.set
    except Exception:  # noqa: BLE001 - very old pywebview: the loop below then ends with the process
        pass

    def started():
        hwnd = 0
        for _ in range(100):
            hwnd = _my_window()
            if hwnd:
                break
            time.sleep(0.1)
        _set_icon(hwnd)
        _front(hwnd)
        if check:
            ok = api._check["done"].wait(30)
            log.info("Self-check: page loaded=%s report=%s", ok, api._check["report"])
            if sys.stdout is not None:
                print(f"CHECK page_loaded={ok} report={json.dumps(api._check['report'])}", flush=True)
            time.sleep(1)
            window.destroy()
            return
        while not closed.is_set():      # the small icon or a second start asks this window to come to the front
            if win32event.WaitForSingleObject(show, 1000) == win32event.WAIT_OBJECT_0:
                hwnd = _my_window() or hwnd
                _front(hwnd)
                page = take_page()
                if page:
                    try:
                        window.evaluate_js(f"window.IOStore && window.IOStore.go({page!r})")
                    except Exception:  # noqa: BLE001
                        pass

    log.info("IO Store window opening (%s)", VERSION)
    try:
        webview.start(started, gui="edgechromium", debug=False, private_mode=True)
    except TypeError:          # an older pywebview without private_mode
        webview.start(started, gui="edgechromium", debug=False)
    log.info("IO Store window closed")
    if check:
        return 0 if api._check["done"].is_set() else 1
    return 0
