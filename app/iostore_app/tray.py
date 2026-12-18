"""The small IO Store icon next to the clock (Windows only).

It starts when the person signs in and stays while they are signed in. It keeps one "wait" question open
to the agent, which answers the moment something changes (and every 25 seconds anyway), and shows a
Windows notification when something changes for this person: an app installed (or not), IT approved or
said no, admin time started, ends in 5 minutes, or ended. So notifications come within a second or two.

Click the icon (or a notification) to open the IO Store window. Right-click for a short menu.

The notifications are Windows' own (toast.py: in the corner and in the notification list, with IO Store's name and
icon; a click opens the right page), shown one after the other by a helper process. When Windows has them turned
off for IO Store, the log says so (and the IO Store window shows it). Only when the helper fails is the old balloon
of the small icon used.

It also installs the apps that install only for this person (personjob.py): when the agent hands such an install
to this person, the status says so, and the icon runs it as the person, in the background.

And it closes an app for its update, as the person (closeapp.py): when they click Close and update, or at IT's
deadline (after a warning). After the update it opens the app again.
"""

from __future__ import annotations

import queue
import threading
import time

import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32con
import win32gui

from . import netcost, notices, toast, winbits
from .pipeclient import safe_ask

WM_TRAY = win32con.WM_USER + 20
WM_NOTE = win32con.WM_APP + 1
WM_READD = win32con.WM_APP + 2
NIN_BALLOONUSERCLICK = win32con.WM_USER + 5
NIIF_INFO = 0x00000001
AWAY_SECONDS = 15                # when the agent cannot be reached, try again this often
REQUESTS_SECONDS = 60            # requests are asked at once on a change, and at least this often
GAP_SECONDS = 4
METERED_SECONDS = 180            # how often Windows is asked whether the connection is metered (Settings, rc.30)
ID_OPEN, ID_ADMIN, ID_REQUESTS = 1001, 1002, 1003


class Tray:
    def __init__(self, log):
        self.log = log
        self.notes: queue.Queue = queue.Queue()
        self.toasts: queue.Queue = queue.Queue()   # notifications to show, one after the other (toast.py)
        self.notify_state = ""                      # the last thing Windows said about IO Store's notifications
        self.stop = threading.Event()
        self.tip = "IO Store"
        self.admin_line = ""
        self.added = False
        self.last_page = "store"
        self.memory_path = winbits.app_dir() / "notices.json"
        self.jobs_started: set = set()
        self.checks_started: set = set()     # update checks of this person's own apps already run (agent's tokens)
        self.registers_started: set = set()  # app packages IT installed for everyone, added for this person (tokens)
        self.next_metered = 0.0              # when Windows is asked next whether the connection is metered
        self.metered_said = None             # the last answer told to the agent (logged when it changes)
        self.closes_started: set = set()     # apps closed for their update (the agent's tokens)
        self.reopen_path = winbits.app_dir() / "reopen.json"    # apps to open again after their update: job id -> paths
        self.hinst = win32api.GetModuleHandle(None)
        self.taskbar_created = win32gui.RegisterWindowMessage("TaskbarCreated")
        wc = win32gui.WNDCLASS()
        wc.hInstance = self.hinst
        wc.lpszClassName = winbits.TRAY_CLASS
        wc.lpfnWndProc = {
            win32con.WM_DESTROY: self.on_destroy,
            win32con.WM_COMMAND: self.on_command,
            win32con.WM_ENDSESSION: self.on_endsession,
            WM_TRAY: self.on_tray,
            WM_NOTE: self.on_note,
            WM_READD: self.on_readd,
            self.taskbar_created: self.on_readd,
        }
        atom = win32gui.RegisterClass(wc)
        self.hwnd = win32gui.CreateWindow(atom, "IO Store", win32con.WS_OVERLAPPED, 0, 0, win32con.CW_USEDEFAULT,
                                          win32con.CW_USEDEFAULT, 0, 0, self.hinst, None)
        win32gui.UpdateWindow(self.hwnd)
        size = win32api.GetSystemMetrics(win32con.SM_CXSMICON)
        try:
            self.hicon = win32gui.LoadImage(self.hinst, str(winbits.ICON), win32con.IMAGE_ICON, size, size,
                                            win32con.LR_LOADFROMFILE)
        except pywintypes.error:
            self.log.warning("The IO Store icon file could not be loaded; using the standard one")
            self.hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
        self.add()

    # ------------------------------------------------------------------ the icon
    def _nid(self, flags: int, *extra):
        return (self.hwnd, 0, flags, WM_TRAY, self.hicon, self.tip) + extra

    def add(self) -> None:
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, self._nid(win32gui.NIF_ICON | win32gui.NIF_MESSAGE
                                                                   | win32gui.NIF_TIP))
            self.added = True
        except pywintypes.error:
            try:       # it may still be there (for example after a quick restart of this app)
                win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, self._nid(win32gui.NIF_ICON | win32gui.NIF_MESSAGE
                                                                          | win32gui.NIF_TIP))
                self.added = True
            except pywintypes.error:
                self.added = False     # the taskbar is not ready yet: tried again every 15 seconds

    def set_tip(self, tip: str) -> None:
        if tip != self.tip:
            self.tip = tip
            if self.added:
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, self._nid(win32gui.NIF_TIP))
                except pywintypes.error:
                    self.added = False

    def balloon(self, title: str, text: str) -> None:
        if not self.added:
            self.add()
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, self._nid(win32gui.NIF_INFO, (text or " ")[:250], 10000,
                                                                      title[:63], NIIF_INFO))
        except pywintypes.error as exc:
            self.log.warning("A notification could not be shown: %s", exc)

    # ------------------------------------------------------------------ window messages
    def on_destroy(self, hwnd, msg, wparam, lparam):
        self.stop.set()
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self.hwnd, 0))
        except pywintypes.error:
            pass
        win32gui.PostQuitMessage(0)
        return 0

    def on_endsession(self, hwnd, msg, wparam, lparam):
        if wparam:
            win32gui.DestroyWindow(self.hwnd)
        return 0

    def on_readd(self, hwnd, msg, wparam, lparam):
        self.add()
        return 0

    def on_tray(self, hwnd, msg, wparam, lparam):
        if lparam in (win32con.WM_LBUTTONUP, NIN_BALLOONUSERCLICK):
            self.open(self.last_page if lparam == NIN_BALLOONUSERCLICK else "")
        elif lparam == win32con.WM_RBUTTONUP:
            self.menu()
        return 0

    def on_note(self, hwnd, msg, wparam, lparam):
        while True:
            try:
                kind, a, b = self.notes.get_nowait()
            except queue.Empty:
                break
            if kind == "tip":
                self.set_tip(a)
                self.admin_line = b
            elif kind == "note":
                self.last_page = b.get("page") or "store"
                self.toasts.put((a, b))
            elif kind == "balloon":
                self.last_page = b.get("page") or "store"
                self.balloon(a, b.get("text") or "")
        return 0

    def on_command(self, hwnd, msg, wparam, lparam):
        cmd = win32api.LOWORD(wparam)
        page = {ID_OPEN: "", ID_ADMIN: "admin", ID_REQUESTS: "requests"}.get(cmd)
        if page is not None:
            self.open(page)
        return 0

    def menu(self) -> None:
        m = win32gui.CreatePopupMenu()
        win32gui.AppendMenu(m, win32con.MF_STRING, ID_OPEN, "Open IO Store")
        win32gui.SetMenuDefaultItem(m, ID_OPEN, False)
        if self.admin_line:
            win32gui.AppendMenu(m, win32con.MF_STRING, ID_ADMIN, self.admin_line)
        win32gui.AppendMenu(m, win32con.MF_STRING, ID_REQUESTS, "My requests")
        x, y = win32gui.GetCursorPos()
        win32gui.SetForegroundWindow(self.hwnd)
        win32gui.TrackPopupMenu(m, win32con.TPM_LEFTALIGN | win32con.TPM_BOTTOMALIGN | win32con.TPM_RIGHTBUTTON,
                                x, y, 0, self.hwnd, None)
        win32gui.PostMessage(self.hwnd, win32con.WM_NULL, 0, 0)
        win32gui.DestroyMenu(m)

    def open(self, page: str) -> None:
        try:
            if page:
                winbits.write_json(winbits.app_dir() / "open-page.json", {"page": page, "at": time.time()})
            winbits.open_window()
        except Exception:  # noqa: BLE001
            self.log.exception("The IO Store window could not be opened")

    # ------------------------------------------------------------------ asking the agent
    def poll(self) -> None:
        memory = winbits.read_json(self.memory_path)
        next_requests = 0.0
        version = -1
        while not self.stop.is_set():
            try:
                if not self.added:
                    win32gui.PostMessage(self.hwnd, WM_READD, 0, 0)
                w = safe_ask("wait", {"since": version}, timeout=40)
                if w.get("ok"):
                    changed = w.get("version") != version
                    version = w.get("version")
                else:
                    changed = True
                    version = -1
                st = safe_ask("status", timeout=10)
                status = st if st.get("ok") else None
                pj = (status or {}).get("person_job")
                if isinstance(pj, dict) and isinstance(pj.get("id"), int) and pj["id"] not in self.jobs_started:
                    self.jobs_started.add(pj["id"])
                    threading.Thread(target=self.person_job, args=(pj,), name="person-job", daemon=True).start()
                pc = (status or {}).get("person_check")
                if isinstance(pc, str) and pc and pc not in self.checks_started:
                    self.checks_started.add(pc)
                    threading.Thread(target=self.person_check, args=(pc,), name="person-check", daemon=True).start()
                for item in (status or {}).get("person_register") or []:
                    token = item.get("token") if isinstance(item, dict) else None
                    if isinstance(token, str) and token and token not in self.registers_started:
                        self.registers_started.add(token)
                        threading.Thread(target=self.person_register, args=(item,), name="person-register",
                                         daemon=True).start()
                for item in (status or {}).get("close_now") or []:
                    if isinstance(item, dict):
                        self.close_for_update(item)
                for item in (status or {}).get("close_done") or []:
                    if isinstance(item, dict) and isinstance(item.get("job_id"), int):
                        self.reopen_after(item)
                admin = (status or {}).get("admin") if isinstance((status or {}).get("admin"), dict) else None
                running = admin.get("ends_utc") if admin and admin.get("running") else None
                rows = None
                if changed or time.monotonic() >= next_requests:
                    rq = safe_ask("requests", {}, timeout=45)
                    if rq.get("ok"):
                        rows = rq.get("rows") or []
                    next_requests = time.monotonic() + REQUESTS_SECONDS
                found, new_memory = notices.compare(memory, status, rows)
                if new_memory != memory:
                    memory = new_memory
                    try:
                        winbits.write_json(self.memory_path, memory)
                    except OSError as exc:
                        self.log.warning("Could not save what was shown: %s", exc)
                net = (status or {}).get("net") if isinstance((status or {}).get("net"), dict) else {}
                if running:
                    until = notices.clock(running)
                    self.notes.put(("tip", f"IO Store - admin rights until {until}", f"Admin time until {until}"))
                elif status is None and st.get("agent") is False:
                    self.notes.put(("tip", "IO Store - the IO Store service is not running", ""))
                elif net.get("state") == "office":
                    self.notes.put(("tip", "IO Store - not on the office network: connect to the VPN", ""))
                elif net.get("title"):
                    self.notes.put(("tip", f"IO Store - {net['title']}", ""))
                else:
                    self.notes.put(("tip", "IO Store", ""))
                win32gui.PostMessage(self.hwnd, WM_NOTE, 0, 0)
                if time.monotonic() >= self.next_metered:
                    self.next_metered = time.monotonic() + METERED_SECONDS
                    threading.Thread(target=self.metered, name="metered", daemon=True).start()
                quiet = winbits.read_json(winbits.app_dir() / "app.json").get("notify_apps") is False
                for n in found:
                    if quiet and notices.is_app_done(n):
                        self.log.info("Notification not shown (notifications for apps are off in Settings): %s", n["title"])
                        continue
                    self.log.info("Notification: %s", n["title"])
                    self.notes.put(("note", n["title"], n))
                    win32gui.PostMessage(self.hwnd, WM_NOTE, 0, 0)
                    self.stop.wait(GAP_SECONDS)
                if not w.get("ok"):
                    self.stop.wait(AWAY_SECONDS)     # the agent is not there: no "wait" to hold, so pause
            except Exception:  # noqa: BLE001 - the icon keeps working
                self.log.exception("Problem asking the IO Store service")
                self.stop.wait(AWAY_SECONDS)

    def metered(self) -> None:
        """Ask Windows whether the connection is metered (as this person) and tell the agent (Settings, rc.30)."""
        try:
            value, kind = netcost.read()
            safe_ask("net_cost", {"metered": value, "kind": kind}, timeout=10)
            if (value, kind) != self.metered_said:
                self.metered_said = (value, kind)
                self.log.info("Connection: %s (%s)", "metered" if value else "not metered" if value is False else "not known",
                              kind)
        except Exception:  # noqa: BLE001 - only a hint for automatic updates
            self.log.warning("Could not read whether the connection is metered", exc_info=True)

    def close_for_update(self, item: dict) -> None:
        """Close an app for its update: at once when the person clicked Close and update; at IT's deadline when
        the time comes (the notification told them 15 minutes before)."""
        token = item.get("token")
        if not isinstance(token, str) or not token or token in self.closes_started:
            return
        at = notices.parse(item.get("at")) if item.get("forced") else None
        if at is not None and at.timestamp() > time.time():
            return                                   # not yet: the poll comes back at least every 25 seconds
        self.closes_started.add(token)
        threading.Thread(target=self._close, args=(item,), name="close-app", daemon=True).start()

    def _close(self, item: dict) -> None:
        from . import closeapp
        res = {"closed": [], "ended": [], "still_open": []}
        try:
            folders = [str(f) for f in item.get("folders") or [] if isinstance(f, str)]
            res = closeapp.close_programs(folders, force=bool(item.get("forced")), log=self.log)
            if res["closed"]:
                kept = winbits.read_json(self.reopen_path)
                kept[str(item.get("job_id"))] = {"paths": res["closed"], "name": str(item.get("name") or ""),
                                                 "at": time.time()}
                winbits.write_json(self.reopen_path, {k: v for k, v in kept.items()
                                                      if isinstance(v, dict) and time.time() - v.get("at", 0) < 86400})
        except Exception:  # noqa: BLE001 - the agent hears it, and the person can close it themselves
            self.log.exception("An app could not be closed for its update")
        safe_ask("closed_for_update", {"job_id": item.get("job_id"), "token": item.get("token"),
                                       "still_open": res.get("still_open") or []}, timeout=30)

    def reopen_after(self, item: dict) -> None:
        """An update this icon closed the app for has ended: open the app again (also when the update failed)."""
        kept = winbits.read_json(self.reopen_path)
        rec = kept.pop(str(item["job_id"]), None)
        if not isinstance(rec, dict):
            return
        winbits.write_json(self.reopen_path, kept)
        from . import closeapp
        name = str(rec.get("name") or item.get("name") or "The app")
        try:
            started = closeapp.reopen([str(p) for p in rec.get("paths") or [] if isinstance(p, str)], name)
        except Exception:  # noqa: BLE001 - the person opens it themselves
            self.log.exception("%s could not be opened again", name)
            started = []
        if not started:
            self.notes.put(("note", f"Open {name} again", {"title": f"Open {name} again",
                                                            "text": "Its update has finished. Open it from the Start menu.",
                                                            "page": "updates"}))
            win32gui.PostMessage(self.hwnd, WM_NOTE, 0, 0)

    def person_check(self, token: str) -> None:
        """The agent checked for updates: read which apps in this person's own profile have a newer version, as
        them (personjob.list_upgrades), so the Updates page offers them too."""
        from . import personjob
        try:
            personjob.list_upgrades(token, lambda op, data: safe_ask(op, data, timeout=30), self.log)
        except Exception as exc:  # noqa: BLE001 - the agent must hear how it ended
            self.log.exception("The update check of this person's own apps could not run")
            safe_ask("person_updates", {"token": token, "exit_code": None,
                                        "list": f"The IO Store app had a problem ({type(exc).__name__})."}, timeout=30)

    def person_register(self, item: dict) -> None:
        """IT installed a Microsoft Store-type app for everyone: add it for this person now (as them), instead of at
        their next sign-in."""
        from . import personjob
        try:
            personjob.register(item, lambda op, data: safe_ask(op, data, timeout=30), self.log)
        except Exception as exc:  # noqa: BLE001 - the agent must hear how it ended
            self.log.exception("An app package could not be added for this person")
            safe_ask("person_registered", {"family": item.get("family"), "token": item.get("token"), "ok": False,
                                           "message": f"The IO Store app had a problem ({type(exc).__name__})."},
                     timeout=30)

    def person_job(self, job: dict) -> None:
        """An app that installs only for this person: run it as them (personjob.py)."""
        from . import personjob
        try:
            personjob.run(job, lambda op, data: safe_ask(op, data, timeout=30), self.log)
        except Exception as exc:  # noqa: BLE001 - the agent must hear how it ended
            self.log.exception("The install for this person could not run")
            safe_ask("person_job_done", {"id": job["id"], "exit_code": None,
                                         "output": f"The IO Store app had a problem ({type(exc).__name__})."}, timeout=30)

    # ------------------------------------------------------------------ Windows notifications
    def register(self) -> None:
        """IO Store as a sender of notifications (name, icon, in Settings) and iostore: links, for this person."""
        try:
            done = toast.register(winbits.pythonw(), str(winbits.LAUNCHER), str(winbits.UI / "io-store-256.png"),
                                  str(winbits.ICON))
            if done:
                self.log.info("IO Store is set up as a sender of Windows notifications (%d value(s))", len(done))
        except Exception:  # noqa: BLE001 - notifications then come the old way
            self.log.exception("IO Store could not be set up as a sender of Windows notifications")

    def show_notes(self) -> None:
        """Show each notification with Windows' own notifications, one after the other."""
        while not self.stop.is_set():
            try:
                title, n = self.toasts.get(timeout=1)
            except queue.Empty:
                continue
            res = self.notify(title, n)
            state = str(res.get("setting") or "")
            if res.get("ok"):
                self.log.info("Notification shown: %s", title)
            elif state not in ("enabled", "unknown"):
                if state != self.notify_state:      # said once, not for every notification
                    self.log.warning("Windows did not show the notification: %s (%s)",
                                     toast.SETTING_TEXT.get(state, state), state)
            else:
                self.log.warning("The notification could not be shown the new way (%s); the small icon shows it",
                                 res.get("error") or "no reason")
                self.notes.put(("balloon", title, n))
                try:
                    win32gui.PostMessage(self.hwnd, WM_NOTE, 0, 0)
                except pywintypes.error:
                    pass
            self.notify_state = state

    def notify(self, title: str, n: dict) -> dict:
        return toast.run_helper("show", {"title": title, "text": str(n.get("text") or ""),
                                         "page": str(n.get("page") or "store")}, winbits.pythonw())

    def run(self) -> None:
        self.register()
        threading.Thread(target=self.show_notes, name="notifications", daemon=True).start()
        threading.Thread(target=self.poll, name="poll", daemon=True).start()
        win32gui.PumpMessages()


def main() -> int:
    log = winbits.setup_log("tray")
    winbits.set_app_id()
    single = winbits.Single(winbits.TRAY_MUTEX)
    if not single.ok:
        log.info("The IO Store icon is already running for this person")
        return 0
    log.info("IO Store icon starting")
    Tray(log).run()
    log.info("IO Store icon stopped")
    return 0
