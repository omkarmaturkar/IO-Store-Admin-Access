"""Windows notifications of the IO Store app, the way Windows 10 and 11 show them for every app (toasts in the
corner and in the notification list), with the app's own name and icon, and a click that opens the right page.

The old way (a balloon from the small icon next to the clock) is shown by Windows 11 only in some cases, so on many
laptops nothing appeared. Toasts are made with Windows' own notification functions (WinRT, through ctypes: nothing
to install). They run in a short separate process (this file runs on its own: python -I toast.py ...), so a problem
in Windows can never stop the small icon next to the clock.

    toast.py show <in.json> <out.json>    show one notification: {"title", "text", "page"}
    toast.py check <out.json>             only whether Windows lets IO Store show notifications

The answer (out.json): {"ok": shown, "setting": enabled | off_for_app | off_for_person | off_by_policy |
off_by_manifest | unknown, "quiet": Windows' notification state (accepts, busy, quiet_time, presentation,
full_screen, ...), "error": text}. Exit code 0: shown (or check: allowed); 3: Windows has them turned off; 1: an error.
"""

from __future__ import annotations

import ctypes
import json
import sys
import uuid
from xml.sax.saxutils import escape

APP_ID = "InfoOrigin.IOStore"        # the same as iostore_app.APP_ID (this file also runs on its own)
DISPLAY_NAME = "IO Store"
SCHEME = "iostore"                   # iostore:updates opens the IO Store on its Updates page (a click on a notification)
PAGES = ("store", "installed", "updates", "admin", "requests", "laptop", "suggest")
SETTINGS = {0: "enabled", 1: "off_for_app", 2: "off_for_person", 3: "off_by_policy", 4: "off_by_manifest"}
QUNS = {1: "not_present", 2: "busy", 3: "full_screen", 4: "presentation", 5: "accepts", 6: "quiet_time", 7: "app"}
SETTING_TEXT = {
    "off_for_app": "Notifications from IO Store are turned off in Windows (Settings, System, Notifications, IO Store).",
    "off_for_person": "Notifications are turned off for all apps in Windows (Settings, System, Notifications).",
    "off_by_policy": "Notifications are turned off on this laptop by a company policy.",
    "off_by_manifest": "Windows does not allow notifications for this app.",
}
RPC_E_CHANGED_MODE = -2147417850

# the WinRT interfaces used (Windows.UI.Notifications and Windows.Data.Xml.Dom)
IID_TOAST_MANAGER_STATICS = "50ac103f-d235-4598-bbef-98fe4d1a3ad4"   # IToastNotificationManagerStatics
IID_TOAST_FACTORY = "04124b20-82c6-4229-b109-fd9ed4662b53"           # IToastNotificationFactory
IID_XML_DOCUMENT_IO = "6cd0e74e-ee65-4489-9ebf-ca43e87ba637"         # IXmlDocumentIO
IID_XML_DOCUMENT = "f7f3a506-1e87-42d6-bcfb-b8c809fa5494"            # IXmlDocument
# vtable slots: IUnknown (0-2) and IInspectable (3-5) come first
SLOT_CREATE_NOTIFIER_WITH_ID = 7     # IToastNotificationManagerStatics.CreateToastNotifierWithId
SLOT_LOAD_XML = 6                    # IXmlDocumentIO.LoadXml
SLOT_CREATE_TOAST = 6                # IToastNotificationFactory.CreateToastNotification
SLOT_SHOW = 6                        # IToastNotifier.Show
SLOT_SETTING = 8                     # IToastNotifier.get_Setting


def page_of(uri: str) -> str:
    """'iostore:updates' (or iostore://updates/) -> 'updates'; anything else -> '' (never a path or a command)."""
    text = str(uri or "").strip().lower()
    if not text.startswith(SCHEME + ":"):
        return ""
    page = text[len(SCHEME) + 1:].strip("/").split("/")[0].split("?")[0]
    return page if page in PAGES else ""


def toast_xml(title: str, text: str, page: str = "") -> str:
    """The notification as Windows reads it: a title, one line of text, a click opens the IO Store's page."""
    q = {'"': "&quot;"}
    launch = f"{SCHEME}:{page if page in PAGES else 'store'}"
    return ('<toast activationType="protocol" launch="%s"><visual><binding template="ToastGeneric">'
            '<text>%s</text><text>%s</text></binding></visual></toast>'
            % (escape(launch, q), escape(str(title or "IO Store")[:120], q), escape(str(text or "")[:300], q)))


# --------------------------------------------------------------------------- registration (as the person, HKCU)
def register(pythonw: str, launcher: str, icon_png: str, icon_ico: str, winreg=None) -> list[str]:
    """Tell Windows about the IO Store as a sender of notifications (its name and icon, listed in Settings,
    Notifications) and about iostore: links (a click on a notification opens the page). Only for this person
    (HKCU); changed values only. Returns what was written."""
    if winreg is None:
        import winreg
    written: list[str] = []
    command = f'"{pythonw}" "{launcher}" --page-uri "%1"'
    want = [
        (rf"Software\Classes\AppUserModelId\{APP_ID}", "DisplayName", DISPLAY_NAME),
        (rf"Software\Classes\AppUserModelId\{APP_ID}", "IconUri", icon_png),
        (rf"Software\Classes\AppUserModelId\{APP_ID}", "ShowInSettings", 1),
        (rf"Software\Classes\{SCHEME}", "", "URL:IO Store"),
        (rf"Software\Classes\{SCHEME}", "URL Protocol", ""),
        (rf"Software\Classes\{SCHEME}\DefaultIcon", "", icon_ico),
        (rf"Software\Classes\{SCHEME}\shell\open\command", "", command),
    ]
    for path, name, value in want:
        kind = winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
                now, _t = winreg.QueryValueEx(k, name)
            if now == value:
                continue
        except OSError:
            pass
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, kind, value)
        written.append(f"{path}\\{name or '(default)'}")
    return written


# --------------------------------------------------------------------------- WinRT through ctypes
class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8)]


def _guid(text: str) -> _GUID:
    g = _GUID()
    ctypes.memmove(ctypes.byref(g), uuid.UUID(text).bytes_le, 16)
    return g


class WinRTError(Exception):
    pass


class _WinRT:
    def __init__(self):
        c = ctypes.WinDLL("combase")
        c.RoInitialize.argtypes = [ctypes.c_int]
        c.RoInitialize.restype = ctypes.c_long
        c.WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
        c.WindowsCreateString.restype = ctypes.c_long
        c.WindowsDeleteString.argtypes = [ctypes.c_void_p]
        c.WindowsDeleteString.restype = ctypes.c_long
        c.RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)]
        c.RoGetActivationFactory.restype = ctypes.c_long
        c.RoActivateInstance.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        c.RoActivateInstance.restype = ctypes.c_long
        self.c = c
        self.objects: list[ctypes.c_void_p] = []
        self.strings: list[ctypes.c_void_p] = []
        hr = c.RoInitialize(1)                       # RO_INIT_MULTITHREADED
        if hr < 0 and hr != RPC_E_CHANGED_MODE:
            raise WinRTError(f"RoInitialize: 0x{hr & 0xFFFFFFFF:08X}")

    @staticmethod
    def check(hr: int, what: str) -> None:
        if hr < 0:
            raise WinRTError(f"{what}: 0x{hr & 0xFFFFFFFF:08X}")

    def string(self, text: str) -> ctypes.c_void_p:
        h = ctypes.c_void_p()
        self.check(self.c.WindowsCreateString(text, len(text.encode("utf-16-le")) // 2, ctypes.byref(h)),
                   "WindowsCreateString")
        self.strings.append(h)
        return h

    @staticmethod
    def call(obj: ctypes.c_void_p, slot: int, *args, argtypes=()) -> int:
        vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, *argtypes)(vtable[slot])
        return fn(obj, *args)

    def keep(self, obj: ctypes.c_void_p) -> ctypes.c_void_p:
        self.objects.append(obj)
        return obj

    def factory(self, class_name: str, iid: str) -> ctypes.c_void_p:
        out = ctypes.c_void_p()
        g = _guid(iid)
        self.check(self.c.RoGetActivationFactory(self.string(class_name), ctypes.byref(g), ctypes.byref(out)),
                   f"RoGetActivationFactory({class_name})")
        return self.keep(out)

    def activate(self, class_name: str) -> ctypes.c_void_p:
        out = ctypes.c_void_p()
        self.check(self.c.RoActivateInstance(self.string(class_name), ctypes.byref(out)),
                   f"RoActivateInstance({class_name})")
        return self.keep(out)

    def query(self, obj: ctypes.c_void_p, iid: str) -> ctypes.c_void_p:
        out = ctypes.c_void_p()
        g = _guid(iid)
        self.check(self.call(obj, 0, ctypes.byref(g), ctypes.byref(out),
                             argtypes=(ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p))), "QueryInterface")
        return self.keep(out)

    def close(self) -> None:
        for o in reversed(self.objects):
            if o.value:
                try:
                    self.call(o, 2)                  # Release
                except OSError:
                    pass
        for s in self.strings:
            self.c.WindowsDeleteString(s)
        self.objects, self.strings = [], []


def quiet_state() -> str:
    """Windows' own answer whether notifications pop up now (Do not disturb, a presentation, a full-screen game)."""
    try:
        state = ctypes.c_int(0)
        fn = ctypes.windll.shell32.SHQueryUserNotificationState
        fn.argtypes = [ctypes.POINTER(ctypes.c_int)]
        fn.restype = ctypes.c_long
        if fn(ctypes.byref(state)) < 0:
            return "unknown"
        return QUNS.get(state.value, "unknown")
    except (AttributeError, OSError):
        return "unknown"


def _notifier(rt: _WinRT) -> tuple[ctypes.c_void_p, str]:
    statics = rt.factory("Windows.UI.Notifications.ToastNotificationManager", IID_TOAST_MANAGER_STATICS)
    notifier = ctypes.c_void_p()
    rt.check(rt.call(statics, SLOT_CREATE_NOTIFIER_WITH_ID, rt.string(APP_ID), ctypes.byref(notifier),
                     argtypes=(ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))), "CreateToastNotifierWithId")
    rt.keep(notifier)
    value = ctypes.c_int(-1)
    hr = rt.call(notifier, SLOT_SETTING, ctypes.byref(value), argtypes=(ctypes.POINTER(ctypes.c_int),))
    return notifier, (SETTINGS.get(value.value, "unknown") if hr >= 0 else "unknown")


def check() -> dict:
    rt = None
    try:
        rt = _WinRT()
        _n, setting = _notifier(rt)
        return {"ok": setting in ("enabled", "unknown"), "setting": setting, "quiet": quiet_state(), "error": ""}
    except (WinRTError, OSError, AttributeError) as exc:   # AttributeError: not Windows
        return {"ok": False, "setting": "unknown", "quiet": quiet_state(), "error": str(exc)[:300]}
    finally:
        if rt is not None:
            rt.close()


def show(title: str, text: str, page: str = "") -> dict:
    rt = None
    try:
        rt = _WinRT()
        notifier, setting = _notifier(rt)
        if setting not in ("enabled", "unknown"):
            return {"ok": False, "setting": setting, "quiet": quiet_state(), "error": SETTING_TEXT.get(setting, "")}
        doc = rt.activate("Windows.Data.Xml.Dom.XmlDocument")
        rt.check(rt.call(rt.query(doc, IID_XML_DOCUMENT_IO), SLOT_LOAD_XML, rt.string(toast_xml(title, text, page)),
                         argtypes=(ctypes.c_void_p,)), "LoadXml")
        factory = rt.factory("Windows.UI.Notifications.ToastNotification", IID_TOAST_FACTORY)
        toast = ctypes.c_void_p()
        rt.check(rt.call(factory, SLOT_CREATE_TOAST, rt.query(doc, IID_XML_DOCUMENT), ctypes.byref(toast),
                         argtypes=(ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))), "CreateToastNotification")
        rt.keep(toast)
        rt.check(rt.call(notifier, SLOT_SHOW, toast, argtypes=(ctypes.c_void_p,)), "Show")
        return {"ok": True, "setting": setting, "quiet": quiet_state(), "error": ""}
    except (WinRTError, OSError, AttributeError) as exc:   # AttributeError: not Windows
        return {"ok": False, "setting": "unknown", "quiet": quiet_state(), "error": str(exc)[:300]}
    finally:
        if rt is not None:
            rt.close()


# --------------------------------------------------------------------------- the small icon asks through this
def run_helper(action: str, data: dict | None, python: str, timeout: float = 20, popen=None) -> dict:
    """Run this file in its own short process (show or check) and read its answer. Never raises."""
    import os
    import subprocess
    import tempfile
    from pathlib import Path
    popen = popen or subprocess.run
    tmp = Path(tempfile.mkdtemp(prefix="iostore-toast-"))
    src, out = tmp / "in.json", tmp / "out.json"
    try:
        args = [python, "-I", str(Path(__file__).resolve()), action]
        if action == "show":
            src.write_text(json.dumps(data or {}), encoding="utf-8")
            args.append(str(src))
        args.append(str(out))
        try:
            r = popen(args, capture_output=True, timeout=timeout, creationflags=0x08000000)
            code = r.returncode
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "setting": "unknown", "quiet": "unknown", "error": f"not started: {exc}"[:300]}
        try:
            answer = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            answer = {"ok": False, "setting": "unknown", "quiet": "unknown",
                      "error": f"no answer (exit code {code})"}
        answer["exit_code"] = code
        return answer
    finally:
        for f in (src, out):
            try:
                os.remove(f)
            except OSError:
                pass
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "check":
        res = check()
        out = argv[1]
    elif len(argv) >= 3 and argv[0] == "show":
        try:
            with open(argv[1], encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            data, res = None, {"ok": False, "setting": "unknown", "quiet": "unknown", "error": f"bad input: {exc}"}
        if data is not None:
            res = show(str(data.get("title") or ""), str(data.get("text") or ""), str(data.get("page") or ""))
        out = argv[2]
    else:
        return 2
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f)
    if res.get("ok"):
        return 0
    return 3 if res.get("setting") not in ("enabled", "unknown") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
