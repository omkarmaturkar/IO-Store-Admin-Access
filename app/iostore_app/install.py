r"""Puts the IO Store app where people find it (run as administrator; the Step 6 runner does this).

    python -m iostore_app.install add --pythonw <path to pythonw.exe>
    python -m iostore_app.install remove
    python -m iostore_app.install show

add makes, for everyone who signs in to this PC:
    Start menu     C:\ProgramData\Microsoft\Windows\Start Menu\Programs\IO Store.lnk
    Desktop        C:\Users\Public\Desktop\IO Store.lnk
    At sign-in     HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run  value "IOStore"  (the small icon)

The shortcuts carry the app's Windows name (InfoOrigin.IOStore), so the taskbar and the notifications
show "IO Store" with its icon. While we build, they start the app with the build PC's Python; the
laptop package (Step 7) puts the same three things in place with the packaged app.
"""

from __future__ import annotations

import argparse
import os
import sys
import winreg
from pathlib import Path

from . import APP_ID, PRODUCT, winbits

RUN_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "IOStore"


def _paths() -> dict:
    programs = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs"
    desktop = Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop"
    return {"start": programs / "IO Store.lnk", "desktop": desktop / "IO Store.lnk"}


def _link(path: Path, target: str, args: str, workdir: str, icon: str) -> bool:
    """Make a shortcut with the app's Windows name. Returns False when the name could not be set."""
    import pythoncom
    from win32com.shell import shell
    pythoncom.CoInitialize()
    link = pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink)
    link.SetPath(target)
    link.SetArguments(args)
    link.SetWorkingDirectory(workdir)
    link.SetIconLocation(icon, 0)
    link.SetDescription("Install apps and ask Info Origin IT for admin time")
    named = True
    try:
        from win32com.propsys import propsys, pscon
        store = link.QueryInterface(propsys.IID_IPropertyStore)
        store.SetValue(pscon.PKEY_AppUserModel_ID, propsys.PROPVARIANTType(APP_ID, pythoncom.VT_LPWSTR))
        store.Commit()
    except Exception:  # noqa: BLE001 - the shortcut still works; notifications may then say "Python"
        named = False
    path.parent.mkdir(parents=True, exist_ok=True)
    link.QueryInterface(pythoncom.IID_IPersistFile).Save(str(path), 0)
    return named


def add(pythonw: str) -> int:
    if not Path(pythonw).is_file():
        print(f"FAIL  pythonw.exe not found: {pythonw}")
        return 1
    launcher = str(winbits.LAUNCHER)
    workdir = str(winbits.LAUNCHER.parent)
    icon = str(winbits.ICON)
    problems = 0
    for where, path in _paths().items():
        try:
            named = _link(path, pythonw, f'"{launcher}"', workdir, icon)
            print(f"OK    {where}: {path}" + ("" if named else " (without the app name: notifications may say Python)"))
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL  {where}: {path}: {exc}")
            problems += 1
    try:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, f'"{pythonw}" "{launcher}" --tray')
        print(f"OK    at sign-in: HKLM\\{RUN_KEY} {RUN_VALUE}")
    except OSError as exc:
        print(f"FAIL  at sign-in: {exc} (run as administrator)")
        problems += 1
    return 1 if problems else 0


def remove() -> int:
    for where, path in _paths().items():
        try:
            path.unlink()
            print(f"OK    {where}: removed")
        except FileNotFoundError:
            print(f"OK    {where}: was not there")
        except OSError as exc:
            print(f"FAIL  {where}: {exc}")
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            winreg.DeleteValue(k, RUN_VALUE)
        print("OK    at sign-in: removed")
    except FileNotFoundError:
        print("OK    at sign-in: was not there")
    except OSError as exc:
        print(f"FAIL  at sign-in: {exc}")
    return 0


def show() -> int:
    for where, path in _paths().items():
        print(f"{'OK  ' if path.exists() else 'MISS'}  {where}: {path}")
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            print(f"OK    at sign-in: {winreg.QueryValueEx(k, RUN_VALUE)[0]}")
    except OSError:
        print("MISS  at sign-in")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="iostore_app.install", description=f"Put {PRODUCT} in the Start menu, on the "
                                "desktop and at sign-in")
    p.add_argument("action", choices=["add", "remove", "show"])
    p.add_argument("--pythonw", default="", help="pythonw.exe to start the app with (for add)")
    a = p.parse_args(argv)
    if a.action == "add":
        return add(a.pythonw or winbits.pythonw())
    return remove() if a.action == "remove" else show()


if __name__ == "__main__":
    sys.exit(main())
