"""Why an install or uninstall did not work, in plain words: for IT (why, and what to do) and for the person
(what to do now), and whether trying again can help. The laptop says the kind of problem (details.problem, see
the agent's wingettext.py); the words are kept here, so they are the same in the panel, the alerts and the IO
Store app, and can be improved without a new agent.
"""

from __future__ import annotations

# problem: (why for IT, what IT does, words for the person, trying again can help)
TELL_IT = "IT needs to change how this app installs. IT has been told."
PROBLEMS: dict[str, tuple[str, str, str, bool]] = {
    "no_package": (
        "winget has no package with the ID {winget_id}.",
        "In the IO Store form press Check next to the winget ID: a laptop asks winget and lists the IDs it knows. "
        "Or in PowerShell run: winget search <name>, and copy the Id column exactly.",
        TELL_IT, False),
    "many_packages": (
        "The winget ID {winget_id} matches more than one package.",
        "Press Check next to the winget ID and pick the exact ID from the list.",
        TELL_IT, False),
    "no_installer_everyone": (
        "This app's winget package installs only into one person's own profile (like Postman), and the app is set "
        "to install for everyone on the laptop. winget can't do that as SYSTEM.",
        "IO Store > Change > Install for: Only the person who asks. Or upload the app's installer for all users "
        "(.msi or .exe) as an installer file.",
        TELL_IT, False),
    "no_installer_person": (
        "This app's winget package installs only for everyone on a laptop (it needs admin rights), and the app is "
        "set to install only for the person who asks.",
        "IO Store > Change > Install for: Everyone on the laptop.",
        TELL_IT, False),
    "needs_admin": (
        "The app's installer asks Windows for admin rights even when it installs for one person, and winget has no "
        "installer for everyone. The IO Store never shows Windows' admin window, so it did not run it.",
        "Add the app to the IO Store with an installer for everyone (upload its .msi or .exe), or update it during the "
        "person's admin time.",
        TELL_IT, False),
    "hash": (
        "The downloaded installer did not match its fingerprint in winget: the publisher changed the file, and "
        "winget's list has not caught up yet.",
        "Try again in a few hours.",
        "The download did not match. Try again later.", True),
    "network": (
        "The laptop could not download: no internet, or a proxy or firewall blocks the publisher's site or "
        "cdn.winget.microsoft.com.",
        "Check the laptop's internet, then try again.",
        "Check your internet connection and try again.", True),
    "app_open": (
        "The app (or a file of it) was open on the laptop.",
        "Close the app and try again.",
        "Close the app and try again.", True),
    "busy": (
        "Another installation was running (Windows runs one at a time).",
        "Try again in a few minutes.",
        "Another installation was running. Try again in a few minutes.", True),
    "disk": (
        "The laptop has no more disk space.",
        "Free some space, then try again.",
        "Your laptop is out of disk space. Free some space and try again.", True),
    "memory": (
        "The laptop did not have enough free memory.",
        "Close other apps and try again.",
        "Close other apps and try again.", True),
    "restart_first": (
        "Windows needs a restart before this install.",
        "Restart the laptop, then try again.",
        "Restart your laptop, then try again.", True),
    "policy": (
        "A Windows or company policy blocked the install (for example AppLocker, Intune or Smart App Control).",
        "Check the laptop's policies for this app.",
        TELL_IT, False),
    "cancelled": (
        "The installer was cancelled.",
        "Try again.",
        "It was cancelled. Try again.", True),
    "installer_failed": (
        "The app's own installer failed.",
        "Look at winget's output below. On a test laptop, install it by hand during admin time to see the error.",
        "The installer failed. Try again, or ask IT.", True),
    "msi_failed": (
        "The Windows Installer (MSI) failed (error 1603).",
        "Look at the installer's lines below: often another version is installed, or something it needs is "
        "missing.",
        "The installer failed. Try again, or ask IT.", True),
    "bad_options": (
        "The install options are not valid for msiexec (error 1639).",
        "Check the install options in the IO Store form.",
        TELL_IT, False),
    "needs_other": (
        "Something this app needs is missing on the laptop, or could not be installed.",
        "Look at winget's output below.",
        "Something this app needs is missing. Try again, or ask IT.", True),
    "timeout": (
        "It did not finish within 60 minutes: the installer probably waited for someone to click (it was not "
        "silent).",
        "For an installer file, check its silent options (/S, /quiet ...). For winget, install it by hand on a test "
        "laptop to see what it asks.",
        TELL_IT, False),
    "no_winget": (
        "winget (App Installer) is not on this laptop.",
        "Install App Installer on the laptop (Microsoft Store, or Intune).",
        TELL_IT, False),
    "start_failed": (
        "winget could not be started on the laptop.",
        "Restart the laptop; if it stays, update App Installer.",
        "Restart your laptop, then try again.", True),
    "person_away": (
        "It installs only for the person who asked, and their IO Store app did not start it: they were not "
        "signed in, or the IO Store icon next to the clock was closed.",
        "Ask them to sign in (the icon starts by itself) and press Try again.",
        "You need to be signed in, with the IO Store icon next to the clock. Try again.", True),
    "person_no_winget": (
        "winget (App Installer) is not available for the person who asked.",
        "Install App Installer for them, or set Install for: Everyone on the laptop.",
        TELL_IT, False),
    "download_failed": (
        "The laptop could not download the installer file from the IO Store server.",
        "Check the laptop's connection to the server, then try again.",
        "The download did not work. Try again.", True),
    "setup_failed": (
        "The app installed, but IT's setup after install failed.",
        "Look at the setup output below and fix the commands in the IO Store form.",
        TELL_IT, False),
    "unknown": (
        "The installer ended with code {code}.",
        "Look up the code in Microsoft's list of winget return codes, and read winget's output below.",
        "It did not install. Try again, or ask IT.", True),
}
# problems that only IT can fix: the app is taken out of people's IO Store until IT changes it
SETUP_PROBLEMS = {"no_package", "many_packages", "no_installer_everyone", "no_installer_person", "bad_options",
                  "needs_admin"}
DOCS = "https://learn.microsoft.com/windows/package-manager/winget/returncodes"


def _code_text(exit_code, details: dict) -> str:
    hx = details.get("code_hex") if isinstance(details.get("code_hex"), str) else ""
    if hx:
        return hx
    if isinstance(exit_code, int) and not isinstance(exit_code, bool):
        return f"0x{exit_code & 0xFFFFFFFF:08X}" if exit_code < 0 or exit_code > 0xFFFF else str(exit_code)
    return "unknown"


def steps_text(steps) -> str:
    """Getting ready 5 min 10 s, Downloading 35 s, Installing 20 s"""
    out = []
    for x in steps if isinstance(steps, list) else []:
        if not isinstance(x, dict):
            continue
        s = x.get("seconds") if isinstance(x.get("seconds"), int) else 0
        out.append(f"{str(x.get('step') or '')[:40]} {s // 60} min {s % 60} s" if s >= 60
                   else f"{str(x.get('step') or '')[:40]} {s} s")
    return ", ".join(out)


def problem_of(details: dict, ok: bool) -> str:
    if ok:
        return ""
    p = details.get("problem") or details.get("winget_problem") or ""
    return p if p in PROBLEMS else "unknown"


def explain(ok: bool, exit_code, details: dict | None, winget_id: str = "") -> dict | None:
    """{"problem", "why", "fix", "person", "retry", "setup"} for a failed install; None when it worked."""
    details = details if isinstance(details, dict) else {}
    p = problem_of(details, ok)
    if not p:
        return None
    why, fix, person, retry = PROBLEMS[p]
    fill = {"winget_id": winget_id or "this ID", "code": _code_text(exit_code, details)}
    out = {"problem": p, "why": why.format(**fill), "fix": fix.format(**fill), "person": person, "retry": retry,
           "setup": p in SETUP_PROBLEMS}
    if p == "unknown":
        out["docs"] = DOCS
    sug = [x for x in (details.get("suggestions") or []) if isinstance(x, dict) and x.get("id")][:5]
    if sug and p in ("no_package", "many_packages"):
        out["fix"] += " winget knows: " + ", ".join(f"{x['id']} ({x.get('name') or ''})".replace(" ()", "")
                                                    for x in sug) + "."
    return out
