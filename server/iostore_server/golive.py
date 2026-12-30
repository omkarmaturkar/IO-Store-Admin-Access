"""Go-live checks: what must be in place before the IO Store goes to every laptop (Settings, Security).

Each check is Done, To do or Check (needs a look). Most are read from the server itself (settings, the last
backup, the copy off the VM, the server's own checks). A few can only be confirmed by IT (the old Admin Access
client removed, the pilot, the staff told): an IT owner ticks them, with a note; the tick is in the activity log.

Also here: the sign-in rules IT sets for the panel (security_rules): a red alert at every password sign-in, so
the password accounts are used only in an emergency (everyone else signs in with Microsoft, with its MFA).
"""

from __future__ import annotations

import json
from datetime import timedelta

from . import audit, mailer, msauth, selfapproval
from .db import Database, now_utc, parse_utc

RULES_SETTING = "security_rules"
MANUAL_SETTING = "golive_manual"
RULES_DEFAULT = {"password_alert": False}

MANUAL = {
    "port5443": ("The old Admin Access client is removed from every PC",
                 "Nothing calls the old Admin Access port 5443 any more. Find the PC with the commands IT support "
                 "gave, remove the old client from it, then close the port."),
    "pilot": ("Pilot on real employee laptops",
              "3 to 5 laptops of different teams used the IO Store for a week (standard users, at home on the VPN, "
              "after sleep), and their problems are fixed."),
    "notice": ("Staff are told what IO Store collects",
               "Send the text of the IO Store app's page What IO Store collects (My laptop) to everyone before the "
               "laptops get it."),
    "github": ("The source code is in the private GitHub repository",
               "The laptop step pushes C:\\IOStore\\src to the private repository after each version."),
    "recovery": ("The recovery guide and the recovery key are kept outside the VM",
                 "The recovery key (Backups, Copy off the VM) is in IT's password safe, and the recovery guide is "
                 "where IT can find it when the VM is gone."),
    "signing": ("Laptops trust the IO Store code-signing certificate",
                "The certificate is given to every laptop by an Intune Trusted certificate profile (Trusted "
                "Publishers and Trusted Root), so the IO Store's scripts run only when they are signed by it."),
}


def rules(db: Database) -> dict:
    try:
        raw = json.loads(db.get_setting(RULES_SETTING) or "{}")
    except ValueError:
        raw = {}
    out = dict(RULES_DEFAULT)
    if isinstance(raw, dict) and isinstance(raw.get("password_alert"), bool):
        out["password_alert"] = raw["password_alert"]
    return out


def save_rules(db: Database, password_alert: bool, by: str) -> dict:
    new = {"password_alert": bool(password_alert)}
    db.set_setting(RULES_SETTING, json.dumps(new), by)
    return new


def manual(db: Database) -> dict:
    try:
        raw = json.loads(db.get_setting(MANUAL_SETTING) or "{}")
    except ValueError:
        raw = {}
    return {k: v for k, v in raw.items() if k in MANUAL and isinstance(v, dict)} if isinstance(raw, dict) else {}


def tick(db: Database, key: str, done: bool, note: str, actor: str) -> dict:
    if key not in MANUAL:
        raise ValueError("Unknown check.")
    note = (note or "").strip()[:300]
    if done and len(note) < 3:
        raise ValueError("Write a short note: how you checked it.")
    items = manual(db)
    if done:
        items[key] = {"by": actor[:200], "utc": now_utc(), "note": note}
    else:
        items.pop(key, None)
    db.set_setting(MANUAL_SETTING, json.dumps(items, sort_keys=True), actor)
    title = MANUAL[key][0]
    audit.record(db, "GOLIVE_CHECKED" if done else "GOLIVE_UNCHECKED",
                 f"Go-live check {'confirmed' if done else 'taken back'}: {title}" + (f" ({note})" if done else ""),
                 actor=actor, details={"check": key, "note": note})
    return items.get(key) or {}


FIREWALL_FILE = "/etc/iostore/firewall.json"     # written by setup.sh --firewall / --firewall-ok (rc.47)


def firewall_state(path: str = FIREWALL_FILE) -> dict:
    try:
        import json as _json
        with open(path, encoding="utf-8") as f:
            got = _json.load(f)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def _hours_since(ts: str | None) -> float | None:
    when = parse_utc(ts) if ts else None
    if when is None:
        return None
    return (parse_utc(now_utc()) - when).total_seconds() / 3600


URGENT_KEYS = ("ms_signin", "passwords", "offsite", "backup")


def urgent(db: Database, cfg, offsite_view: dict) -> list[dict]:
    """rc.51: the go-live checks that keep the panel and the data safe and are not done yet (shown to IT owners on
    every page until they are): Microsoft sign-in with MFA, passwords for one emergency account, the copy off the
    VM, the nightly backup. Light enough for the page's background check (no laptop list)."""
    try:
        items = checks(db, cfg, {"offsite": offsite_view})["items"]
    except Exception:  # noqa: BLE001 - never a reason for the page to fail
        return []
    return [{"key": i["key"], "title": i["title"], "text": i["text"]} for i in items
            if i["key"] in URGENT_KEYS and i["state"] == "todo" and not i.get("manual")]


def checks(db: Database, cfg, extra: dict | None = None) -> dict:
    """Every check: {"key", "title", "state": done|todo|check, "text", "where", "manual", "by", "utc", "note"}.

    extra: facts other modules give (offsite copy, retention, weekly summary, laptops), so this module does not
    import them (and they can be tested on their own)."""
    extra = extra or {}
    items: list[dict] = []

    def add(key, title, state, text, where=""):
        items.append({"key": key, "title": title, "state": state, "text": text, "where": where, "manual": False})

    # sign-in ---------------------------------------------------------------
    sa = selfapproval.active(db)
    add("selfapproval", "Nobody can approve their own requests", "todo" if sa else "done",
        ("Approving your own requests for testing is still on (until " + selfapproval.until(db)[:10]
         + "). Turn it off in Admin time.") if sa else "Every request is decided by another IT person.",
        "admintime")
    ms_on = msauth.enabled(db, cfg)
    add("ms_signin", "IT signs in with Microsoft (MFA from Entra ID)", "done" if ms_on else "todo",
        "Microsoft sign-in is on." if ms_on else "Turn on Microsoft sign-in (Settings, Microsoft 365), then give "
        "each IT person a Microsoft-only account.", "microsoft")
    with db.conn() as c:
        pw = [dict(r) for r in c.execute(
            "SELECT username, role FROM it_users WHERE active=1 AND password_login=1 ORDER BY username")]
    pw_owners = [u for u in pw if u["role"] == "owner"]
    if len(pw) <= 1 and len(pw_owners) == len(pw):
        state, text = "done", ("Only the emergency owner account " + (pw[0]["username"] if pw else "")
                               + " can sign in with a password.").replace("account  can", "account can")
    else:
        state, text = "todo", (f"{len(pw)} accounts can sign in with a password: "
                               + ", ".join(u["username"] for u in pw[:8])
                               + ". Keep one IT owner as the emergency account; turn password sign-in off for the "
                               "others (IT accounts).")
    add("passwords", "Passwords only for one emergency account", state, text, "accounts")
    alert_on = rules(db)["password_alert"]
    add("password_alert", "A password sign-in is a red alert", "done" if alert_on else "todo",
        "Every password sign-in goes to Teams and by email." if alert_on
        else "Turn on: Security, Password sign-ins.", "security")

    # alerts reach IT -------------------------------------------------------
    teams = bool(cfg.secret("teams_webhook_url"))
    mail = mailer.get(db)
    mail_on = bool(mail.get("on"))
    add("alerts", "Red alerts reach IT", "done" if teams or mail_on else "todo",
        ("Teams" if teams else "") + (" and " if teams and mail_on else "") + ("email" if mail_on else "")
        + " get every red alert." if teams or mail_on else "Set the Teams link or turn on email alerts.", "teams")
    if mail_on and mail.get("method") == "smtp" and str(mail.get("smtp_host", "")).lower().endswith("office365.com") \
            and mail.get("smtp_username"):
        add("mail_auth", "Email alerts keep working after December 2026", "check",
            "Email goes through smtp.office365.com with a password. Microsoft turns that off by default at the end "
            "of December 2026: switch the card to Microsoft 365 (Microsoft Graph).", "teams")
    else:
        add("mail_auth", "Email alerts keep working after December 2026", "done",
            "Email alerts do not depend on Microsoft's SMTP password sign-in.", "teams")
    summary_on = bool(extra.get("summary_on"))
    add("summary", "A weekly summary goes to IT", "done" if summary_on else "todo",
        "Every Monday morning by email." if summary_on else "Tick A weekly summary on the Email alerts card.", "teams")

    # data is safe ------------------------------------------------------------
    last = db.get_setting("last_backup_date") or ""
    add("backup", "Nightly backup on the VM", "done" if last else "todo",
        f"Last backup: {last}." if last else "No backup yet.", "backups")
    off = extra.get("offsite") or {}
    hours = _hours_since(off.get("last_ok_utc"))
    if not off.get("on"):
        state, text = "todo", "Set up the encrypted copy to SharePoint (Backups, Copy off the VM)."
    elif not off.get("key_set"):
        state, text = "todo", "Make the recovery key (Backups, Copy off the VM)."
    elif hours is None or hours > 26:
        state, text = "check", ("No copy has reached SharePoint yet." if hours is None
                                else f"The last copy reached SharePoint {int(hours)} hours ago.") + \
            (" " + off["last_error"] if off.get("last_error") else "")
    else:
        state, text = "done", f"Last copy: {off.get('last_file', '')} ({int(hours)} h ago)."
    add("offsite", "Encrypted copy off the VM every night", state, text, "backups")
    fw = extra.get("firewall") if "firewall" in extra else firewall_state()
    if fw.get("state") == "confirmed":
        state, text = "done", "Only " + ", ".join(fw.get("networks") or []) + " reach the VM; the server goes out only on HTTPS and mail."
    elif fw.get("state") == "applied":
        state, text = "check", "Set but not confirmed: run sudo bash setup.sh --firewall-ok from a new SSH window."
    else:
        state, text = "todo", "On the VM: sudo bash setup.sh --firewall (only the office and VPN networks get in)."
    add("firewall", "The VM's firewall lets in only the office and VPN", state, text, "")
    keep = extra.get("log_keep_months")
    add("retention", "The activity log is kept for a set time", "done" if keep else "todo",
        f"Kept for {keep} months, then archived." if keep else "Set how long the activity log is kept.", "backups")
    problems = [k for k in ("disk", "backup", "teams", "mail", "certificate", "database")
                if (db.get_setting(f"selfcheck:{k}", "ok") or "ok") == "problem"]
    add("server", "The server's own checks are fine", "check" if problems else "done",
        ("Problems: " + ", ".join(problems) + " (Alerts).") if problems
        else "Disk space, backups, alerts, certificate and database are fine.", "")

    # laptops ----------------------------------------------------------------
    lap = extra.get("laptops") or {}
    total, no_agent = int(lap.get("all", 0) or 0), int(lap.get("no_agent", 0) or 0)
    add("laptops", "Every laptop in Intune runs the IO Store", "done" if total and not no_agent else "todo",
        f"{total - no_agent} of {total} laptops run the IO Store agent." if total
        else "No laptops yet.", "")

    # confirmed by IT ----------------------------------------------------------
    ticks = manual(db)
    for key, (title, text) in MANUAL.items():
        t = ticks.get(key)
        items.append({"key": key, "title": title, "state": "done" if t else "todo", "text": text,
                      "where": "", "manual": True, "by": (t or {}).get("by", ""), "utc": (t or {}).get("utc", ""),
                      "note": (t or {}).get("note", "")})
    done = sum(1 for i in items if i["state"] == "done")
    return {"items": items, "done": done, "total": len(items)}


def password_signin_alert(db: Database, cfg, user: dict, address: str) -> bool:
    """When IT asked for it: a password sign-in to the panel is a red alert (Teams and email)."""
    if not rules(db)["password_alert"]:
        return False
    name = f"{user.get('display_name')} ({user.get('username')})"
    summary = f"Password sign-in to the IO Store panel: {name} from {address}"
    audit.record(db, "IT_PASSWORD_SIGNIN", summary, severity="alert", actor=name,
                 details={"username": user.get("username"), "role": user.get("role"), "address": address},
                 teams={"title": summary, "text": "Password accounts are only for emergencies (Microsoft sign-in "
                        "is down). If this was not expected, turn the account off in IT accounts and change its "
                        "password.", "facts": [("Account", name), ("Address", address)],
                        "org": cfg["org_name"], "link": cfg["base_url"]})
    return True
