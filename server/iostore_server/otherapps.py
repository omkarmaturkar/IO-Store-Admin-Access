"""Apps on a laptop that did not come from the IO Store: what Windows lists as installed for everyone.

The IO Store app lists them (page "Installed"). Uninstalling one needs no admin rights: the agent runs the
app's own silent uninstaller as SYSTEM (Windows Installer, or the quiet uninstall command the app registered).
An IT owner decides in the panel (Settings, Installed apps):

    allowed     whether people may uninstall these apps themselves at once. Off (the standard): the person
                asks IT ("Ask IT to uninstall", a request of kind uninstall in approvals.py), IT approves in
                Approvals, then the agent uninstalls it. Protected apps always go through IT.
    protected   apps people can't uninstall, one per line: a part of the app's name (for example FortiClient),
                or publisher: and the start of the publisher's name (for example publisher:Intel, for drivers)

IT can uninstall every app on the laptop's page in the panel (Installed apps), always silently:
    m64:/m32:   installed for everyone: its own silent uninstaller, as SYSTEM
    store:      a Microsoft Store app: removed for everyone, as SYSTEM (Remove-AppxPackage -AllUsers), and no longer
                added for new people
    u:<SID>:    in one person's own profile: their IO Store app runs its uninstaller, as them, while they are
                signed in (never as SYSTEM: the person can change it); an app package (u:<SID>:pkg:) is also
                removed for them as SYSTEM when they are not signed in
Only what the IO Store, Intune or Windows needs to work is kept (KEEP): the panel says why instead of a button.
Every uninstall is in the activity log, and a failed one shows its reason on the row.
"""

from __future__ import annotations

import json
import re

from . import audit
from .db import Database

KEY = "other_apps"
LINES_MAX = 100
LINE_MAX = 100
ENTRY_KEY_RE = re.compile(r"^m(64|32):[^\\/]{1,190}$")
IT_KEY_RE = re.compile(r"^(m(64|32):[^\\/]{1,190}|store:[a-z0-9.\-]{2,50}_[a-z0-9]{13}|u:s-1-[0-9-]{5,120}:[^\\/]{1,190})$")
LAST_DAYS = 7          # a failed uninstall shows its reason on the row this long (until it is tried again)
# what IT can't uninstall from the panel (the IO Store, Intune or Windows needs it): key part or name, and why
KEEP = [
    ("store:microsoft.desktopappinstaller_", "", "Kept: the IO Store needs it (winget)"),
    ("store:microsoft.windowsstore_", "", "Kept: Windows needs it"),
    ("store:microsoft.storepurchaseapp_", "", "Kept: Windows needs it"),
    ("store:microsoft.sechealthui_", "", "Kept: Windows Security"),
    ("", "microsoft edge webview2 runtime", "Kept: the IO Store app needs it"),
    ("", "microsoft intune management extension", "Kept: Intune needs it"),
]
DEFAULT_PROTECTED = [
    "IO Store",
    "Microsoft Intune",
    "Intune Management Extension",
    "Company Portal",
    "Microsoft Edge",
    "Microsoft Defender",
    "Windows Defender",
    "Microsoft Update Health Tools",
    "Microsoft 365",
    "Microsoft Office",
    "Microsoft Teams",
    "FortiClient",
    "publisher:Intel",
    "publisher:Realtek",
    "publisher:NVIDIA",
    "publisher:Advanced Micro Devices",
    "publisher:Dell",
    "publisher:HP",
    "publisher:Lenovo",
    "publisher:Synaptics",
    "publisher:Qualcomm",
]
DEFAULT = {"allowed": False, "protected": DEFAULT_PROTECTED}


class OtherAppsError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "bad_request"):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def _clean(raw) -> dict:
    out = {"allowed": DEFAULT["allowed"], "protected": list(DEFAULT["protected"])}
    if isinstance(raw, dict):
        if isinstance(raw.get("allowed"), bool):
            out["allowed"] = raw["allowed"]
        if isinstance(raw.get("protected"), list):
            out["protected"] = [str(x) for x in raw["protected"] if isinstance(x, str) and x.strip()][:LINES_MAX]
    return out


def from_conn(c) -> dict:
    row = c.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    try:
        return _clean(json.loads(row[0]) if row else None)
    except (ValueError, TypeError):
        return _clean(None)


def get(db: Database) -> dict:
    with db.conn() as c:
        return from_conn(c)


def check(data: dict) -> dict:
    allowed = data.get("allowed")
    if not isinstance(allowed, bool):
        raise OtherAppsError("Choose whether people may uninstall these apps themselves.")
    text = data.get("protected")
    if not isinstance(text, str):
        raise OtherAppsError("The protected apps must be text, one per line.")
    lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        line = " ".join(line.split())
        if not line:
            continue
        if any(ord(ch) < 32 for ch in line) or len(line) > LINE_MAX:
            raise OtherAppsError(f"Each line can be at most {LINE_MAX} characters.")
        if line.lower().startswith("publisher:") and len(line.split(":", 1)[1].strip()) < 2:
            raise OtherAppsError("After publisher: write the start of the publisher's name, for example publisher:Intel.")
        if len(line) < 3:
            raise OtherAppsError(f"'{line}' is too short: it would match too many apps. Write at least 3 characters.")
        if line.lower() not in (x.lower() for x in lines):
            lines.append(line)
    if len(lines) > LINES_MAX:
        raise OtherAppsError(f"At most {LINES_MAX} lines.")
    return {"allowed": allowed, "protected": lines}


def save(db: Database, data: dict, actor: str) -> tuple[dict, dict]:
    new = check(data)
    old = get(db)
    db.set_setting(KEY, json.dumps(new, sort_keys=True), actor)
    return old, new


def is_protected(rules: dict, name: str, publisher: str = "") -> bool:
    """Whether people may not uninstall this app themselves (the same test runs in the agent)."""
    n, p = (name or "").lower(), (publisher or "").lower()
    for line in rules.get("protected") or []:
        line = line.strip().lower()
        if line.startswith("publisher:"):
            want = line.split(":", 1)[1].strip()
            if want and p.startswith(want):
                return True
        elif line and line in n:
            return True
    return False


def kept(key: str, name: str) -> str:
    """Why IT can't uninstall this app from the panel, or "" (KEEP)."""
    k, n = (key or "").lower(), (name or "").lower().strip()
    for part, named, why in KEEP:
        if (part and k.startswith(part)) or (named and n.startswith(named)):
            return why
    return ""


def _entry(c, device_id: int, key, by_it: bool = False) -> dict:
    """An app the laptop reported. The person (IO Store app) only apps installed for everyone; IT every app."""
    if not isinstance(key, str) or not (IT_KEY_RE if by_it else ENTRY_KEY_RE).match(key):
        raise OtherAppsError("This is not an app from the laptop's installed apps list.", 400, "bad_key")
    r = c.execute("SELECT * FROM device_apps WHERE device_id=? AND app_key=?" + ("" if by_it else " AND scope='machine'"),
                  (device_id, key)).fetchone()
    if r is None:
        raise OtherAppsError("This app is not in the laptop's list of installed apps (any more). Refresh and try "
                             "again in a minute.", 404, "not_installed")
    return dict(r)


def _busy(c, device_id: int, key: str) -> bool:
    for j in c.execute("SELECT payload FROM jobs WHERE device_id=? AND kind='uninstall' AND status IN ('queued','sent')",
                       (device_id,)).fetchall():
        if json.loads(j["payload"] or "{}").get("entry_key") == key:
            return True
    return False


def _job(c, device_id: int, entry: dict, actor: str, person_id, request_id: int | None = None) -> int:
    from .approvals import _new_job
    payload = {"entry_key": entry["app_key"], "name": entry["name"], "publisher": entry["publisher"] or "",
               "person_id": person_id, "asked_by": actor, "other": True, "entry_scope": entry.get("scope") or "machine"}
    return _new_job(c, device_id, "uninstall", payload, actor, request_id=request_id)


def ask_uninstall(db: Database, device: dict, data: dict) -> dict:
    """The person uninstalls an app that is not from the IO Store, in the IO Store app."""
    from .approvals import _person_for
    with db.tx() as c:
        rules = from_conn(c)
        entry = _entry(c, device["id"], data.get("key"))
        if not rules["allowed"]:
            raise OtherAppsError("IT uninstalls apps on this laptop for you. Ask IT.", 403, "not_allowed")
        if is_protected(rules, entry["name"], entry["publisher"] or ""):
            raise OtherAppsError(f"IT keeps {entry['name']} on the laptops, so it can't be uninstalled here. Ask IT "
                                 "if you need it removed.", 403, "it_only")
        if _busy(c, device["id"], entry["app_key"]):
            raise OtherAppsError(f"{entry['name']} is already being uninstalled.", 409, "busy")
        pid, _sid, _account = _person_for(c, data, device)
        person = c.execute("SELECT display_name FROM people WHERE id=?", (pid,)).fetchone()
        dev = c.execute("SELECT name FROM devices WHERE id=?", (device["id"],)).fetchone()
        actor = f"{person['display_name']} (IO Store app)"
        jid = _job(c, device["id"], entry, actor, pid)
    audit.record(db, "STORE_UNINSTALL_ASKED", f"{person['display_name']} asked to uninstall {entry['name']} on "
                 f"{dev['name']} (not from the IO Store)", actor=actor, device_id=device["id"], person_id=pid,
                 details={"job_id": jid, "entry_key": entry["app_key"], "name": entry["name"],
                          "publisher": entry["publisher"], "version": entry["version"]})
    return {"ok": True, "job_id": jid}


def uninstall_by_it(db: Database, device_id: int, key, actor: str) -> dict:
    """IT uninstalls an app (not from the IO Store) from a laptop, on the laptop's page in the panel."""
    with db.tx() as c:
        dev = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if dev is None:
            raise OtherAppsError("This laptop does not exist or was removed.", 404)
        entry = _entry(c, device_id, key, by_it=True)
        why = kept(entry["app_key"], entry["name"])
        if why:
            raise OtherAppsError(f"{entry['name']} stays on the laptops: {why[len('Kept: '):]}.", 409, "kept")
        if _busy(c, device_id, entry["app_key"]):
            raise OtherAppsError(f"{entry['name']} is already being uninstalled.", 409, "busy")
        jid = _job(c, device_id, entry, actor, dev["person_id"])
    where = {"store": " (Microsoft Store app, for everyone)", "user": " (in one person's own profile)"}.get(
        entry.get("scope") or "", "")
    audit.record(db, "STORE_UNINSTALL_ASKED", f"{actor} asked to uninstall {entry['name']} on {dev['name']}{where}",
                 actor=actor, device_id=device_id, person_id=dev["person_id"],
                 details={"job_id": jid, "entry_key": entry["app_key"], "name": entry["name"],
                          "scope": entry.get("scope")})
    from . import live
    live.LIVE.device(device_id)
    return {"ok": True, "job_id": jid}


def busy_keys(db: Database, device_id: int) -> dict[str, str]:
    """For the panel: which installed apps on the laptop are being uninstalled, and when the last one ended."""
    out = {}
    with db.conn() as c:
        for j in c.execute("SELECT payload, status FROM jobs WHERE device_id=? AND kind='uninstall' "
                           "AND status IN ('queued','sent')", (device_id,)).fetchall():
            k = json.loads(j["payload"] or "{}").get("entry_key")
            if k:
                out[k] = "uninstalling"
    return out


def last_tries(db: Database, device_id: int) -> dict[str, dict]:
    """For the panel: the last uninstall of each app on the laptop that ended in the last LAST_DAYS days (the
    newest per app): {"ok", "result", "utc"}. A failed one shows its reason on the app's row."""
    from datetime import datetime, timedelta, timezone
    since = (datetime.now(timezone.utc) - timedelta(days=LAST_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    out: dict[str, dict] = {}
    with db.conn() as c:
        for j in c.execute("SELECT payload, status, result, finished_utc FROM jobs WHERE device_id=? AND kind='uninstall' "
                           "AND status IN ('done','failed') AND finished_utc >= ? ORDER BY id DESC",
                           (device_id, since)).fetchall():
            k = json.loads(j["payload"] or "{}").get("entry_key")
            if k and k not in out:
                out[k] = {"ok": j["status"] == "done", "result": str(j["result"] or "")[:300],
                          "utc": j["finished_utc"]}
    return out


def describe(rules: dict) -> str:
    return (("people may uninstall apps installed for everyone" if rules["allowed"] else "only IT uninstalls apps")
            + f"; {len(rules['protected'])} protected (one per line)")
