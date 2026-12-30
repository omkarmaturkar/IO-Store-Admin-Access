"""The IO Store catalog: the apps IT has added, and the installer files IT uploaded.

An app comes from one of two places:
    winget  a package ID from the Windows Package Manager (free, from Microsoft), for example 7zip.7zip
    file    an installer file (.msi or .exe) that IT uploads; it is kept in <data>/store/<sha256>

Every app is installed by the agent as SYSTEM, so the person never gets admin rights for it.
needs_approval decides whether IT must approve each request first.

Optional commands, one per line, each run by the agent as SYSTEM through cmd.exe:
    setup_commands      right after a successful install, for set-up that needs admin rights once
                        (for example creating a local database service)
    cleanup_commands    before uninstalling (for example stopping and removing that service)
    uninstall_commands  instead of the automatic uninstall (winget, or the app's own silent uninstaller)
user_can_uninstall      whether the person may uninstall it from the IO Store app (IT always can, in the panel)

update_rule             how a newer version reaches the laptops (updates.py): auto (by itself, test laptops
                        first), person (the person clicks Update), hold (stays at its version), self (the app
                        updates itself)
detect_names            how Windows lists the app in its installed apps (one name per line, for example
                        "Google Chrome"): the IO Store then also knows it is installed when it was installed
                        another way (before the IO Store, or by the person), and can uninstall it. Empty: the
                        app's own name (and its winget ID) are used.

Testing first: a new app is "testing". Only the test laptops (IT's own laptops, marked on their page in the
panel) see it in the IO Store app, so IT installs it there and sees that it works before anybody else gets it.
IT then publishes it ("live"). Changing how a live app installs can send it back to testing. When a laptop
finds that a live app's winget ID does not exist, the app goes back to testing by itself (stage_note says
why) and IT gets an alert, so nobody else meets the same error. When the ID only differs in capital letters,
the laptop installs with the right one and the ID here is corrected.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import threading
from pathlib import Path

from . import appnames, appsizes, audit
from .db import Database, now_utc

CATEGORIES = ("Browsers", "Communication", "Developer tools", "Design", "Office and documents", "Utilities",
              "Security", "Other")
WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
FILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,150}\.(msi|exe)$", re.IGNORECASE)
INSTALLER_TYPES = (".msi", ".exe")
ICON_MAX_BYTES = 512 * 1024      # the panel sends a 256 x 256 PNG, normally far smaller
MSI_ADDED = ("/qn", "/norestart")    # always added for an .msi
SETUP_MAX_LINES = 10
SETUP_MAX_LINE = 500
COMMA_SPACE = re.compile(r",\s")
# what decides how an app installs or uninstalls on a laptop: changing one of these on a live app can send it
# back to testing first
INSTALL_FIELDS = ("source", "winget_id", "file_sha256", "install_args", "setup_commands", "cleanup_commands",
                  "uninstall_commands", "scope")
SCOPES = ("machine", "user")       # everyone on the laptop (agent, as SYSTEM) / only the person who asks (as them)
UPDATE_RULES = ("auto", "person", "hold", "self")   # how a newer version reaches the laptops (updates.py)


class StoreError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


# --------------------------------------------------------------------------- checks
def _text(data: dict, key: str, max_len: int, required: bool = False, label: str = "") -> str:
    value = data.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise StoreError(f"{label or key} must be text.")
    value = value.strip()
    if any(ord(ch) < 32 for ch in value):
        raise StoreError(f"{label or key} cannot contain line breaks or control characters.")
    if required and not value:
        raise StoreError(f"{label or key} is needed.")
    if len(value) > max_len:
        raise StoreError(f"{label or key} can be at most {max_len} characters.")
    return value


COMMAND_FIELDS = {"setup_commands": "Setup after install", "cleanup_commands": "Before uninstall",
                  "uninstall_commands": "Uninstall command"}


def _lines(data: dict, key: str) -> str:
    """Commands, one per line (empty lines dropped). Checked: at most 10 lines of 500 characters, no control
    characters. Returned as one text with a line break between the commands."""
    label = COMMAND_FIELDS[key]
    value = data.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise StoreError(f"{label} must be text.")
    lines = [line.strip() for line in value.replace("\r\n", "\n").split("\n")]
    lines = [line for line in lines if line]
    if len(lines) > SETUP_MAX_LINES:
        raise StoreError(f"{label} can have at most {SETUP_MAX_LINES} commands (one per line).")
    for line in lines:
        if len(line) > SETUP_MAX_LINE:
            raise StoreError(f"{label}: each command can be at most {SETUP_MAX_LINE} characters.")
        if any(ord(ch) < 32 for ch in line):
            raise StoreError(f"{label}: commands cannot contain tabs or control characters.")
    return "\n".join(lines)


DETECT_MAX = 5


def _detect(data: dict) -> str:
    """How Windows lists the app: names, one per line, at most 5, each 3 to 120 characters."""
    value = data.get("detect_names", "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise StoreError("How Windows lists it must be text.")
    names = []
    for line in value.replace("\r\n", "\n").split("\n"):
        name = " ".join(line.split())
        if not name:
            continue
        if any(ord(ch) < 32 for ch in name):
            raise StoreError("How Windows lists it: names cannot contain control characters.")
        if not 3 <= len(name) <= 120:
            raise StoreError("How Windows lists it: each name must be 3 to 120 characters (for example Google Chrome).")
        if name.lower() not in [n.lower() for n in names]:
            names.append(name)
    if len(names) > DETECT_MAX:
        raise StoreError(f"How Windows lists it: at most {DETECT_MAX} names, one per line.")
    return "\n".join(names)


def detect_list(app: dict) -> list[str]:
    return [n for n in (app.get("detect_names") or "").split("\n") if n.strip()]


WHATS_NEW_MAX = 2000
DESCRIPTION_MAX = 2000           # what the app is for: a few paragraphs (line breaks kept); the app's cards show the start


def _text_lines(value, label: str, max_len: int) -> str:
    """Text of a few lines from the form: each line trimmed, at most one empty line in a row, no control
    characters, at most max_len characters."""
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise StoreError(f"{label} must be text.")
    lines = [line.strip() for line in value.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    value = "\n".join(lines).strip()
    while "\n\n\n" in value:
        value = value.replace("\n\n\n", "\n\n")
    if any(ord(ch) < 32 and ch not in "\n" for ch in value):
        raise StoreError(f"{label} cannot contain control characters.")
    if len(value) > max_len:
        raise StoreError(f"{label} can be at most {max_len} characters (it has {len(value)}).")
    return value


def _whats_new(data: dict) -> str | None:
    """What is new in this version, in IT's words: a few lines (line breaks kept), at most WHATS_NEW_MAX characters.
    None when the form did not send it (an older panel page): the text IT wrote before is kept."""
    if "whats_new" not in data:
        return None
    return _text_lines(data.get("whats_new"), "What's new", WHATS_NEW_MAX)


LICENCES_MAX = 100000


def _licences(data: dict):
    """How many licences were bought (None: not counted). Missing from an older panel page: kept as it was."""
    if "licences" not in data:
        return ...
    v = data.get("licences")
    if v is None or v == "":
        return None
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= LICENCES_MAX:
        raise StoreError(f"Licences must be a number from 0 to {LICENCES_MAX}, or empty when they are not counted.")
    return v


def licences_used(c) -> dict[int, int]:
    """IO Store app -> on how many laptops (in use) it is installed, from the laptops' last reports."""
    used: dict[int, int] = {}
    for r in c.execute("SELECT store_installed_json FROM devices WHERE status='active' AND store_installed_json IS NOT NULL"):
        try:
            items = json.loads(r["store_installed_json"] or "[]")
        except (ValueError, TypeError):
            continue
        seen = set()
        for i in items if isinstance(items, list) else []:
            if isinstance(i, dict) and isinstance(i.get("app_id"), int) and i.get("present"):
                seen.add(i["app_id"])
        for a in seen:
            used[a] = used.get(a, 0) + 1
    return used


def licences_full(c, app_id) -> tuple[bool, int, int | None]:
    """(all licences in use, used, bought) for an app; never full when the licences are not counted."""
    if not isinstance(app_id, int) or isinstance(app_id, bool):
        return False, 0, None
    row = c.execute("SELECT licences FROM store_apps WHERE id=?", (app_id,)).fetchone()
    total = row["licences"] if row else None
    if total is None:
        return False, 0, None
    used = licences_used(c).get(app_id, 0)
    return used >= total, used, total


def check_licences(db: Database) -> int:
    """More laptops have an app than licences were bought: one red alert per app (closed when it is fine again)."""
    with db.conn() as c:
        apps = [dict(r) for r in c.execute("SELECT id, name, licences FROM store_apps WHERE licences IS NOT NULL")]
        used = licences_used(c) if apps else {}
    made = 0
    for a in apps:
        n, total = used.get(a["id"], 0), a["licences"]
        key = f"licences_over:{a['id']}"
        was = db.get_setting(key) == "over"
        if n > total and not was:
            db.set_setting(key, "over", "system")
            summary = f"{a['name']} is on {n} laptops, but only {total} licences were bought"
            audit.record(db, "LICENCES_OVER", summary, severity="alert",
                         details={"app_id": a["id"], "used": n, "licences": total},
                         teams={"title": summary, "text": "Buy more licences, or uninstall it where it is not needed "
                                "(IO Store, the app, History). New installs of it already need IT approval."})
            made += 1
        elif n <= total and was:
            db.set_setting(key, "ok", "system")
            audit.record(db, "LICENCES_OK", f"{a['name']}: {n} of {total} licences in use again",
                         details={"app_id": a["id"], "used": n, "licences": total})
    return made


ICON_FROM = ("it", "website", "laptop", "store")


def better_icons(db: Database) -> list[str]:
    """Every IO Store app gets its own icon, as Windows shows the installed app, once a laptop has it and sent its
    icon (iconbank.py: every app on every laptop, also app packages like Claude). Replaced are: no icon, a website's
    picture (often the company's logo: Microsoft's four squares on SQL Server Management Studio), a picture several
    apps share, and a picture from before rc.30 (where it came from is not known) that shows something else than the
    app's own icon (iconlook.py; when it shows the same, the bigger picture stays). Kept are a file IT chose itself
    and the app's own icon. Runs after each change of an app, when laptops send icons, and every 10 minutes. Returns
    the names of the apps that got their own icon."""
    from . import iconbank, iconlook, live
    with db.conn() as c:
        apps = [dict(r) for r in c.execute("SELECT id, name, publisher, icon_sha256, icon_from, detect_names "
                                           "FROM store_apps WHERE active=1")]
        users: dict = {}
        for a in apps:
            if a["icon_sha256"]:
                users.setdefault(a["icon_sha256"], set()).add(a["name"].strip().lower())
        shared = {sha for sha, names in users.items() if len(names) > 1}
        want = [a for a in apps if a["icon_from"] not in ("it", "laptop", "store")]
        if not want:
            return []
        icons = iconbank.for_names(c, [n for a in want for n in _icon_names(a)])
        pics: dict = {}

        def pic(sha: str) -> bytes:
            if sha not in pics:
                r = c.execute("SELECT data FROM store_icons WHERE sha256=?", (sha,)).fetchone()
                pics[sha] = bytes(r["data"]) if r else b""
            return pics[sha]
        plan = []                             # (app, new icon or None: keep the picture, it is the app's own)
        for a in want:
            sha = next((iconbank.icon_of(icons, n) for n in _icon_names(a) if iconbank.icon_of(icons, n)), None)
            if not sha or sha in shared:
                continue                      # no laptop sent it yet, or it is the same company logo again
            old = a["icon_sha256"]
            if old and old not in shared and iconlook.same_picture(old, pic(old), sha, pic(sha)):
                plan.append((a, None))        # already the app's own icon, as a bigger copy: it stays
            elif sha != old:
                plan.append((a, sha))
    changed = []
    with db.tx() as c:
        for a, sha in plan:
            if sha is None:
                c.execute("UPDATE store_apps SET icon_from='laptop' WHERE id=? AND COALESCE(icon_from,'') IN ('','website')",
                          (a["id"],))
                continue
            c.execute("UPDATE store_apps SET icon_sha256=?, icon_from='laptop' WHERE id=? AND COALESCE(icon_from,'')<>'it'",
                      (sha, a["id"]))
            changed.append(a["name"])
    for name in changed:
        audit.record(db, "STORE_APP_ICON", f"{name}: its own icon, as Windows shows it on the laptops, is used now",
                     actor="IO Store", details={"app": name})
    if changed:
        live.LIVE.store_changed()             # the laptops' IO Store apps show it at once
    return changed


def _icon_names(app: dict) -> list[str]:
    """The names an app's icon is looked for by: how Windows lists it, its name, and its name without the company in
    front (Windows lists "Microsoft SQL Server Management Studio 22" as "SQL Server Management Studio 22")."""
    names = detect_list(app) + [app["name"]]
    first = (str(app.get("publisher") or "").split() or [""])[0].strip(",.")
    if len(first) >= 3 and app["name"].lower().startswith(first.lower() + " "):
        names.append(app["name"][len(first) + 1:].strip())
    return names


STORE_LOGO_SIDE_MAX = 96          # an icon this small (the laptops send 64 x 64) gives way to the Store's logo
_store_logos_lock = threading.Lock()


def store_logos(db: Database, app_ids=None, fetch=None, wait: bool = False) -> list[str]:
    """IO Store apps get the Microsoft Store's logo (storelogo.py) when they have no icon, a website's picture, a
    picture from before rc.30 that is not their own icon, or only the small icon the laptops send: so a popular app
    shows its real logo in the IO Store before anyone has it. A file IT chose and a bigger own icon are kept. Asks the
    Microsoft Store (internet): runs in the background, after an app is saved and every 10 minutes. Returns the names
    of the apps that got the Store's logo."""
    from . import iconbank, iconlook, live, storelogo
    if not (_store_logos_lock.acquire(timeout=120) if wait else _store_logos_lock.acquire(blocking=False)):
        return []                             # a round is running already
    try:
        with db.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT a.id, a.name, a.publisher, a.icon_sha256, a.icon_from, a.detect_names, i.width AS icon_w "
                "FROM store_apps a LEFT JOIN store_icons i ON i.sha256=a.icon_sha256 WHERE a.active=1")]
        if app_ids is not None:
            rows = [a for a in rows if a["id"] in set(app_ids)]
        want = [a for a in rows if (a["publisher"] or "").strip() and (
            not a["icon_sha256"] or a["icon_from"] in (None, "", "website")
            or (a["icon_from"] == "laptop" and (a["icon_w"] or 0) <= STORE_LOGO_SIDE_MAX))]
        changed = []
        for a in want[:60]:
            got = storelogo.find_cached(a["name"], a["publisher"] or "", fetch)
            if not got.get("data"):
                continue
            try:
                sha = save_icon(db, got["data"], "the Microsoft Store")["sha256"]
            except StoreError:
                continue
            old = a["icon_sha256"]
            if sha == old:
                continue
            if old and a["icon_from"] in (None, "") and (a["icon_w"] or 0) > STORE_LOGO_SIDE_MAX:
                with db.conn() as c:
                    r = c.execute("SELECT data FROM store_icons WHERE sha256=?", (old,)).fetchone()
                if r is not None and iconlook.same_picture(old, bytes(r["data"]), sha, got["data"]):
                    continue                  # its picture from before is the same logo: it stays
            with db.tx() as c:
                n = c.execute("UPDATE store_apps SET icon_sha256=?, icon_from='store' WHERE id=? AND active=1 AND "
                              "COALESCE(icon_from,'') NOT IN ('it','store') AND COALESCE(icon_sha256,'')=?",
                              (sha, a["id"], old or "")).rowcount
            if n:
                changed.append(a["name"])
                audit.record(db, "STORE_APP_ICON", f"{a['name']}: its logo from the Microsoft Store is used now",
                             actor="IO Store", details={"app": a["name"], "from": got.get("from"),
                                                        "product_id": got.get("product_id")})
        if changed:
            live.LIVE.store_changed()
        return changed
    finally:
        _store_logos_lock.release()


def store_logos_later(db: Database, app_id: int) -> None:
    """After IT saves an app: the Microsoft Store's logo in the background (the save does not wait for it)."""
    def run():
        try:
            store_logos(db, [app_id])
        except Exception:  # noqa: BLE001 - the 10-minute round tries again
            import logging
            logging.getLogger("iostore.icons").exception("The Microsoft Store's logo was not looked for now")
    threading.Thread(target=run, name="store-logo", daemon=True).start()


ICON_MARKS_FIXED = "store_icon_marks_rc34"


def repair_icon_marks(db: Database) -> int:
    """Once (rc.34): before rc.34 the panel saved an app's form with "IT chose this file" for a picture whose origin
    was not known (one from before rc.30, often the company's logo from the app's website), so better_icons never
    replaced it. A picture that was on the server before where an icon came from was recorded (database version 20)
    can't be a file IT chose in that form: it is marked not known again, and gets the app's own icon. Returns how
    many apps were changed."""
    if db.get_setting(ICON_MARKS_FIXED):
        return 0
    with db.tx() as c:
        since = c.execute("SELECT value FROM meta WHERE key='schema_updated_utc'").fetchone()
        rows = []
        if since and since["value"]:
            rows = [dict(r) for r in c.execute(
                "SELECT a.id, a.name FROM store_apps a JOIN store_icons i ON i.sha256=a.icon_sha256 "
                "WHERE a.icon_from='it' AND i.uploaded_utc < ?", (since["value"],))]
            for r in rows:
                c.execute("UPDATE store_apps SET icon_from=NULL WHERE id=?", (r["id"],))
    db.set_setting(ICON_MARKS_FIXED, now_utc(), "system")
    if rows:
        audit.record(db, "STORE_APP_ICON", f"{len(rows)} IO Store app(s) with a picture from before rc.30 get their "
                     "own icon from the laptops: " + ", ".join(r["name"] for r in rows)[:400], actor="IO Store",
                     details={"apps": [r["name"] for r in rows][:50]})
    return len(rows)


def bank_logo(db: Database, names) -> dict | None:
    """The app's own icon as Windows shows it on the laptops (iconbank.py), for Check: {"mime", "b64", "from"}, or
    None when no laptop sent one for these names."""
    import base64
    from . import iconbank
    names = [n for n in names if isinstance(n, str) and n.strip()]
    if not names:
        return None
    with db.conn() as c:
        icons = iconbank.for_names(c, names)
        sha = next((iconbank.icon_of(icons, n) for n in names if iconbank.icon_of(icons, n)), None)
        r = c.execute("SELECT mime, data FROM store_icons WHERE sha256=?", (sha,)).fetchone() if sha else None
    if r is None:
        return None
    return {"mime": r["mime"], "b64": base64.b64encode(bytes(r["data"])).decode("ascii"),
            "from": "the app on your laptops, as Windows shows it"}


def check_app(db: Database, data: dict, app_id: int | None = None) -> dict:
    """The fields of a catalog app, checked. Raises StoreError with a message for IT."""
    out = {
        "name": _text(data, "name", 80, True, "Name"),
        "publisher": _text(data, "publisher", 80, False, "Publisher"),
        "description": _text_lines(data.get("description", ""), "Description", DESCRIPTION_MAX),
        "category": _text(data, "category", 40, False, "Category") or "Other",
        "version": _text(data, "version", 40, False, "Version"),
        "install_args": _text(data, "install_args", 400, False, "Install options"),
        "setup_commands": _lines(data, "setup_commands"),
        "cleanup_commands": _lines(data, "cleanup_commands"),
        "uninstall_commands": _lines(data, "uninstall_commands"),
        "detect_names": _detect(data),
        "whats_new": _whats_new(data),
        "licences": _licences(data),
    }
    if out["category"] not in CATEGORIES:
        raise StoreError(f"Category must be one of: {', '.join(CATEGORIES)}.")
    source = data.get("source")
    if source not in ("winget", "file"):
        raise StoreError("Source must be winget or file.")
    out["source"] = source
    needs = data.get("needs_approval")
    if not isinstance(needs, bool):
        raise StoreError("Choose whether the app needs IT approval.")
    out["needs_approval"] = 1 if needs else 0
    can = data.get("user_can_uninstall", True)
    if not isinstance(can, bool):
        raise StoreError("Choose whether people may uninstall the app themselves.")
    out["user_can_uninstall"] = 1 if can else 0
    if source == "winget":
        wid = _text(data, "winget_id", 128, True, "winget package ID")
        if not WINGET_ID_RE.match(wid):
            raise StoreError("The winget package ID must look like 7zip.7zip or Microsoft.VisualStudioCode "
                             "(letters, digits, dots, dashes, plus signs). Find it with: winget search <name>")
        out["winget_id"], out["file_sha256"] = wid, None
    else:
        sha = _text(data, "file_sha256", 64, True, "Installer file").lower()
        if not SHA_RE.match(sha):
            raise StoreError("Upload the installer file first.")
        with db.conn() as c:
            f = c.execute("SELECT * FROM store_files WHERE sha256=?", (sha,)).fetchone()
        if f is None:
            raise StoreError("This installer file was not uploaded to the server.")
        if f["file_name"].lower().endswith(".exe") and not out["install_args"]:
            raise StoreError("An .exe installer needs its silent install options, for example /S or /quiet. "
                             "Without them it would wait for someone to click and never finish.")
        if f["file_name"].lower().endswith(".msi"):
            switches = [t for t in out["install_args"].split() if t.startswith(("/", "-"))]
            if switches:
                raise StoreError(f"For an .msi the laptop already runs it silently with {' '.join(MSI_ADDED)}. "
                                 f"Remove {' '.join(switches)}: leave the options empty, or add only properties "
                                 "such as ALLUSERS=1 or TRANSFORMS=custom.mst.")
        out["winget_id"], out["file_sha256"] = None, sha
    scope = data.get("scope")
    if scope is None:                     # an older panel page: keep what IT chose before
        scope = "machine"
        if app_id:
            with db.conn() as c:
                r = c.execute("SELECT scope FROM store_apps WHERE id=?", (app_id,)).fetchone()
            scope = (r["scope"] if r else None) or "machine"
    if scope not in SCOPES:
        raise StoreError("Install for must be everyone on the laptop (machine) or only the person who asks (user).")
    if scope == "user":
        if source != "winget":
            raise StoreError("Only the person who asks works with winget apps. For an installer file, upload one that "
                             "installs for all users.")
        if out["setup_commands"] or out["cleanup_commands"] or out["uninstall_commands"]:
            raise StoreError("Setup after install, Before uninstall and Uninstall command run as SYSTEM, so they "
                             "can't be used for an app that installs only for the person who asks. Empty them, or "
                             "choose Everyone on the laptop.")
    out["scope"] = scope
    rule = data.get("update_rule")
    if rule is None:                      # an older panel page: keep what IT chose before
        rule = "auto"
        if app_id:
            with db.conn() as c:
                r = c.execute("SELECT update_rule FROM store_apps WHERE id=?", (app_id,)).fetchone()
            rule = (r["update_rule"] if r else None) or "auto"
    if rule not in UPDATE_RULES:
        raise StoreError("Updates must be automatic, the person clicks Update, hold, or the app updates itself.")
    out["update_rule"] = rule
    if COMMA_SPACE.search(re.sub(r'"[^"]*"', "", out["install_args"])):
        raise StoreError("Separate install options with spaces, not commas (for example /S /norestart).")
    icon = _text(data, "icon_sha256", 64, False, "Icon").lower()
    if icon:
        with db.conn() as c:
            if not SHA_RE.match(icon) or c.execute("SELECT 1 FROM store_icons WHERE sha256=?", (icon,)).fetchone() is None:
                raise StoreError("Upload the icon again: it is not on the server.")
    out["icon_sha256"] = icon or None
    # where the icon came from (rc.30): it (IT chose a file), website or laptop (Check); an older panel page sends
    # nothing: the icon keeps where it came from when it is the same, and a new one counts as IT's
    src = data.get("icon_from")
    out["icon_from"] = src if src in ICON_FROM else None
    with db.conn() as c:
        clash = c.execute("SELECT id FROM store_apps WHERE lower(name)=lower(?) AND id<>?",
                          (out["name"], app_id or 0)).fetchone()
    if clash:
        raise StoreError(f"Another app in the store is already called {out['name']}.")
    return out


# --------------------------------------------------------------------------- catalog
def _public(r, files: dict | None = None, installs: dict | None = None, sizes: dict | None = None) -> dict:
    f = (files or {}).get(r["file_sha256"]) if r["file_sha256"] else None
    # rc.47: a winget app's size is the one a laptop measured (appsizes); an uploaded file's is its own
    measured = appsizes.size_of(sizes or {}, r["winget_id"]) if r["source"] == "winget" else None
    return {
        "id": r["id"], "name": r["name"], "publisher": r["publisher"], "description": r["description"],
        "category": r["category"], "source": r["source"], "winget_id": r["winget_id"],
        "file_sha256": r["file_sha256"], "file_name": f["file_name"] if f else None,
        "file_size": f["size"] if f else measured,
        "install_args": r["install_args"], "version": r["version"], "needs_approval": bool(r["needs_approval"]),
        "icon_sha256": r["icon_sha256"], "setup_commands": r["setup_commands"] or "",
        "cleanup_commands": r["cleanup_commands"] or "", "uninstall_commands": r["uninstall_commands"] or "",
        "user_can_uninstall": bool(r["user_can_uninstall"]), "detect_names": r["detect_names"] or "",
        "detect_auto": bool(r["detect_auto"]), "file_product": (f or {}).get("product_name") or "",
        "whats_new": r["whats_new"] or "", "scope": r["scope"] or "machine", "update_rule": r["update_rule"] or "auto",
        "active": bool(r["active"]), "stage": r["stage"], "stage_note": r["stage_note"] or "",
        "stage_utc": r["stage_utc"], "stage_by": r["stage_by"], "install_changed_utc": r["install_changed_utc"],
        "created_utc": r["created_utc"], "created_by": r["created_by"],
        "updated_utc": r["updated_utc"], "updated_by": r["updated_by"],
        "installs": (installs or {}).get(r["id"], 0),
        "licences": r["licences"] if "licences" in r.keys() else None,
        "icon_from": (r["icon_from"] if "icon_from" in r.keys() else None) or "",
    }


def list_apps(db: Database, active_only: bool = False, with_tests: bool = False) -> list[dict]:
    tests = test_results(db) if with_tests else None
    with db.conn() as c:
        used = licences_used(c)
        files = {r["sha256"]: dict(r) for r in c.execute("SELECT * FROM store_files")}
        installs = {r["store_app_id"]: r["n"] for r in c.execute(
            "SELECT store_app_id, COUNT(*) AS n FROM requests WHERE kind='app' AND ok=1 GROUP BY store_app_id")}
        rows = c.execute("SELECT * FROM store_apps" + (" WHERE active=1" if active_only else "")
                         + " ORDER BY active DESC, lower(name)").fetchall()
    sizes = appsizes.sizes(db)
    out = [_public(r, files, installs, sizes) for r in rows]
    for a in out:
        a["licences_used"] = used.get(a["id"], 0)
    if tests is not None:
        for a in out:
            a["tests"] = tests.get(a["id"], [])
    return out


def get_app(db: Database, app_id: int) -> dict | None:
    with db.conn() as c:
        r = c.execute("SELECT * FROM store_apps WHERE id=?", (app_id,)).fetchone()
        if r is None:
            return None
        files = {}
        if r["file_sha256"]:
            f = c.execute("SELECT * FROM store_files WHERE sha256=?", (r["file_sha256"],)).fetchone()
            files = {f["sha256"]: dict(f)} if f else {}
    return _public(r, files)


def _own_icon_now(db: Database) -> bool:
    try:
        return bool(better_icons(db))
    except Exception:  # noqa: BLE001 - the app is saved; the housekeeping tries again in 10 minutes
        import logging
        logging.getLogger("iostore.icons").exception("IO Store icons could not be improved")
        return False


def _changed() -> None:
    """Every laptop hears at once that the store changed (live.py), so the IO Store app shows it."""
    from . import live
    live.LIVE.store_changed()


def create_app(db: Database, data: dict, actor: str) -> dict:
    v = check_app(db, data)
    now = now_utc()
    with db.tx() as c:
        app_id = int(c.execute(
            "INSERT INTO store_apps(name, publisher, description, category, source, winget_id, file_sha256, "
            "install_args, version, needs_approval, icon_sha256, setup_commands, cleanup_commands, uninstall_commands, "
            "user_can_uninstall, detect_names, active, stage, stage_note, stage_utc, stage_by, install_changed_utc, "
            "created_utc, created_by, updated_utc, updated_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,'testing','',?,?,?,?,?,?,?)",
            (v["name"], v["publisher"], v["description"], v["category"], v["source"], v["winget_id"], v["file_sha256"],
             v["install_args"], v["version"], v["needs_approval"], v["icon_sha256"], v["setup_commands"],
             v["cleanup_commands"], v["uninstall_commands"], v["user_can_uninstall"], v["detect_names"], now, actor,
             now, now, actor, now, actor)).lastrowid)
        c.execute("UPDATE store_apps SET whats_new=?, scope=?, update_rule=?, licences=?, icon_from=? WHERE id=?",
                  (v["whats_new"] or "", v["scope"], v["update_rule"],
                   None if v["licences"] is ... else v["licences"],
                   (v["icon_from"] or "it") if v["icon_sha256"] else None, app_id))
    app = get_app(db, app_id)
    where = f"winget {v['winget_id']}" if v["source"] == "winget" else f"file {app['file_name']}"
    audit.record(db, "IT_STORE_APP_ADDED", f"{v['name']} added to the IO Store for testing ({where}, "
                 + ("needs IT approval" if v["needs_approval"] else "installs without approval")
                 + (", only for the person who asks" if v["scope"] == "user" else "")
                 + (", with setup after install" if v["setup_commands"] else "")
                 + ("" if v["user_can_uninstall"] else ", only IT can uninstall it") + ")",
                 actor=actor, details={"app_id": app_id, **{k: v[k] for k in ("source", "winget_id", "file_sha256",
                                                                              "install_args", "needs_approval",
                                                                              "setup_commands", "cleanup_commands",
                                                                              "uninstall_commands",
                                                                              "user_can_uninstall")}})
    if not app["detect_names"] and auto_detect(db, app_id):
        app = get_app(db, app_id)
    if _own_icon_now(db):
        app = get_app(db, app_id)
    _changed()
    return app


def update_app(db: Database, app_id: int, data: dict, actor: str) -> dict:
    """Change an app. With only {"active": bool} it turns the app on or off in the store."""
    old = get_app(db, app_id)
    if old is None:
        raise StoreError("This app is not in the store.", 404)
    now = now_utc()
    if set(data) == {"active"}:
        if not isinstance(data["active"], bool):
            raise StoreError("active must be true or false.")
        with db.tx() as c:
            c.execute("UPDATE store_apps SET active=?, updated_utc=?, updated_by=? WHERE id=?",
                      (1 if data["active"] else 0, now, actor, app_id))
        if data["active"] != old["active"]:
            audit.record(db, "IT_STORE_APP_CHANGED", f"{old['name']} "
                         + ("shown in the IO Store again" if data["active"] else "taken out of the IO Store"),
                         actor=actor, details={"app_id": app_id, "active": data["active"]})
        _changed()
        return get_app(db, app_id)
    v = check_app(db, data, app_id)
    retest = data.get("retest", False)
    if not isinstance(retest, bool):
        raise StoreError("retest must be true or false.")
    install_changed = any(v[k] != old[k] for k in INSTALL_FIELDS)
    back = install_changed and retest and old["stage"] == "live"
    with db.tx() as c:
        c.execute("UPDATE store_apps SET name=?, publisher=?, description=?, category=?, source=?, winget_id=?, "
                  "file_sha256=?, install_args=?, version=?, needs_approval=?, icon_sha256=?, setup_commands=?, "
                  "cleanup_commands=?, uninstall_commands=?, user_can_uninstall=?, detect_names=?, updated_utc=?, "
                  "updated_by=? WHERE id=?",
                  (v["name"], v["publisher"], v["description"], v["category"], v["source"], v["winget_id"],
                   v["file_sha256"], v["install_args"], v["version"], v["needs_approval"], v["icon_sha256"],
                   v["setup_commands"], v["cleanup_commands"], v["uninstall_commands"], v["user_can_uninstall"],
                   v["detect_names"], now, actor, app_id))
        if v["detect_names"] != old["detect_names"]:
            c.execute("UPDATE store_apps SET detect_auto=0 WHERE id=?", (app_id,))      # IT wrote it
        if not v["icon_sha256"]:
            c.execute("UPDATE store_apps SET icon_from=NULL WHERE id=?", (app_id,))
        elif v["icon_from"] or v["icon_sha256"] != old["icon_sha256"]:
            c.execute("UPDATE store_apps SET icon_from=? WHERE id=?", (v["icon_from"] or "it", app_id))
        if v["whats_new"] is not None:
            c.execute("UPDATE store_apps SET whats_new=? WHERE id=?", (v["whats_new"], app_id))
        if v["licences"] is not ...:
            c.execute("UPDATE store_apps SET licences=? WHERE id=?", (v["licences"], app_id))
        c.execute("UPDATE store_apps SET scope=?, update_rule=? WHERE id=?", (v["scope"], v["update_rule"], app_id))
        if install_changed:
            c.execute("UPDATE store_apps SET install_changed_utc=? WHERE id=?", (now, app_id))
        if back:
            c.execute("UPDATE store_apps SET stage='testing', stage_note=?, stage_utc=?, stage_by=? WHERE id=?",
                      ("How it installs was changed. Try it on a test laptop, then publish it again.", now, actor,
                       app_id))
        elif install_changed and old["stage"] == "testing" and old["stage_note"]:
            c.execute("UPDATE store_apps SET stage_note='' WHERE id=?", (app_id,))   # IT fixed what was wrong
    new = get_app(db, app_id)
    changed = {k: [old[k], new[k]] for k in ("name", "publisher", "description", "category", "source", "winget_id",
                                             "file_sha256", "install_args", "version", "needs_approval", "icon_sha256",
                                             "setup_commands", "cleanup_commands", "uninstall_commands",
                                             "user_can_uninstall", "detect_names", "whats_new", "scope",
                                             "update_rule", "licences")
               if old.get(k) != new.get(k)}
    if changed:
        audit.record(db, "IT_STORE_APP_CHANGED", f"{new['name']} changed in the IO Store: "
                     + ", ".join({"icon_sha256": "icon", "file_sha256": "installer file",
                                  "setup_commands": "setup after install", "cleanup_commands": "before uninstall",
                                  "uninstall_commands": "uninstall command",
                                  "user_can_uninstall": "who may uninstall",
                                  "detect_names": "how Windows lists it",
                                  "whats_new": "what's new", "scope": "who it installs for",
                                  "update_rule": "updates"}.get(k, k.replace("_", " "))
                                 for k in changed)
                     + (". Back to testing: only test laptops see it until it is published again" if back else ""),
                     actor=actor, details={"app_id": app_id, "changed": changed, "back_to_testing": back})
    if not new["detect_names"] and auto_detect(db, app_id):
        new = get_app(db, app_id)
    if _own_icon_now(db):
        new = get_app(db, app_id)
    _changed()
    return new


def is_tester(db: Database, device_id: int | None) -> bool:
    if not device_id:
        return False
    with db.conn() as c:
        r = c.execute("SELECT store_tester FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
    return bool(r and r["store_tester"])


def visible_to(app, tester: bool) -> bool:
    """Whether a laptop's IO Store shows the app: live apps to everyone, testing apps to test laptops only."""
    return bool(app["active"]) and (app["stage"] == "live" or tester)


def catalog_for_agent(db: Database, device_id: int | None = None) -> list[dict]:
    """What the employee app shows: the active live apps (and on a test laptop the apps being tested), without
    install details (the winget ID stays in the agent, which uses it to tell whether the app is installed).
    installs (how many times it was installed from the IO Store), added_utc and file_size (a winget app's: measured by a
    laptop, appsizes; empty until then)
    feed the app's Popular and New rows and its details page; whats_new (IT's words about this version) its Updates
    page. updates: how a newer version reaches the laptops (updates.py); rollout: the newer version this laptop
    found and when it gets it by itself."""
    from . import updates
    tester = is_tester(db, device_id)
    rollout = updates.for_laptop(db, device_id)
    return [{**{k: a[k] for k in ("id", "name", "publisher", "description", "category", "version", "needs_approval",
                                  "source", "winget_id", "icon_sha256", "user_can_uninstall", "installs", "file_size",
                                  "whats_new")},
             "added_utc": a["created_utc"], "testing": a["stage"] == "testing", "detect": detect_list(a),
             "for_person": a["scope"] == "user", "updates": a["update_rule"], "rollout": rollout.get(a["id"])}
            for a in list_apps(db, active_only=True) if visible_to(a, tester)]


# --------------------------------------------------------------------------- testing first
def test_results(db: Database) -> dict[int, list[dict]]:
    """For each app: how its installs went since how it installs last changed (newest first, at most 5), on any
    laptop. A test counts only after the last change, so an old success does not hide a new mistake."""
    out: dict[int, list[dict]] = {}
    with db.conn() as c:
        changed = {r["id"]: r["install_changed_utc"] or r["created_utc"]
                   for r in c.execute("SELECT id, install_changed_utc, created_utc FROM store_apps")}
        rows = c.execute(
            "SELECT j.id, j.status, j.result, j.finished_utc, j.created_utc, j.payload, d.name AS device_name, "
            "d.store_tester FROM jobs j JOIN devices d ON d.id=j.device_id WHERE j.kind='install' "
            "AND j.status IN ('done','failed','queued','sent') ORDER BY j.id DESC LIMIT 2000").fetchall()
    for r in rows:
        try:
            aid = json.loads(r["payload"] or "{}").get("app_id")
        except ValueError:
            continue
        if aid not in changed or (r["created_utc"] or "") <= (changed[aid] or ""):
            continue                  # before the last change (a job in the same second is not counted either)
        lst = out.setdefault(aid, [])
        if len(lst) < 5:
            lst.append({"device": r["device_name"], "test_laptop": bool(r["store_tester"]),
                        "state": {"done": "ok", "failed": "failed"}.get(r["status"], "running"),
                        "result": r["result"] or "", "when_utc": r["finished_utc"] or r["created_utc"]})
    return out


def testers(db: Database) -> list[dict]:
    with db.conn() as c:
        return [{"id": r["id"], "name": r["name"]} for r in c.execute(
            "SELECT id, name FROM devices WHERE store_tester=1 AND status='active' ORDER BY name")]


def set_tester(db: Database, device_id: int, on: bool, actor: str) -> dict:
    with db.tx() as c:
        d = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if d is None:
            raise StoreError("This laptop does not exist or was removed.", 404)
        c.execute("UPDATE devices SET store_tester=? WHERE id=?", (1 if on else 0, device_id))
    if bool(d["store_tester"]) != on:
        audit.record(db, "IT_TEST_LAPTOP", f"{d['name']} " + ("is now a test laptop: its IO Store also shows the apps "
                     "being tested" if on else "is no longer a test laptop"), actor=actor, device_id=device_id,
                     details={"store_tester": on})
        _changed()
    return {"ok": True, "store_tester": on}


def set_stage(db: Database, app_id: int, stage: str, actor: str, untested_ok: bool = False) -> dict:
    """Publish an app (live: everyone sees it) or send it back to testing (only test laptops see it)."""
    if stage not in ("live", "testing"):
        raise StoreError("stage must be live or testing.")
    app = get_app(db, app_id)
    if app is None:
        raise StoreError("This app is not in the store.", 404)
    if app["stage"] == stage:
        return app
    tried = [t for t in test_results(db).get(app_id, []) if t["state"] == "ok"]
    if stage == "live" and not tried and not untested_ok:
        raise StoreError(f"{app['name']} was not installed on any laptop yet since how it installs last changed. "
                         "Install it on a test laptop first, or confirm that you publish it without a test.", 409)
    now = now_utc()
    with db.tx() as c:
        c.execute("UPDATE store_apps SET stage=?, stage_note=?, stage_utc=?, stage_by=?, updated_utc=?, updated_by=? "
                  "WHERE id=?", (stage, "" if stage == "live" else "Taken back to testing by IT.", now, actor, now, actor,
                                 app_id))
    if stage == "live":
        text = (f"{app['name']} published in the IO Store: everyone can see it now"
                + (f" (installed fine on {tried[0]['device']})" if tried else " without a test install"))
        audit.record(db, "IT_STORE_APP_PUBLISHED", text, severity="info" if tried else "warn", actor=actor,
                     details={"app_id": app_id, "tested_on": tried[0]["device"] if tried else None})
    else:
        audit.record(db, "IT_STORE_APP_TESTING", f"{app['name']} taken back to testing: only test laptops see it",
                     actor=actor, details={"app_id": app_id})
    _changed()
    return get_app(db, app_id)


# what the laptop says about a winget ID (details of an install answer)
WINGET_NO_PACKAGE = "no_package"
WINGET_MANY = "many_packages"


def after_install(db: Database, app_id, sent_winget_id: str, details: dict, device_name: str, ok: bool,
                  message: str, org: str = "Info Origin") -> None:
    """Learn from an install answer. Called after the answer is saved.

    - The laptop installed with the right capital letters of the winget ID (details.winget_id_used): the ID in
      the store is corrected, so every laptop uses the right one.
    - The install failed for a reason only IT can fix (explain.SETUP_PROBLEMS: the winget ID does not exist or
      matches more than one package, the package does not install for who the app is set for, wrong msiexec
      options): a live app goes back to testing at once, so nobody else meets the error, and IT gets an alert
      that says why and what to do. On an app being tested the reason is noted on the app."""
    if not isinstance(app_id, int):
        return
    app = get_app(db, app_id)
    if app is None:
        return
    if app["source"] == "winget" and app["winget_id"] != sent_winget_id:
        return                       # IT changed the app since: the answer is about an older ID
    used = details.get("winget_id_used")
    if isinstance(used, str) and used != sent_winget_id and used.lower() == sent_winget_id.lower() \
            and WINGET_ID_RE.match(used):
        with db.tx() as c:
            c.execute("UPDATE store_apps SET winget_id=?, updated_utc=?, updated_by=? WHERE id=?",
                      (used, now_utc(), "IO Store", app_id))
        audit.record(db, "STORE_APP_ID_FIXED", f"winget ID of {app['name']} corrected from {sent_winget_id} to {used} "
                     f"(winget knows it with these capital letters; found by {device_name})", actor="IO Store",
                     details={"app_id": app_id, "was": sent_winget_id, "now": used, "laptop": device_name})
        _changed()
        return
    from . import explain
    problem = details.get("problem") or details.get("winget_problem")
    if ok or problem not in explain.SETUP_PROBLEMS or not app["active"]:
        return
    ex = explain.explain(False, None, details, sent_winget_id) or {}
    why = ex.get("why", "").rstrip(".")
    if app["stage"] != "live":
        with db.tx() as c:
            c.execute("UPDATE store_apps SET stage_note=? WHERE id=?",
                      (f"The last try on {device_name} did not work: {why}. {ex.get('fix', '')}"[:600], app_id))
        _changed()
        return
    note = (f"Taken out of people's IO Store by itself: {why} (found by {device_name}). {ex.get('fix', '')} Then "
            "try it on a test laptop and publish it again.")[:600]
    with db.tx() as c:
        c.execute("UPDATE store_apps SET stage='testing', stage_note=?, stage_utc=?, stage_by=? WHERE id=?",
                  (note, now_utc(), "IO Store", app_id))
    summary = f"{app['name']} taken out of people's IO Store: {why[:1].lower() + why[1:]}"
    audit.record(db, "STORE_APP_PAUSED", summary, severity="alert", actor="IO Store",
                 details={"app_id": app_id, "winget_id": sent_winget_id, "problem": problem, "laptop": device_name,
                          "message": message[:300], "fix": ex.get("fix", "")},
                 teams={"title": summary, "text": "Nobody else sees it until IT fixes it and publishes it again "
                        "(panel, IO Store). " + ex.get("fix", ""), "facts": [("Laptop", device_name)], "org": org})
    _changed()


def job_payload(app: dict, user_sid: str | None = None, update: bool = False) -> dict:
    """What the agent needs to install the app. scope user: the IO Store app of the person (user_sid) installs it,
    as them. An update (of an app that is on the laptop) does not run IT's setup after install again."""
    out = {"app_id": app["id"], "name": app["name"], "source": app["source"], "install_args": app["install_args"],
           "setup": [] if update else _split(app.get("setup_commands")), "detect": detect_list(app),
           "scope": app.get("scope") or "machine"}
    if out["scope"] == "user" and user_sid:
        out["user_sid"] = str(user_sid)[:200]
    if app["source"] == "winget":
        out["winget_id"] = app["winget_id"]
    else:
        out.update({"file_sha256": app["file_sha256"], "file_name": app["file_name"], "file_size": app["file_size"]})
    return out


def _split(text) -> list[str]:
    return [line for line in (text or "").split("\n") if line.strip()]


def uninstall_payload(app: dict) -> dict:
    """What the agent needs to uninstall the app: IT's commands, or what it needs for the automatic way."""
    return {"app_id": app["id"], "name": app["name"], "source": app["source"], "winget_id": app.get("winget_id") or "",
            "detect": detect_list(app), "scope": app.get("scope") or "machine",
            "cleanup": _split(app.get("cleanup_commands")), "uninstall": _split(app.get("uninstall_commands"))}


def known_names(db: Database, q: str, limit: int = 20) -> list[dict]:
    """Names of installed apps on the laptops (how Windows lists them), for "How Windows lists it" in the panel."""
    q = " ".join((q or "").split())[:80]
    if len(q) < 2:
        return []
    with db.conn() as c:
        rows = c.execute("SELECT MAX(name) AS name, MAX(publisher) AS publisher, COUNT(DISTINCT device_id) AS laptops "
                         "FROM device_apps "
                         "WHERE name LIKE ? AND scope IN ('machine','user') GROUP BY lower(name) "
                         "ORDER BY laptops DESC, lower(name) LIMIT ?", (f"%{q}%", max(1, min(limit, 50)))).fetchall()
    return [{"name": r["name"], "publisher": r["publisher"] or "", "laptops": r["laptops"]} for r in rows]


def _inventory(c) -> list[tuple[str, int]]:
    return [(r["name"], r["laptops"]) for r in c.execute(
        "SELECT MAX(name) AS name, COUNT(DISTINCT device_id) AS laptops FROM device_apps "
        "WHERE scope IN ('machine','user') GROUP BY lower(name)")]


def auto_detect(db: Database, app_id: int | None = None) -> int:
    """Find how Windows lists IO Store apps that have no names yet (appnames.py), from the installed apps the
    laptops report. Returns how many apps got names. IT sees them on the IO Store page, marked found by itself."""
    found = []
    with db.tx() as c:
        sql = ("SELECT a.id, a.name, a.winget_id, a.source, f.product_name FROM store_apps a LEFT JOIN store_files f "
               "ON f.sha256=a.file_sha256 WHERE a.detect_names=''" + (" AND a.id=?" if app_id else " AND a.active=1"))
        apps = c.execute(sql, (app_id,) if app_id else ()).fetchall()
        if not apps:
            return 0
        inv = _inventory(c)
        for a in apps:
            g = appnames.guess(a["name"], (a["winget_id"] or "") if a["source"] == "winget" else "",
                               a["product_name"] or "", inv)
            if not g:
                continue
            names = "\n".join(g["names"])
            c.execute("UPDATE store_apps SET detect_names=?, detect_auto=1 WHERE id=? AND detect_names=''",
                      (names, a["id"]))
            found.append((a, g))
    for a, g in found:
        audit.record(db, "STORE_DETECT_FOUND", f"{a['name']}: Windows lists it as {' or '.join(g['names'])} "
                     f"(found by itself, on {g['laptops']} laptop{'s' if g['laptops'] != 1 else ''}). Check it on the "
                     "IO Store page.", actor="IO Store",
                     details={"app_id": a["id"], "names": g["names"], "from": g["from"], "laptops": g["laptops"]})
    if found and app_id is None:
        _changed()
    return len(found)


def recheck_auto_detect(db: Database) -> int:
    """Names found by itself under older, wider rules (for example "Windows App Certification Kit" for the app
    Windows App, which made the IO Store show it as installed): each is checked again with today's rules; a name
    that no longer fits is taken away, and the app is looked for again. Names IT wrote are never touched. Returns how
    many apps changed."""
    changed = []
    with db.tx() as c:
        rows = c.execute("SELECT a.id, a.name, a.winget_id, a.source, a.detect_names, f.product_name FROM store_apps a "
                         "LEFT JOIN store_files f ON f.sha256=a.file_sha256 WHERE a.detect_auto=1 AND a.detect_names<>''"
                         ).fetchall()
        for a in rows:
            names = [n for n in (a["detect_names"] or "").split("\n") if n.strip()]
            keep = [n for n in names if appnames.still_fits(a["name"], (a["winget_id"] or "") if a["source"] == "winget"
                                                            else "", a["product_name"] or "", n)]
            if keep == names:
                continue
            c.execute("UPDATE store_apps SET detect_names=?, detect_auto=? WHERE id=?",
                      ("\n".join(keep), 1 if keep else 0, a["id"]))
            changed.append((a, [n for n in names if n not in keep]))
    for a, gone in changed:
        audit.record(db, "STORE_DETECT_FOUND", f"{a['name']}: no longer taken for {' or '.join(gone)} (that is another "
                     "app). The IO Store looks for how Windows lists it again.", actor="IO Store",
                     details={"app_id": a["id"], "removed": gone})
    if changed:
        auto_detect(db)
        _changed()
    return len(changed)


def learn_from_install(db: Database, app_id, added_names, device_name: str) -> bool:
    """After an install from the IO Store: the names the install added to the laptop's list are how Windows
    lists the app. Used when IT did not write them (names IT wrote are never changed)."""
    if not isinstance(app_id, int) or not isinstance(added_names, list):
        return False
    names = appnames.learned([n for n in added_names if isinstance(n, str)][:5])
    if not names:
        return False
    with db.tx() as c:
        a = c.execute("SELECT name, detect_names, detect_auto FROM store_apps WHERE id=?", (app_id,)).fetchone()
        if a is None or (a["detect_names"] and not a["detect_auto"]):
            return False
        if sorted(n.lower() for n in names) == sorted(n.lower() for n in (a["detect_names"] or "").split("\n") if n):
            return False
        c.execute("UPDATE store_apps SET detect_names=?, detect_auto=1 WHERE id=?", ("\n".join(names), app_id))
    audit.record(db, "STORE_DETECT_FOUND", f"{a['name']}: Windows lists it as {' or '.join(names)} (learned from the "
                 f"install on {device_name})", actor="IO Store",
                 details={"app_id": app_id, "names": names, "was": a["detect_names"], "device": device_name})
    _changed()
    return True


def fill_product_names(db: Database, cfg) -> int:
    """Read the product name of uploaded .exe installers that were not read yet (appnames.pe_product_name)."""
    with db.conn() as c:
        rows = c.execute("SELECT sha256, file_name FROM store_files WHERE product_name IS NULL").fetchall()
    n = 0
    for r in rows:
        name = ""
        if r["file_name"].lower().endswith(".exe"):
            try:
                name = appnames.pe_product_name(file_path(cfg, r["sha256"]))
            except StoreError:
                name = ""
        with db.tx() as c:
            c.execute("UPDATE store_files SET product_name=? WHERE sha256=?", (name, r["sha256"]))
        n += 1
    return n


# --------------------------------------------------------------------------- installer files
def file_path(cfg, sha256: str) -> Path:
    if not SHA_RE.match(sha256 or ""):
        raise StoreError("Not a file fingerprint.", 404)
    return Path(cfg.store_dir) / sha256


def check_file_name(name: str) -> str:
    name = (name or "").strip().replace("\\", "/").split("/")[-1]
    if not FILE_NAME_RE.match(name):
        raise StoreError("The installer must be an .msi or .exe file, with a plain name "
                         "(letters, digits, spaces, dots, dashes, brackets).")
    return name


class Upload:
    """Receives an installer file in pieces: counts, hashes and writes it to a temporary file."""

    check_name = staticmethod(check_file_name)       # rc.51: the IO Store's own update file has its own rule

    def __init__(self, cfg, file_name: str):
        self.cfg = cfg
        self.file_name = self.check_name(file_name)
        self.limit = int(cfg["max_upload_mb"]) * 1024 * 1024
        self.hash = hashlib.sha256()
        self.size = 0
        Path(cfg.store_dir).mkdir(parents=True, exist_ok=True)
        self.tmp = Path(cfg.store_dir) / f"upload-{os.urandom(8).hex()}.part"
        self._f = open(self.tmp, "wb")

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.limit:
            raise StoreError(f"The file is larger than {self.cfg['max_upload_mb']} MB.", 413)
        if self.size == len(chunk) and self.file_name.lower().endswith((".exe", ".msi")):
            head = chunk[:8]
            if self.file_name.lower().endswith(".exe") and not head.startswith(b"MZ"):
                raise StoreError("This is not a Windows program (.exe).")
            if self.file_name.lower().endswith(".msi") and not head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                raise StoreError("This is not a Windows Installer file (.msi).")
        self.hash.update(chunk)
        self._f.write(chunk)

    def abort(self) -> None:
        try:
            self._f.close()
        finally:
            self.tmp.unlink(missing_ok=True)

    def finish(self, db: Database, actor: str) -> dict:
        self._f.flush()
        os.fsync(self._f.fileno())
        self._f.close()
        if self.size == 0:
            self.tmp.unlink(missing_ok=True)
            raise StoreError("The file is empty.")
        sha = self.hash.hexdigest()
        final = file_path(self.cfg, sha)
        if final.exists():
            self.tmp.unlink(missing_ok=True)
        else:
            os.replace(self.tmp, final)
        product = appnames.pe_product_name(final) if self.file_name.lower().endswith(".exe") else ""
        with db.tx() as c:
            known = c.execute("SELECT * FROM store_files WHERE sha256=?", (sha,)).fetchone()
            if known is None:
                c.execute("INSERT INTO store_files(sha256, file_name, size, uploaded_utc, uploaded_by, product_name) "
                          "VALUES(?,?,?,?,?,?)", (sha, self.file_name, self.size, now_utc(), actor, product))
        if known is None:
            audit.record(db, "IT_STORE_FILE_UPLOADED", f"Installer {self.file_name} uploaded "
                         f"({self.size / 1048576:.1f} MB)", actor=actor,
                         details={"sha256": sha, "file_name": self.file_name, "size": self.size})
        return {"sha256": sha, "file_name": known["file_name"] if known else self.file_name, "size": self.size,
                "already_there": known is not None}


# --------------------------------------------------------------------------- icons
# --------------------------------------------------------------------------- the logo a winget check found
# The laptop sends the app's logo with its answer to Check (the installed app's own icon, else the picture its
# website shows). It is kept in memory for the panel only: the panel fits it into a square 256 x 256 PNG and uploads
# it as the icon like a picture IT chose (so it is checked the same way). Nothing of it is written to disk.
LOGO_MAX_BYTES = 450 * 1024
LOGO_KEEP_SECONDS = 2 * 3600
LOGO_KEEP = 40
LOGO_MIMES = {"image/png": (b"\x89PNG\r\n\x1a\n",), "image/jpeg": (b"\xff\xd8\xff",), "image/gif": (b"GIF87a", b"GIF89a"),
              "image/x-icon": (b"\x00\x00\x01\x00",), "image/webp": (b"RIFF",), "image/svg+xml": ()}
LOGO_FROM_MAX = 200
_logos: dict[int, tuple[float, dict]] = {}


def _logo_ok(mime: str, raw: bytes) -> bool:
    if mime == "image/svg+xml":
        head = raw[:2048].decode("utf-8", "replace").lower()
        return "<svg" in head and "<script" not in raw.decode("utf-8", "replace").lower()
    if mime == "image/webp":
        return raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    return any(raw.startswith(m) for m in LOGO_MIMES.get(mime, ()))


def keep_check_logo(job_id: int, raw) -> dict | None:
    """Keep the logo of a winget check's answer ({"mime", "b64", "from"}). Returns the note for the job's details
    ({"mime", "bytes", "from"}), or None when it is not a picture."""
    import base64
    import time
    if not isinstance(raw, dict) or raw.get("mime") not in LOGO_MIMES or not isinstance(raw.get("b64"), str):
        return None
    if len(raw["b64"]) > LOGO_MAX_BYTES * 4 // 3 + 8:
        return None
    try:
        data = base64.b64decode(raw["b64"], validate=True)
    except ValueError:
        return None
    if not data or len(data) > LOGO_MAX_BYTES or not _logo_ok(raw["mime"], data):
        return None
    where = " ".join(str(raw.get("from") or "").split())[:LOGO_FROM_MAX]
    now = time.monotonic()
    for k in [k for k, (t, _v) in _logos.items() if now - t > LOGO_KEEP_SECONDS]:
        _logos.pop(k, None)
    while len(_logos) >= LOGO_KEEP:
        _logos.pop(min(_logos, key=lambda k: _logos[k][0]), None)
    _logos[int(job_id)] = (now, {"mime": raw["mime"], "b64": base64.b64encode(data).decode("ascii"), "from": where})
    return {"mime": raw["mime"], "bytes": len(data), "from": where}


def check_logo(job_id: int) -> dict | None:
    import time
    got = _logos.get(int(job_id))
    if not got or time.monotonic() - got[0] > LOGO_KEEP_SECONDS:
        return None
    return dict(got[1])


_best: dict[int, tuple[float, dict]] = {}
_best_lock = threading.Lock()


def check_logo_best(db: Database, job_id: int, details: dict) -> dict | None:
    """The logo the panel gets with Check's answer, best first: the installed app's own icon on that laptop, the
    Microsoft Store's logo (big, official), the own icon another laptop sent (64 x 64), the app's website's picture.
    Worked out once per check (the panel asks every 2 seconds)."""
    import base64
    import time
    from . import storelogo
    sent = check_logo(job_id)
    web = bool(sent) and bool(re.search(r"website|https?:", str(sent.get("from") or ""), re.I))
    if sent and not web:
        return sent
    if not isinstance(details, dict) or not details.get("found"):
        return sent
    with _best_lock:
        got = _best.get(int(job_id))
    if got is not None:
        return got[1] or sent
    best = None
    try:
        st = storelogo.find_cached(str(details.get("name") or ""), str(details.get("publisher") or ""))
        if st.get("data"):
            best = {"mime": st["mime"], "b64": base64.b64encode(st["data"]).decode("ascii"), "from": st["from"]}
    except Exception:  # noqa: BLE001 - the other pictures are still used
        best = None
    best = best or bank_logo(db, [details.get("installed_name"), details.get("name")])
    with _best_lock:
        now = time.monotonic()
        for k in [k for k, (t, _v) in _best.items() if now - t > LOGO_KEEP_SECONDS]:
            _best.pop(k, None)
        _best[int(job_id)] = (now, best or {})
    return best or sent


def check_icon(data: bytes) -> tuple[str, int | None, int | None]:
    """(mime type, width, height) of a picture IT uploads as an app icon. Raises StoreError."""
    if not data:
        raise StoreError("The picture is empty.")
    if len(data) > ICON_MAX_BYTES:
        raise StoreError(f"The icon can be at most {ICON_MAX_BYTES // 1024} KB. Use a smaller picture (256 x 256 is plenty).")
    w = h = None
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        mime = "image/png"
        w, h = struct.unpack(">II", data[16:24])
    elif data[:3] == b"\xff\xd8\xff":
        mime = "image/jpeg"
        w, h = _jpeg_size(data)
    elif data[:4] == b"\x00\x00\x01\x00" and len(data) > 8:
        mime = "image/x-icon"
        w, h = (data[6] or 256), (data[7] or 256)
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        mime = "image/webp"
    else:
        raise StoreError("The icon must be a PNG, JPG, ICO or WEBP picture.")
    if w and h:
        if min(w, h) < 24:
            raise StoreError(f"The icon is too small ({w} x {h}). Use at least 32 x 32 pixels.")
        if max(w, h) > 2048:
            raise StoreError(f"The icon is too large ({w} x {h}). Use at most 1024 x 1024 pixels.")
        if max(w, h) > 1.5 * min(w, h):
            raise StoreError(f"The icon should be square ({w} x {h} is not).")
    return mime, w, h


def _jpeg_size(data: bytes) -> tuple[int | None, int | None]:
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            return None, None
        marker, length = data[i + 1], struct.unpack(">H", data[i + 2:i + 4])[0]
        if marker in (0xC0, 0xC1, 0xC2):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        i += 2 + length
    return None, None


def save_icon(db: Database, data: bytes, actor: str) -> dict:
    mime, w, h = check_icon(data)
    sha = hashlib.sha256(data).hexdigest()
    with db.tx() as c:
        if c.execute("SELECT 1 FROM store_icons WHERE sha256=?", (sha,)).fetchone() is None:
            c.execute("INSERT INTO store_icons(sha256, mime, data, size, width, height, uploaded_utc, uploaded_by) "
                      "VALUES(?,?,?,?,?,?,?,?)", (sha, mime, data, len(data), w, h, now_utc(), actor))
    return {"sha256": sha, "mime": mime, "size": len(data), "width": w, "height": h}


def get_icon(db: Database, sha: str, for_agent: bool = False) -> tuple[str, bytes] | None:
    """The icon picture. For an agent only icons of apps that are in the store, and the pictures of the other apps
    (iconbank.py: one a laptop sent, or IT's)."""
    if not SHA_RE.match(sha or ""):
        return None
    with db.conn() as c:
        if for_agent and c.execute("SELECT 1 FROM store_apps WHERE icon_sha256=? AND active=1", (sha,)).fetchone() is None \
                and c.execute("SELECT 1 FROM app_icons WHERE sha256=? LIMIT 1", (sha,)).fetchone() is None:
            return None
        r = c.execute("SELECT mime, data FROM store_icons WHERE sha256=?", (sha,)).fetchone()
    return (r["mime"], bytes(r["data"])) if r else None
