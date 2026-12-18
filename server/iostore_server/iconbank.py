"""The icons of the apps on the laptops, as Windows shows them (Settings, Apps), for the panel's lists of apps.

The IO Store's own apps have the icon IT chose (store.py). Every other app gets the icon Windows shows for it on a
laptop: the agent reads it there (the app's DisplayIcon, as the IO Store app's Installed page does) and sends it,
but only for the apps the server has no icon for yet. It first asks which of its app names the server wants (ask),
then sends those pictures (icons): a 64 x 64 PNG each, checked like an icon IT uploads. So each app's icon comes once
for the whole organization, not from every laptop.

The panel shows them on a laptop's page (installed apps, updates of other apps), on the IO Store page (other apps
with a newer version) and in Approvals (a request to uninstall an app).

An app no laptop has a picture for shows its first letter. IT can set a picture for it in the panel (set_by_it: the
letter is a button there); IT's picture replaces any other for that name. The agents ask for the pictures of the
apps that have no icon in Windows on their laptop ({"have": [names]}) and fetch them (/api/agent/icon), so the
IO Store app shows the same picture as the panel.
"""

from __future__ import annotations

import base64

import re

from . import audit, store
from .db import Database, now_utc

ASK_MAX = 400                 # app names one question may list
ICONS_MAX = 20                # pictures in one request
ICON_BYTES_MAX = 96 * 1024    # a 64 x 64 PNG is a few KB
NAME_MAX = 200
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def name_key(name) -> str:
    return " ".join(str(name or "").split()).rstrip("\u2026").strip().lower()[:NAME_MAX]


class IconError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def for_names(c, names) -> dict:
    """{name key: icon sha256} for these app names (those the server has an icon for)."""
    keys = sorted({name_key(n) for n in names if name_key(n)})
    out: dict = {}
    for i in range(0, len(keys), 400):
        part = keys[i:i + 400]
        for r in c.execute(f"SELECT nkey, sha256 FROM app_icons WHERE nkey IN ({','.join('?' * len(part))})", part):
            out[r["nkey"]] = r["sha256"]
    return out


def icon_of(icons: dict, name) -> str | None:
    return icons.get(name_key(name))


def _names(names) -> dict:
    """{name key: name} of an agent's list of app names."""
    if not isinstance(names, list) or len(names) > ASK_MAX:
        raise IconError(f"Ask about at most {ASK_MAX} app names.")
    clean: dict = {}
    for n in names:
        if isinstance(n, str) and name_key(n):
            clean.setdefault(name_key(n), n.strip()[:NAME_MAX])
    return clean


def from_agent(db: Database, device: dict, data: dict) -> dict:
    """The agent asks which of its app names the server has no icon for ({"ask": [names]} -> {"want": [names]}),
    sends pictures ({"icons": [{"name", "png": base64}]} -> {"saved", "refused"}), or asks for the pictures the
    server has for apps with no icon in Windows on that laptop ({"have": [names]} -> {"have": {name: sha256}})."""
    if "have" in data:
        clean = _names(data.get("have"))
        with db.conn() as c:
            have = for_names(c, list(clean))
        return {"ok": True, "have": {n: have[k] for k, n in clean.items() if k in have}}
    if "ask" in data:
        clean = _names(data.get("ask"))
        with db.conn() as c:
            have = for_names(c, list(clean))
        return {"ok": True, "want": [n for k, n in clean.items() if k not in have]}
    items = data.get("icons")
    if not isinstance(items, list) or not items or len(items) > ICONS_MAX:
        raise IconError(f"Send 1 to {ICONS_MAX} icons.")
    saved = refused = 0
    for it in items:
        name = it.get("name") if isinstance(it, dict) else None
        raw = it.get("png") if isinstance(it, dict) else None
        if not isinstance(name, str) or not name_key(name) or not isinstance(raw, str) \
                or len(raw) > ICON_BYTES_MAX * 4 // 3 + 8:
            refused += 1
            continue
        try:
            pic = base64.b64decode(raw, validate=True)
            if pic[:8] != b"\x89PNG\r\n\x1a\n":
                raise store.StoreError("not a PNG picture")
            got = store.save_icon(db, pic, f"agent on {device.get('name') or device.get('id')}")
        except (ValueError, store.StoreError):
            refused += 1
            continue
        with db.tx() as c:
            # the first icon of a name stays (a laptop can't change what IT already sees)
            c.execute("INSERT OR IGNORE INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,?)",
                      (name_key(name), got["sha256"], now_utc(), device.get("id")))
        saved += 1
    if saved:
        from . import live
        live.LIVE.event_recorded()          # the panel shows the icons at once
        try:
            store.better_icons(db)          # an IO Store app with a website's or a company's logo gets its own icon
        except Exception:  # noqa: BLE001 - the icons are saved; the housekeeping tries again
            import logging
            logging.getLogger("iostore.icons").exception("IO Store icons could not be improved")
    return {"ok": True, "saved": saved, "refused": refused}


def set_by_it(db: Database, name, sha, actor: str) -> dict:
    """IT sets the picture of an app that is not in the IO Store (an icon uploaded first: /api/admin/store/icons). It
    replaces the picture a laptop sent for that name; the laptops' IO Store apps take it within a few hours."""
    key = name_key(name)
    sha = str(sha or "").strip().lower()
    if not key:
        raise store.StoreError("Name the app.")
    if not SHA_RE.match(sha):
        raise store.StoreError("Upload the picture first.")
    with db.tx() as c:
        if c.execute("SELECT 1 FROM store_icons WHERE sha256=?", (sha,)).fetchone() is None:
            raise store.StoreError("This picture was not uploaded. Choose it again.", 404)
        old = c.execute("SELECT sha256, device_id FROM app_icons WHERE nkey=?", (key,)).fetchone()
        c.execute("INSERT INTO app_icons(nkey, sha256, found_utc, device_id) VALUES(?,?,?,NULL) "
                  "ON CONFLICT(nkey) DO UPDATE SET sha256=excluded.sha256, found_utc=excluded.found_utc, device_id=NULL",
                  (key, sha, now_utc()))
    shown = " ".join(str(name).split())[:NAME_MAX]
    audit.record(db, "IT_APP_PICTURE_SET", f"Picture of {shown} set by IT" +
                 (" (it replaces the one a laptop sent)" if old is not None and old["device_id"] is not None else
                  " (it replaces IT's earlier one)" if old is not None else ""),
                 actor=actor, details={"app": shown, "sha256": sha, "before": old["sha256"] if old else None})
    from . import live
    live.LIVE.event_recorded()
    return {"ok": True, "name": shown, "sha256": sha}
