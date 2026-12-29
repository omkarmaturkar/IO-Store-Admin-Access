"""Download sizes of the winget apps in the IO Store (rc.47), shown in the IO Store app like Microsoft Store does.

An app IT uploaded has its file here, so its size is known. winget's catalog has no size: only the installer's
link and its SHA-256. So a laptop measures it: its heartbeat answer may carry "measure" (at most PER_LAPTOP winget
IDs), the agent runs winget show for each (the installer for everyone on a laptop, as the IO Store installs it),
asks the installer's own web server for its size (no download) and sends the sizes to /api/agent/sizes.

An app is measured when it is new in the store, when its size is older than STALE_DAYS (a new version is found
that way too: the answer carries the version winget offers now), and after a failed try ONE_DAY later. Each app is
asked of one laptop at a time; one that does not answer within ASK_AGAIN_HOURS is asked of another laptop. Only
agents of rc.47 or newer are asked (older ones do not know how).

Kept in two settings (no new table): download_sizes {winget id (lower case): {size, version, utc, device, why}}
and download_sizes_asked {winget id: {device_id, utc}}.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta

from .db import ISO, Database, now_utc, parse_utc

log = logging.getLogger("iostore.appsizes")

KEY = "download_sizes"
ASKED = "download_sizes_asked"
STALE_DAYS = 7
ONE_DAY_HOURS = 24
ASK_AGAIN_HOURS = 6
PER_LAPTOP = 5
MAX_SIZE = 64 * 1024 ** 3          # 64 GB: anything larger is a wrong answer
FIRST_AGENT = "5.0.0-rc.47"


def _load(db: Database, key: str) -> dict:
    try:
        got = json.loads(db.get_setting(key) or "{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def sizes(db: Database) -> dict:
    return _load(db, KEY)


def size_of(table: dict, winget_id) -> int | None:
    got = table.get(str(winget_id or "").lower())
    if isinstance(got, dict) and isinstance(got.get("size"), int) and got["size"] > 0:
        return got["size"]
    return None


def _old(utc: str, hours: float) -> bool:
    t = parse_utc(utc or "")
    return t is None or parse_utc(now_utc()) - t > timedelta(hours=hours)


def _agent_new_enough(version: str) -> bool:
    from .views import version_key
    try:
        return version_key(version or "") >= version_key(FIRST_AGENT)
    except Exception:  # noqa: BLE001
        return False


def to_measure(db: Database, device: dict) -> list[str]:
    """The winget IDs this laptop should measure now (empty for most heartbeats)."""
    if not _agent_new_enough(str(device.get("agent_version") or "")):
        return []
    with db.conn() as c:
        ids = [str(r["winget_id"]) for r in c.execute(
            "SELECT DISTINCT winget_id FROM store_apps WHERE active=1 AND source='winget' AND winget_id IS NOT NULL "
            "AND winget_id<>'' ORDER BY winget_id")]
    if not ids:
        return []
    known, asked = sizes(db), _load(db, ASKED)
    want = []
    for wid in ids:
        k = wid.lower()
        have = known.get(k) if isinstance(known.get(k), dict) else None
        if have and not _old(have.get("utc", ""), STALE_DAYS * 24 if have.get("size") else ONE_DAY_HOURS):
            continue
        a = asked.get(k) if isinstance(asked.get(k), dict) else None
        if a and not _old(a.get("utc", ""), ASK_AGAIN_HOURS):
            continue
        want.append(wid)
        if len(want) >= PER_LAPTOP:
            break
    if want:
        stamp = now_utc()
        for wid in want:
            asked[wid.lower()] = {"device_id": device.get("id"), "utc": stamp}
        cutoff = (parse_utc(stamp) - timedelta(days=30)).strftime(ISO)
        asked = {k: v for k, v in asked.items() if isinstance(v, dict) and str(v.get("utc", "")) >= cutoff}
        db.set_setting(ASKED, json.dumps(asked, sort_keys=True), "system (download sizes)")
    return want


def save(db: Database, device: dict, data: dict) -> dict:
    """The sizes a laptop measured: [{winget_id, size (bytes) or null, version, why}]."""
    items = data.get("sizes")
    if not isinstance(items, list):
        return {"ok": True, "saved": 0}
    with db.conn() as c:
        catalog = {str(r["winget_id"]).lower() for r in c.execute(
            "SELECT winget_id FROM store_apps WHERE source='winget' AND winget_id IS NOT NULL")}
    table, asked = sizes(db), _load(db, ASKED)
    stamp, saved = now_utc(), 0
    for it in items[:PER_LAPTOP * 2]:
        if not isinstance(it, dict):
            continue
        k = str(it.get("winget_id") or "").strip().lower()[:200]
        if not k or k not in catalog:
            continue
        size = it.get("size")
        size = size if isinstance(size, int) and not isinstance(size, bool) and 0 < size <= MAX_SIZE else None
        before = table.get(k) if isinstance(table.get(k), dict) else {}
        if size is None and before.get("size") and not _old(before.get("utc", ""), STALE_DAYS * 24 * 4):
            # a failed try (the web server busy for a moment) keeps the size measured before, for a while
            table[k] = {**before, "tried_utc": stamp, "why": str(it.get("why") or "")[:200]}
        else:
            table[k] = {"size": size, "version": str(it.get("version") or "")[:64], "utc": stamp,
                        "device": str(device.get("name") or "")[:64], "why": "" if size else str(it.get("why") or "")[:200]}
        asked.pop(k, None)
        saved += 1
    if saved:
        db.set_setting(KEY, json.dumps(table, sort_keys=True), "system (download sizes)")
        db.set_setting(ASKED, json.dumps(asked, sort_keys=True), "system (download sizes)")
        log.info("%d download size(s) from %s", saved, device.get("name"))
    return {"ok": True, "saved": saved}
