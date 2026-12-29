"""Who can open the admin panel (rc.47): the panel's gate.

The panel (its pages, sign-in, Microsoft sign-in and every /api/admin and /api/auth answer) opens only for computers
on the networks listed here. Laptops' own part (/api/agent/... and /api/health) is never gated: the agent proves
itself with its device key, from any network the VM's firewall lets in.

The list is kept in the setting "panel_networks" (an IT owner changes it in Settings, Security). Without that
setting the standard is used: the private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), so only the
office network and VPN reach the panel, never the internet. The VM itself (127.0.0.1, ::1) is always allowed: the
setup's checks and the helper (sudo iostore ...) run there.

A list is saved only when the address of the person saving it is inside it, so nobody locks themselves out. If it
ever goes wrong anyway: sudo iostore panel-networks --standard (on the VM) puts the standard back.

The address is the computer's own as nginx saw it (X-Real-IP, trusted only from nginx on 127.0.0.1).
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time

from . import audit
from .db import Database

KEY = "panel_networks"
STANDARD = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
ALWAYS = ("127.0.0.0/8", "::1/128")
MAX_NETWORKS = 30
REFRESH_SECONDS = 10        # a change made by the helper in another process is seen within this time
OPEN_PATHS = ("/api/agent/", "/api/health")


class GateError(ValueError):
    pass


def parse(text_or_list) -> list[str]:
    """The networks of a text (one per line, or separated by commas or spaces) or a list, as written by Python
    (10.49.18.7 becomes 10.49.18.7/32). Raises GateError with a plain reason."""
    if isinstance(text_or_list, (list, tuple)):
        items = [str(x) for x in text_or_list]
    else:
        items = str(text_or_list or "").replace(",", " ").split()
    out: list[str] = []
    for item in items:
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise GateError(f"'{item[:60]}' is not a network or an address (for example 10.49.18.0/24 or 172.30.30.1).")
        if net.prefixlen == 0:
            raise GateError("0.0.0.0/0 would let the whole internet reach the panel. List your own networks instead.")
        if str(net) not in out:
            out.append(str(net))
    if len(out) > MAX_NETWORKS:
        raise GateError(f"At most {MAX_NETWORKS} networks.")
    return out


def stored(db: Database) -> list[str] | None:
    """The saved list, or None when IT never saved one (the standard is used)."""
    raw = db.get_setting(KEY)
    if not raw:
        return None
    try:
        got = parse(json.loads(raw))
    except (ValueError, TypeError):
        return None
    return got or None


def networks(db: Database) -> list[str]:
    return stored(db) or list(STANDARD)


def allowed_in(address: str, nets: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(str(address or "").split("%")[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    for n in list(nets) + list(ALWAYS):
        try:
            if ip in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def view(db: Database, address: str) -> dict:
    saved = stored(db)
    nets = saved or list(STANDARD)
    return {"networks": nets, "standard": saved is None, "standard_networks": list(STANDARD),
            "your_address": address, "your_address_allowed": allowed_in(address, nets), "max": MAX_NETWORKS}


def save(db: Database, text_or_list, address: str, by: str) -> dict:
    """Save a new list (empty: back to the standard). Refused when the saver's own address is not inside it."""
    nets = parse(text_or_list)
    check = nets or list(STANDARD)
    if not allowed_in(address, check):
        raise GateError(f"Your own address ({address}) is not in this list: you would lock yourself out of the panel. "
                        "Add your network first.")
    before = networks(db)
    db.set_setting(KEY, json.dumps(nets) if nets else "", by)
    GATE.forget()
    after = nets or list(STANDARD)
    audit.record(db, "SETTINGS_CHANGED",
                 "Who can open the admin panel: " + (", ".join(after) if nets else "the standard (" + ", ".join(STANDARD) + ")"),
                 severity="warn", actor=by, details={"panel_networks": after, "was": before})
    return view(db, address)


def set_standard(db: Database, by: str) -> list[str]:
    """Back to the standard (the helper's panel-networks --standard, run on the VM)."""
    before = networks(db)
    db.set_setting(KEY, "", by)
    GATE.forget()
    audit.record(db, "SETTINGS_CHANGED", "Who can open the admin panel: back to the standard (" + ", ".join(STANDARD) + ")",
                 severity="warn", actor=by, details={"panel_networks": list(STANDARD), "was": before})
    return list(STANDARD)


def is_open_path(path: str) -> bool:
    return any(path == p.rstrip("/") or path.startswith(p) for p in OPEN_PATHS)


class Gate:
    """The list, read again from the database at most every REFRESH_SECONDS (cheap enough for every request)."""

    def __init__(self):
        self._db: Database | None = None
        self._nets: list[str] = list(STANDARD)
        self._read = 0.0
        self._lock = threading.Lock()

    def attach(self, db: Database) -> None:
        with self._lock:
            self._db = db
            self._read = 0.0

    def forget(self) -> None:
        with self._lock:
            self._read = 0.0

    def nets(self) -> list[str]:
        with self._lock:
            db, fresh = self._db, time.monotonic() - self._read < REFRESH_SECONDS
            if fresh or db is None:
                return self._nets
        try:
            got = networks(db)
        except Exception:  # noqa: BLE001 - the database busy for a moment: the last list stays in use
            got = self._nets
        with self._lock:
            self._nets, self._read = got, time.monotonic()
        return got

    def allows(self, address: str) -> bool:
        return allowed_in(address, self.nets())


GATE = Gate()
