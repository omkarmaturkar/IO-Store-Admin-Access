"""Laptops join the server without a code.

A laptop proves that it belongs to the company with its Windows device certificate: every laptop joined to Microsoft
Entra ID has one (issued by MS-Organization-Access, its name is the laptop's Entra device ID, its private key never
leaves the laptop and is often kept in the TPM). The agent, as SYSTEM, signs a one-time challenge from this server
with it:

    1. POST /api/agent/join/challenge                      -> {"nonce"}            (one use, 5 minutes)
    2. the agent signs  "iostore-join|<nonce>|<public key of its own new agent key>"  with the device certificate
    3. POST /api/agent/join  {laptop, public_key, nonce, entra: {cert, sig}}

The server checks that the signature is right, and asks Microsoft Graph (Device.Read.All) for the device with that ID:
it must be enabled, managed by Intune, and Entra ID must know this very certificate (its thumbprint is in the device's
alternativeSecurityIds). Then the laptop joins at once. Nobody can copy that proof: it needs the laptop's own key.

A laptop that can't prove it (not joined to Entra ID, not in Intune, or Device.Read.All not granted yet) waits in
the panel (Devices, Waiting to join) until IT allows or refuses it. Its agent asks again every few minutes, and joins
as soon as IT allows it. Nothing expires and nothing has to be renewed.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import threading
import time
import urllib.parse
from datetime import timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from . import audit, graph
from .agentapi import AgentError, laptop_fields, put_device, registered
from .db import Database, now_utc, parse_utc

CHALLENGE_SECONDS = 300
WAITING_MAX = 300                 # laptops waiting at the same time (more are refused until IT decides)
FORGET_DAYS = 30                  # waiting or refused laptops not heard from for this long leave the list
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ISSUER = "MS-Organization-Access"
DEVICE_FIELDS = "id,deviceId,displayName,accountEnabled,trustType,isManaged,isCompliant,alternativeSecurityIds"
STATUS_TEXT = {"waiting": "Waiting for IT", "allowed": "Allowed", "refused": "Refused", "joined": "Joined"}


class Challenges:
    """One-time challenges, in memory (a server restart only makes the agents ask again)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._open: dict[str, float] = {}

    def issue(self) -> str:
        nonce = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            for k in [k for k, t in self._open.items() if t < now]:
                self._open.pop(k, None)
            if len(self._open) > 5000:
                self._open.clear()
            self._open[nonce] = now + CHALLENGE_SECONDS
        return nonce

    def take(self, nonce: str) -> bool:
        with self._lock:
            until = self._open.pop(str(nonce or ""), None)
        return bool(until and until >= time.monotonic())


CHALLENGES = Challenges()


def signed_text(nonce: str, public_key: str) -> bytes:
    return f"iostore-join|{nonce}|{public_key}".encode("utf-8")


def thumbprint(der: bytes) -> str:
    return hashlib.sha1(der).hexdigest().upper()      # noqa: S324 - the thumbprint Windows and Entra ID use


def alt_ids(device: dict) -> list[str]:
    """The texts in a device's alternativeSecurityIds: "X509:<SHA1-TP-PUBKEY><thumbprint><public key hash>"."""
    out = []
    for a in device.get("alternativeSecurityIds") or []:
        key = a.get("key") if isinstance(a, dict) else None
        if not key:
            continue
        try:
            raw = base64.b64decode(key)
        except (ValueError, TypeError):
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                text = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if text.startswith("X509:"):
                out.append(text)
                break
    return out


def check_proof(entra, nonce: str, public_key: str) -> tuple[str, str, bytes]:
    """The Windows device certificate and its signature: (Entra device ID, thumbprint, certificate). Raises
    ValueError with the reason when it is not a right proof."""
    if not isinstance(entra, dict):
        raise ValueError("no device proof")
    try:
        der = base64.b64decode(str(entra.get("cert") or ""), validate=True)
        sig = base64.b64decode(str(entra.get("sig") or ""), validate=True)
        cert = x509.load_der_x509_certificate(der)
    except (ValueError, TypeError):
        raise ValueError("the device certificate could not be read")
    if len(der) > 16384 or not sig or len(sig) > 1024:
        raise ValueError("the device proof is not right")
    issuer = ",".join(a.value for a in cert.issuer if a.oid == x509.NameOID.COMMON_NAME)
    if ISSUER not in issuer:
        raise ValueError("the certificate is not a Windows device certificate of Microsoft Entra ID")
    names = [a.value for a in cert.subject if a.oid == x509.NameOID.COMMON_NAME]
    device_id = str(names[0]).strip() if names else ""
    if not GUID_RE.match(device_id):
        raise ValueError("the certificate does not name an Entra device")
    data = signed_text(nonce, public_key)
    key = cert.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError("the certificate's key is of an unknown kind")
    except InvalidSignature:
        raise ValueError("the signature does not match the device certificate")
    return device_id.lower(), thumbprint(der), der


def entra_device(db: Database, cfg, device_id: str, thumb: str) -> tuple[bool, str, dict]:
    """Asks Microsoft Graph about the Entra device: (ok, why not, what is known)."""
    if not graph.settings(db, cfg)["configured"]:
        return False, "Microsoft 365 is not connected (Settings, Microsoft 365), so the laptop's proof can't be checked", {}
    try:
        g = graph.client(db, cfg)
        q = urllib.parse.quote(f"deviceId eq '{device_id}'", safe="")
        rows = g.get_all(f"/v1.0/devices?$filter={q}&$select={DEVICE_FIELDS}", "entra_devices", max_pages=1)
    except graph.GraphError as exc:
        return False, f"Microsoft Graph: {exc}", {}
    rows = [r for r in rows if str(r.get("deviceId") or "").lower() == device_id]
    if not rows:
        return False, "Microsoft Entra ID does not know this laptop", {}
    d = rows[0]
    info = {"entra_name": str(d.get("displayName") or "")[:100], "trust": str(d.get("trustType") or "")[:40],
            "managed": bool(d.get("isManaged")), "compliant": d.get("isCompliant")}
    if not any(t[len("X509:<SHA1-TP-PUBKEY>"):].upper().startswith(thumb) or thumb in t.upper()
               for t in alt_ids(d)):
        return False, "the certificate is not the one Microsoft Entra ID has for this laptop", info
    if not d.get("accountEnabled"):
        return False, "the laptop is turned off in Microsoft Entra ID", info
    if not d.get("isManaged"):
        return False, "the laptop is in Microsoft Entra ID but not managed by Intune", info
    return True, "", info


def join(db: Database, cfg, data: dict, address: str) -> tuple[int, dict]:
    """A laptop asks to join: (HTTP status, answer). 200 joined; 202 waiting for IT; 403 refused by IT."""
    f = laptop_fields(data)
    person = str(data.get("person") or "").strip()[:200]
    nonce = str(data.get("nonce") or "")[:100]
    entra = data.get("entra")
    why, info, device_id_entra = "", {}, ""
    if not entra:
        why = str(data.get("no_proof") or "").strip()[:200] or "the laptop has no Windows device certificate " \
            "(not joined to Microsoft Entra ID)"
    elif not CHALLENGES.take(nonce):
        why = "its challenge was too old or used already"
    else:
        try:
            device_id_entra, thumb, _der = check_proof(entra, nonce, f["public_key"])
        except ValueError as exc:
            why = str(exc)
        else:
            ok, why, info = entra_device(db, cfg, device_id_entra, thumb)
            if ok:
                return 200, _join_now(db, f, address, person, device_id_entra, info)
    return _wait(db, f, address, person, device_id_entra, why)


def _join_now(db: Database, f: dict, address: str, person: str, entra_id: str, info: dict) -> dict:
    now = now_utc()
    with db.tx() as c:
        device_id, person_id, how, old_name = put_device(c, f, address, now, recent="same_serial")
        c.execute("UPDATE join_requests SET status='joined', device_id=?, decided_utc=?, decided_by=? "
                  "WHERE public_key=? AND status='waiting'", (device_id, now, "its Windows device proof",
                                                              f["public_key"]))
    return registered(db, f, address, device_id, person_id, how, old_name, f"agent ({address})",
                      {"joined_by": "Windows device proof (Microsoft Entra ID, Intune)", "entra_device_id": entra_id,
                       "person": person, **info})


def _wait(db: Database, f: dict, address: str, person: str, entra_id: str, why: str) -> tuple[int, dict]:
    now = now_utc()
    new = False
    with db.tx() as c:
        dev = c.execute("SELECT id, name FROM devices WHERE public_key=? AND status='active'", (f["public_key"],)).fetchone()
        if dev:                          # it joined already (IT allowed it, or an answer got lost): its registration
            from .agentapi import HEARTBEAT_SECONDS
            c.execute("UPDATE join_requests SET status='joined', device_id=? WHERE public_key=? AND status<>'joined'",
                      (dev["id"], f["public_key"]))
            return 200, {"ok": True, "device_id": int(dev["id"]), "name": dev["name"],
                         "heartbeat_seconds": HEARTBEAT_SECONDS, "server_time_unix": int(time.time())}
        row = c.execute("SELECT * FROM join_requests WHERE public_key=?", (f["public_key"],)).fetchone()
        if row and row["status"] == "refused":
            c.execute("UPDATE join_requests SET seen_utc=?, tries=tries+1 WHERE id=?", (now, row["id"]))
            return 403, {"ok": False, "code": "refused", "error": "IT refused this laptop in the admin panel."}
        if row:
            c.execute("UPDATE join_requests SET name=?, serial=?, model=?, os_version=?, agent_version=?, person=?, "
                      "entra_device_id=?, address=?, why=?, seen_utc=?, tries=tries+1, status='waiting' WHERE id=?",
                      (f["name"], f["serial"], f["model"], f["os_version"], f["agent_version"], person, entra_id,
                       address, why, now, row["id"]))
            req_id = int(row["id"])
        else:
            waiting = c.execute("SELECT COUNT(*) FROM join_requests WHERE status='waiting'").fetchone()[0]
            if waiting >= WAITING_MAX:
                raise AgentError(429, "Too many laptops are waiting for IT. Try again later.", "rate_limited")
            cur = c.execute(
                "INSERT INTO join_requests(name, serial, model, os_version, agent_version, public_key, person, "
                "entra_device_id, address, why, status, created_utc, seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?, "
                "'waiting', ?, ?)",
                (f["name"], f["serial"], f["model"], f["os_version"], f["agent_version"], f["public_key"], person,
                 entra_id, address, why, now, now))
            req_id = int(cur.lastrowid)
            new = True
    if new:
        audit.record(db, "LAPTOP_WAITING", f"{f['name']} waits for IT to allow it to join ({why})", severity="warn",
                     actor=f"agent ({address})", details={"request": req_id, "serial": f["serial"], "person": person,
                                                          "why": why, "address": address})
    return 202, {"ok": False, "waiting": True, "code": "waiting", "request": req_id,
                 "error": "This laptop waits for IT to allow it in the admin panel (Devices, Waiting to join).",
                 "why": why}


def waiting_list(db: Database) -> dict:
    """For the panel: laptops waiting, and the ones IT decided on in the last 30 days."""
    since = (parse_utc(now_utc()) - timedelta(days=FORGET_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db.conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id, name, serial, model, os_version, agent_version, person, entra_device_id, address, why, status, "
            "created_utc, seen_utc, tries, decided_utc, decided_by, device_id FROM join_requests "
            "WHERE status='waiting' OR (status IN ('refused','allowed','joined') AND COALESCE(decided_utc, seen_utc)>=?) "
            "ORDER BY CASE status WHEN 'waiting' THEN 0 ELSE 1 END, seen_utc DESC LIMIT 200", (since,))]
    for r in rows:
        r["status_text"] = STATUS_TEXT.get(r["status"], r["status"])
    return {"rows": rows, "waiting": sum(1 for r in rows if r["status"] == "waiting")}


def waiting_count(db: Database) -> int:
    with db.conn() as c:
        return int(c.execute("SELECT COUNT(*) FROM join_requests WHERE status='waiting'").fetchone()[0])


def decide(db: Database, req_id: int, allow: bool, actor: str) -> dict:
    """IT allows (the laptop joins now) or refuses a waiting laptop. A refused laptop can still be allowed later."""
    now = now_utc()
    with db.tx() as c:
        row = c.execute("SELECT * FROM join_requests WHERE id=?", (int(req_id),)).fetchone()
        if row is None:
            raise AgentError(404, "No such laptop is waiting.", "not_found")
        if row["status"] == "joined":
            raise AgentError(409, "This laptop has joined already.", "joined")
        if not allow:
            if row["status"] == "refused":
                raise AgentError(409, "This laptop is refused already.", "refused")
            c.execute("UPDATE join_requests SET status='refused', decided_utc=?, decided_by=? WHERE id=?",
                      (now, actor, row["id"]))
        else:
            f = {k: row[k] for k in ("name", "serial", "model", "os_version", "agent_version", "public_key")}
            device_id, person_id, how, old_name = put_device(c, f, row["address"], now, recent="allow")
            c.execute("UPDATE join_requests SET status='joined', device_id=?, decided_utc=?, decided_by=? WHERE id=?",
                      (device_id, now, actor, row["id"]))
    if not allow:
        audit.record(db, "LAPTOP_JOIN_REFUSED", f"{row['name']}: IT refused it (it can't join)", severity="warn",
                     actor=actor, details={"request": row["id"], "serial": row["serial"], "person": row["person"]})
        return {"ok": True, "status": "refused"}
    registered(db, f, row["address"], device_id, person_id, how, old_name, actor,
               {"joined_by": f"IT allowed it ({actor})", "why_waited": row["why"], "person": row["person"]})
    return {"ok": True, "status": "joined", "device_id": device_id}


def forget_old(db: Database) -> int:
    """Waiting or refused laptops not heard from for 30 days leave the list (housekeeping)."""
    since = (parse_utc(now_utc()) - timedelta(days=FORGET_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db.tx() as c:
        return c.execute("DELETE FROM join_requests WHERE status IN ('waiting','refused') AND seen_utc<?",
                         (since,)).rowcount
