"""Microsoft Graph (read only): the company's laptops from Intune, people's details from Entra ID.

Needs an app registration in Microsoft Entra ID with these Application permissions
(and "Grant admin consent"):
    DeviceManagementManagedDevices.Read.All   laptops in Intune
    User.Read.All                             department, job title, office
    Device.Read.All                           laptops join by themselves: their Windows device certificate is
                                              checked against Microsoft Entra ID (joining.py)

The Directory (tenant) ID and Application (client) ID are saved as settings;
the client secret is kept in secrets.json (never shown again, never logged).
Every 30 minutes the server reads Intune and Entra ID and updates its lists. A read that fails because the network
cut the connection is tried again 3 times at once and, when it still fails, again 5 minutes later.
"""

from __future__ import annotations

import errno
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import audit, netsafe, security
from .db import Database, now_utc

log = logging.getLogger("iostore.graph")

LOGIN = "https://login.microsoftonline.com"
API = "https://graph.microsoft.com"
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SYNC_MINUTES = 30
RETRY_NET_MINUTES = 5          # after a network failure the next read comes sooner
NET_WAITS = (2, 5)             # seconds between the 3 tries of one request when the network fails
SYNC_LOCK = threading.Lock()   # one read at a time (timer or the Sync now button)
PERMS = {"devices": "DeviceManagementManagedDevices.Read.All", "users": "User.Read.All",
         "entra_devices": "Device.Read.All"}
BAD_SERIALS = {"", "0", "to be filled by o.e.m.", "default string", "system serial number", "none", "n/a"}
USER_FIELDS = "id,displayName,userPrincipalName,department,jobTitle,officeLocation,accountEnabled"


class GraphError(Exception):
    def __init__(self, message: str, network: bool = False):
        super().__init__(message)
        self.network = network    # the network failed (not a setting): tried again sooner


def _unreachable(host: str, exc: BaseException) -> GraphError:
    """A short, plain message for a network failure, with the Windows code for IT."""
    r = getattr(exc, "reason", exc)
    code = getattr(r, "winerror", None) or getattr(r, "errno", None)
    text = str(r)
    hint = ""
    if isinstance(r, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in text:
        words, code = "its security certificate was not trusted", "CERTIFICATE_VERIFY_FAILED"
        hint = "A proxy or firewall that checks HTTPS traffic can cause this."
    elif isinstance(r, ssl.SSLError):
        words, code = "a secure (TLS) connection could not be made", getattr(r, "reason", None) or code
        hint = "A proxy or firewall that checks HTTPS traffic can cause this."
    elif isinstance(r, socket.gaierror) or code in (11001, 11002, 11004):
        words, hint = "its name could not be looked up", "Check the DNS settings of this server."
    elif isinstance(r, TimeoutError) or code in (10060, errno.ETIMEDOUT) or "timed out" in text:
        words = "it did not answer in time"
    elif isinstance(r, (ConnectionResetError, ConnectionAbortedError)) or code in (10053, 10054, errno.ECONNRESET,
                                                                                     errno.ECONNABORTED):
        words, hint = "the network cut the connection", "A firewall or proxy can do this."
    elif isinstance(r, ConnectionRefusedError) or code in (10061, errno.ECONNREFUSED):
        words = "the connection was refused"
    elif code in (10050, 10051, 10065, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
        words, hint = "there is no network route to it", "Check the internet connection of this server."
    else:
        words = (text or type(r).__name__)[:160]
    tech = ""
    if code and not (isinstance(code, int) and code < 0):
        tech = f" (WinError {code})" if getattr(r, "winerror", None) else f" ({code})" if isinstance(code, str) \
            else f" (error {code})"
    return GraphError(f"This server could not reach {host}: {words}{tech}." + (" " + hint if hint else ""),
                      network=True)


def _net_retry(attempt: int, exc: BaseException) -> bool:
    """Wait and say True when one request may be tried again after a network failure."""
    r = getattr(exc, "reason", exc)
    if isinstance(r, ssl.SSLError) or isinstance(r, socket.gaierror) or attempt >= len(NET_WAITS):
        return False      # a certificate or name problem does not go away in a few seconds
    time.sleep(NET_WAITS[attempt])
    return True


# --------------------------------------------------------------------------- settings
def settings(db: Database, cfg) -> dict:
    tenant = db.get_setting("graph_tenant_id") or ""
    client = db.get_setting("graph_client_id") or ""
    secret_set = bool(cfg.secret("graph_client_secret"))
    last = db.get_setting("graph_last_result")
    return {
        "configured": bool(tenant and client and secret_set),
        "tenant_id": tenant, "client_id": client, "secret_set": secret_set,
        "last_sync_utc": db.get_setting("graph_last_sync_utc"),
        "last_result": json.loads(last) if last else None,
        "last_error": db.get_setting("graph_last_error") or None,
        "last_error_utc": db.get_setting("graph_last_error_utc") or None,
        "error_since_utc": (db.get_setting("graph_error_since_utc") or None) if db.get_setting("graph_last_error") else None,
        "next_try_utc": _utc_text(_next_try(db)) if tenant and client and secret_set else None,
        "error_network": bool(db.get_setting("graph_last_error")) and db.get_setting("graph_last_error_net") == "1",
        "sync_minutes": SYNC_MINUTES,
    }


def _ts(db: Database, key: str):
    v = db.get_setting(key)
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ") if v else None
    except ValueError:
        return None


def _utc_text(t) -> str | None:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _next_try(db: Database):
    """When the timer reads Intune next (UTC, naive), or None when it never read and never failed."""
    ok, bad = _ts(db, "graph_last_sync_utc"), _ts(db, "graph_last_error_utc")
    last = max([t for t in (ok, bad) if t], default=None)
    if last is None:
        return None
    failed = bool(db.get_setting("graph_last_error")) and bad is not None and (ok is None or bad >= ok)
    minutes = RETRY_NET_MINUTES if failed and db.get_setting("graph_last_error_net") == "1" else SYNC_MINUTES
    return last + timedelta(minutes=minutes)


def save_settings(db: Database, cfg, tenant_id: str, client_id: str, secret: str | None, actor: str) -> None:
    tenant_id, client_id = tenant_id.strip(), client_id.strip()
    if not GUID_RE.match(tenant_id):
        raise GraphError("The Directory (tenant) ID must look like 12345678-abcd-1234-abcd-1234567890ab.")
    if not GUID_RE.match(client_id):
        raise GraphError("The Application (client) ID must look like 12345678-abcd-1234-abcd-1234567890ab.")
    if secret is not None:
        secret = secret.strip()
        if len(secret) < 20 or GUID_RE.match(secret):
            raise GraphError("This does not look like a client secret Value. Copy the Value column "
                             "(not the Secret ID) right after you make the secret.")
    elif not cfg.secret("graph_client_secret"):
        raise GraphError("Paste the client secret too.")
    db.set_setting("graph_tenant_id", tenant_id, actor)
    db.set_setting("graph_client_id", client_id, actor)
    if secret is not None:
        cfg.set_secret("graph_client_secret", secret)
    audit.record(db, "IT_GRAPH_SETTINGS", "Microsoft Graph connection saved" + (" (new client secret)" if secret else ""),
                 actor=actor, details={"tenant_id": tenant_id, "client_id": client_id,
                                       "secret_changed": secret is not None})


def remove_settings(db: Database, cfg, actor: str) -> None:
    db.set_setting("graph_tenant_id", "", actor)
    db.set_setting("graph_client_id", "", actor)
    cfg.set_secret("graph_client_secret", "")
    turned_off = db.get_setting("ms_signin") == "1"
    db.set_setting("ms_signin", "0", actor)  # Microsoft sign-in uses this connection
    audit.record(db, "IT_GRAPH_SETTINGS", "Microsoft Graph connection removed"
                 + (" (Microsoft sign-in is turned off with it)" if turned_off else ""), severity="warn", actor=actor)


def _bases(db: Database) -> tuple[str, str]:
    """The real Microsoft addresses. Only the demo data may point to a test server on this computer."""
    login, api = LOGIN, API
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if row and row["value"] == "1":
        for name in ("graph_login_base", "graph_api_base"):
            value = db.get_setting(name) or ""
            if value.startswith("http://127.0.0.1:"):
                if name == "graph_login_base":
                    login = value.rstrip("/")
                else:
                    api = value.rstrip("/")
    return login, api


# --------------------------------------------------------------------------- talking to Microsoft
def _aad_message(text: str) -> str:
    codes = {
        "AADSTS7000215": "The client secret is wrong. Make sure you copied the secret Value, not the Secret ID.",
        "AADSTS7000222": "The client secret has expired. Make a new secret in the app registration.",
        "AADSTS700016": "The Application (client) ID was not found in this tenant.",
        "AADSTS90002": "The Directory (tenant) ID was not found.",
        "AADSTS900023": "The Directory (tenant) ID is not valid.",
        "AADSTS700024": "The sign-in was refused because of the time on this server.",
    }
    for code, words in codes.items():
        if code in text:
            return words
    return "Microsoft refused the sign-in: " + text[:200]


class Graph:
    def __init__(self, tenant: str, client_id: str, secret: str, login: str = LOGIN, api: str = API,
                 timeout: int = 30):
        self.tenant, self.client_id, self.secret = tenant, client_id, secret
        self.login, self.api, self.timeout = login, api, timeout
        # a test server on this computer only for demo data (_bases); everything else: internet https (netsafe)
        self.local = login.startswith("http://127.0.0.1:") or api.startswith("http://127.0.0.1:")
        self._token: str | None = None
        self._expires = 0.0

    def open(self, req, timeout: float | None = None):
        """Every call to Microsoft goes through netsafe (rc.47): https on the internet only, redirects checked."""
        return netsafe.urlopen(req, timeout=self.timeout if timeout is None else timeout, local_ok=self.local)

    def token(self) -> str:
        if self._token and time.time() < self._expires - 120:
            return self._token
        body = urllib.parse.urlencode({
            "client_id": self.client_id, "client_secret": self.secret, "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default"}).encode("ascii")
        url = f"{self.login}/{self.tenant}/oauth2/v2.0/token"
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        for attempt in range(len(NET_WAITS) + 1):
            try:
                with self.open(req) as r:
                    data = json.loads(r.read() or b"{}")
                break
            except urllib.error.HTTPError as exc:
                text = exc.read().decode("utf-8", "replace")
                try:
                    text = json.loads(text).get("error_description") or text
                except ValueError:
                    pass
                raise GraphError(_aad_message(text))
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                if not _net_retry(attempt, exc):
                    raise _unreachable("login.microsoftonline.com", exc)
        if not data.get("access_token"):
            raise GraphError("Microsoft did not send an access token.")
        self._token = data["access_token"]
        self._expires = time.time() + int(data.get("expires_in", 3600))
        return self._token

    def _get(self, url: str, what: str) -> dict:
        net = 0
        for attempt in range(4 + len(NET_WAITS)):
            req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token(),
                                                       "Accept": "application/json"})
            try:
                with self.open(req) as r:
                    return json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 503, 504) and attempt - net < 3:
                    wait = int(exc.headers.get("Retry-After", "5") or 5)
                    time.sleep(min(max(wait, 1), 30))
                    continue
                text = exc.read().decode("utf-8", "replace")[:300]
                if exc.code == 403:
                    raise GraphError(f"Permission missing: add {PERMS.get(what, what)} (type Application) to the "
                                     "app registration and click Grant admin consent.")
                if exc.code == 401:
                    raise GraphError("Microsoft Graph did not accept the sign-in. Check admin consent.")
                raise GraphError(f"Microsoft Graph answered {exc.code}: {text}")
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                if not _net_retry(net, exc):
                    raise _unreachable("graph.microsoft.com", exc)
                net += 1
        raise GraphError("Microsoft Graph is busy. It will be tried again later.")

    def get_all(self, path: str, what: str, max_pages: int = 200) -> list[dict]:
        url = self.api + path
        out: list[dict] = []
        for _ in range(max_pages):
            data = self._get(url, what)
            out.extend(x for x in data.get("value", []) if isinstance(x, dict))
            nxt = data.get("@odata.nextLink")
            if not nxt or not nxt.startswith(self.api + "/"):
                break
            url = nxt
        return out


def client(db: Database, cfg) -> Graph:
    s = settings(db, cfg)
    if not s["configured"]:
        raise GraphError("Microsoft Graph is not set up yet (Settings, Intune and Entra ID).")
    login, api = _bases(db)
    return Graph(s["tenant_id"], s["client_id"], cfg.secret("graph_client_secret"), login, api)


def test(db: Database, cfg) -> dict:
    g = client(db, cfg)
    g.token()
    devices = g.get_all("/v1.0/deviceManagement/managedDevices?$top=1", "devices", max_pages=1)
    users = g.get_all(f"/v1.0/users?$top=1&$select={USER_FIELDS}", "users", max_pages=1)
    msg = "Connected. Intune and Entra ID can be read." if devices or users else "Connected, but Intune has no laptops yet."
    try:                                       # laptops joining by themselves need Device.Read.All (joining.py)
        g.get_all("/v1.0/devices?$top=1&$select=id", "entra_devices", max_pages=1)
        joins = True
    except GraphError:
        joins = False
        msg += (" Laptops can't join by themselves yet: add the permission Device.Read.All (type Application) to the "
                "app registration and click Grant admin consent. Until then each new laptop waits for you in "
                "Devices, Waiting to join.")
    return {"ok": True, "message": msg, "joins": joins}


# --------------------------------------------------------------------------- reading Intune and Entra ID
def _iso(value) -> str | None:
    text = str(value or "")
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", text)
    if not m or text.startswith("0001-"):
        return None
    return m.group(1) + "Z"


def _gb(value) -> int | None:
    try:
        return round(int(value) / 1024 ** 3)
    except (TypeError, ValueError):
        return None


def _serial(value) -> str:
    s = str(value or "").strip()
    return "" if s.lower() in BAD_SERIALS else s


def sync(db: Database, cfg, actor: str = "system (Intune sync)") -> dict:
    g = client(db, cfg)
    raw = g.get_all("/v1.0/deviceManagement/managedDevices", "devices")
    laptops = [d for d in raw if str(d.get("operatingSystem") or "").lower().startswith("windows")]
    users = g.get_all(f"/v1.0/users?$top=999&$select={USER_FIELDS}", "users")
    by_upn = {str(u.get("userPrincipalName") or "").lower(): u for u in users if u.get("userPrincipalName")}
    now = now_utc()
    new = matched = 0
    with db.tx() as c:
        agents = [dict(r) for r in c.execute("SELECT id, name, serial FROM devices WHERE status='active'")]
        by_serial = {(a["serial"] or "").upper(): a["id"] for a in agents if _serial(a["serial"])}
        by_name = {a["name"].upper(): a["id"] for a in agents}
        people = {r["upn"]: r["id"] for r in c.execute("SELECT id, upn FROM people")}
        seen_ids = set()
        for d in laptops:
            iid = str(d.get("id") or "")
            name = str(d.get("deviceName") or "").strip()[:63]
            if not iid or not name:
                continue
            seen_ids.add(iid)
            serial = _serial(d.get("serialNumber"))
            upn = str(d.get("userPrincipalName") or "").strip().lower()
            user = by_upn.get(upn)
            person_id = None
            if "@" in upn:
                person_id = people.get(upn)
                if person_id is None:
                    display = (user or {}).get("displayName") or d.get("userDisplayName") or upn.split("@")[0]
                    person_id = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) "
                                              "VALUES(?,?,?,?)", (upn, display, now, now)).lastrowid)
                    people[upn] = person_id
            device_id = by_serial.get(serial.upper()) if serial else None
            device_id = device_id or by_name.get(name.upper())
            matched += 1 if device_id else 0
            values = (str(d.get("azureADDeviceId") or "")[:64], name, serial[:100],
                      str(d.get("manufacturer") or "")[:100], str(d.get("model") or "")[:200],
                      str(d.get("osVersion") or "")[:50], upn[:200], str(d.get("userDisplayName") or "")[:200],
                      str(d.get("complianceState") or "")[:30], str(d.get("managedDeviceOwnerType") or "")[:30],
                      _iso(d.get("enrolledDateTime")), _iso(d.get("lastSyncDateTime")),
                      None if d.get("isEncrypted") is None else int(bool(d.get("isEncrypted"))),
                      _gb(d.get("totalStorageSpaceInBytes")), _gb(d.get("freeStorageSpaceInBytes")),
                      device_id, person_id, now)
            cur = c.execute("UPDATE intune_devices SET entra_device_id=?, name=?, serial=?, manufacturer=?, model=?, "
                            "os_version=?, upn=?, user_name=?, compliance=?, ownership=?, enrolled_utc=?, "
                            "last_sync_utc=?, encrypted=?, storage_total_gb=?, storage_free_gb=?, device_id=?, "
                            "person_id=?, seen_utc=?, gone_utc=NULL WHERE intune_id=?", values + (iid,))
            if cur.rowcount == 0:
                c.execute("INSERT INTO intune_devices(entra_device_id, name, serial, manufacturer, model, os_version, "
                          "upn, user_name, compliance, ownership, enrolled_utc, last_sync_utc, encrypted, "
                          "storage_total_gb, storage_free_gb, device_id, person_id, seen_utc, intune_id) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values + (iid,))
                new += 1
        gone = 0
        for r in c.execute("SELECT id, intune_id FROM intune_devices WHERE gone_utc IS NULL").fetchall():
            if r["intune_id"] not in seen_ids:
                c.execute("UPDATE intune_devices SET gone_utc=? WHERE id=?", (now, r["id"]))
                gone += 1
        # people's details from Entra ID
        updated = 0
        for upn, pid in people.items():
            u = by_upn.get(upn)
            if not u:
                continue
            c.execute("UPDATE people SET display_name=COALESCE(NULLIF(?, ''), display_name), department=?, "
                      "job_title=?, office=?, entra_id=?, account_enabled=?, updated_utc=? WHERE id=?",
                      (str(u.get("displayName") or "")[:200], (u.get("department") or None),
                       (u.get("jobTitle") or None), (u.get("officeLocation") or None), str(u.get("id") or "")[:64],
                       None if u.get("accountEnabled") is None else int(bool(u.get("accountEnabled"))), now, pid))
            updated += 1
        no_agent = sum(1 for d in laptops if d.get("id")) - matched
    # IT accounts linked to Microsoft: a turned-off or deleted Microsoft account loses its open panel sign-ins
    ended = security.end_sessions_of_gone_accounts(db, users)
    for e in ended:
        audit.record(db, "IT_SIGNOUT", f"{e['display_name']} signed out of the admin panel: their Microsoft account "
                     f"was {e['why']} in Entra ID", severity="warn", actor=actor,
                     details={"username": e["username"], "sessions": e["sessions"], "why": e["why"]})
    result = {"laptops": len(laptops), "with_agent": matched, "without_agent": no_agent, "new": new, "gone": gone,
              "people_updated": updated, "users_read": len(users), "it_signins_ended": sum(e["sessions"] for e in ended)}
    first = db.get_setting("graph_last_sync_utc") is None
    db.set_setting("graph_last_sync_utc", now, "system")
    db.set_setting("graph_last_result", json.dumps(result), "system")
    db.set_setting("graph_last_error", "", "system")
    db.set_setting("graph_last_error_net", "", "system")
    db.set_setting("graph_error_since_utc", "", "system")
    if first or new or gone or actor != "system (Intune sync)":
        audit.record(db, "IT_GRAPH_SYNC",
                     f"Intune read: {len(laptops)} Windows laptops ({matched} with the agent, {no_agent} without)"
                     + (f", {new} new" if new and not first else "") + (f", {gone} gone from Intune" if gone else ""),
                     actor=actor, details=result)
    return result


def record_failure(db: Database, cfg, message: str, actor: str, network: bool = False) -> None:
    today = datetime.now().strftime("%Y-%m-%d")
    before = db.get_setting("graph_last_error") or ""
    now = now_utc()
    if not before or not db.get_setting("graph_error_since_utc"):
        # the first failure after a good read (or a failure that was already there before this version)
        db.set_setting("graph_error_since_utc", (db.get_setting("graph_last_error_utc") or now) if before else now, "system")
    db.set_setting("graph_last_error", message[:500], "system")
    db.set_setting("graph_last_error_utc", now, "system")
    db.set_setting("graph_last_error_net", "1" if network else "", "system")
    if actor.startswith("system") and before == message[:500]:
        return   # the same failure again (the timer tries every few minutes): logged and sent to Teams once
    alert = db.get_setting("graph_last_alert_date") != today and actor.startswith("system")
    teams = None
    if alert:
        db.set_setting("graph_last_alert_date", today, "system")
        teams = {"title": "Intune and Entra ID could not be read", "text": message[:300],
                 "facts": [("Server", cfg["base_url"])], "org": cfg["org_name"]}
    audit.record(db, "IT_GRAPH_FAILED", f"Intune and Entra ID could not be read: {message}"[:400],
                 severity="warn", actor=actor, teams=teams)


class GraphScheduler(threading.Thread):
    """Reads Intune and Entra ID every 30 minutes (when set up)."""

    def __init__(self, db: Database, cfg):
        super().__init__(name="graph-sync", daemon=True)
        self.db = db
        self.cfg = cfg
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        self._stop_event.wait(20)
        while not self._stop_event.is_set():
            try:
                if settings(self.db, self.cfg)["configured"] and self.due():
                    with SYNC_LOCK:
                        try:
                            sync(self.db, self.cfg)
                        except GraphError as exc:
                            record_failure(self.db, self.cfg, str(exc), "system (Intune sync)", exc.network)
            except Exception:
                log.exception("Intune sync problem")
            self._stop_event.wait(60)

    def due(self) -> bool:
        nxt = _next_try(self.db)
        return nxt is None or datetime.now(timezone.utc).replace(tzinfo=None) >= nxt
