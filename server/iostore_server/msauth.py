"""Sign in to the admin panel with a Microsoft work account (Entra ID, OpenID Connect).

It uses the same app registration as the Intune connection (Settings, Microsoft 365).
The app registration needs one more thing: a Web redirect URI,
    <panel address>/auth/microsoft/callback
(while building on a PC: http://localhost:<port>/auth/microsoft/callback).

The flow is the standard authorization code flow with PKCE. The ID token comes straight
from Microsoft's token endpoint over HTTPS, in exchange for the code plus the client
secret, so its claims are checked (tenant, audience, issuer, expiry, the one-time nonce)
without downloading signing keys (OpenID Connect Core 3.1.3.7, point 6).
Multi-factor authentication and Conditional Access are applied by Entra ID.

Who may sign in is decided in Entra ID: the app registration has one app role, ACCESS_ROLE, and one
security group is given that role on the app (Enterprise applications, Users and groups, with
"Assignment required" set to Yes). The panel also checks that the role is in the ID token, so a
person outside the group is refused even if "Assignment required" were turned off by mistake.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlsplit

from . import graph, netsafe
from .db import Database

PENDING_SECONDS = 600
ACCESS_ROLE = "IOAdmin.Access"  # the Value of the app role in the app registration
_pending: dict[str, dict] = {}
_lock = threading.Lock()


class SignInError(Exception):
    """code is used on the sign-in page to show a fixed message."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def setting_on(db: Database) -> bool:
    return db.get_setting("ms_signin") == "1"


def enabled(db: Database, cfg) -> bool:
    return setting_on(db) and graph.settings(db, cfg)["configured"]


def redirect_uri(cfg) -> str:
    """Entra ID allows http only for localhost, so a PC build uses localhost instead of 127.0.0.1."""
    base = cfg["base_url"].rstrip("/")
    parts = urlsplit(base)
    if parts.hostname == "127.0.0.1":
        base = f"{parts.scheme}://localhost:{parts.port}" if parts.port else f"{parts.scheme}://localhost"
    return base + "/auth/microsoft/callback"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _clean_pending() -> None:
    cutoff = time.time() - PENDING_SECONDS
    for key in [k for k, v in _pending.items() if v["created"] < cutoff]:
        _pending.pop(key, None)


def start(db: Database, cfg) -> tuple[str, str]:
    """Returns (Microsoft sign-in address, state). The state goes into a short-lived cookie."""
    s = graph.settings(db, cfg)
    if not (setting_on(db) and s["configured"]):
        raise SignInError("ms_off")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    with _lock:
        _clean_pending()
        if len(_pending) > 5000:
            raise SignInError("ms_busy")
        _pending[state] = {"nonce": nonce, "verifier": verifier, "created": time.time()}
    login, _api = graph._bases(db)
    query = urllib.parse.urlencode({
        "client_id": s["client_id"], "response_type": "code", "redirect_uri": redirect_uri(cfg),
        "response_mode": "query", "scope": "openid profile email", "state": state, "nonce": nonce,
        "code_challenge": _b64url(hashlib.sha256(verifier.encode("ascii")).digest()),
        "code_challenge_method": "S256", "prompt": "select_account",
    })
    return f"{login}/{s['tenant_id']}/oauth2/v2.0/authorize?{query}", state


def _claims(id_token: str) -> dict:
    try:
        payload = id_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (IndexError, ValueError):
        raise SignInError("ms_failed", "The ID token from Microsoft could not be read.")
    if not isinstance(data, dict):
        raise SignInError("ms_failed", "The ID token from Microsoft is not valid.")
    return data


def finish(db: Database, cfg, state: str, cookie_state: str, code: str) -> dict:
    """Exchange the code; check the ID token. Returns {"oid", "emails", "name"}."""
    if not state or not cookie_state or not secrets.compare_digest(state, cookie_state):
        raise SignInError("ms_state", "The sign-in did not start in this browser, or took too long.")
    with _lock:
        _clean_pending()
        pending = _pending.pop(state, None)
    if not pending:
        raise SignInError("ms_state", "The sign-in took too long or was already used.")
    if not code or len(code) > 4000:
        raise SignInError("ms_failed", "Microsoft did not send a sign-in code.")
    s = graph.settings(db, cfg)
    if not s["configured"]:
        raise SignInError("ms_off")
    login, _api = graph._bases(db)
    body = urllib.parse.urlencode({
        "client_id": s["client_id"], "client_secret": cfg.secret("graph_client_secret"),
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(cfg),
        "code_verifier": pending["verifier"], "scope": "openid profile email",
    }).encode("ascii")
    req = urllib.request.Request(f"{login}/{s['tenant_id']}/oauth2/v2.0/token", data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with netsafe.urlopen(req, timeout=30, local_ok=login.startswith("http://127.0.0.1:")) as r:
            data = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        try:
            text = json.loads(text).get("error_description") or text
        except ValueError:
            pass
        raise SignInError("ms_failed", graph._aad_message(text))
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise SignInError("ms_failed", f"Microsoft could not be reached: {getattr(exc, 'reason', exc)}")
    token = data.get("id_token")
    if not token:
        raise SignInError("ms_failed", "Microsoft did not send an ID token.")
    c = _claims(token)
    now = time.time()
    tenant = s["tenant_id"].lower()
    if str(c.get("tid", "")).lower() != tenant:
        raise SignInError("ms_tenant", "The Microsoft account is from another organization.")
    if c.get("aud") != s["client_id"]:
        raise SignInError("ms_failed", "The ID token is for another app.")
    if str(c.get("iss", "")).lower() != f"{graph.LOGIN}/{tenant}/v2.0":
        raise SignInError("ms_failed", "The ID token was not issued by your organization's Entra ID.")
    if c.get("nonce") != pending["nonce"]:
        raise SignInError("ms_failed", "The ID token does not belong to this sign-in.")
    try:
        if float(c.get("exp", 0)) < now - 60 or float(c.get("iat", now)) > now + 300:
            raise SignInError("ms_failed", "The ID token has expired.")
    except (TypeError, ValueError):
        raise SignInError("ms_failed", "The ID token has no valid time.")
    oid = str(c.get("oid") or "")
    if not oid:
        raise SignInError("ms_failed", "The ID token has no account ID.")
    emails = [str(c.get(k) or "") for k in ("preferred_username", "email", "upn")]
    emails = [e for e in emails if "@" in e]
    roles = c.get("roles") if isinstance(c.get("roles"), list) else []
    if ACCESS_ROLE not in roles:
        raise SignInError("ms_no_access", f"{emails[0] if emails else oid} is not in the security group "
                                          f"that has the {ACCESS_ROLE} role on the app.")
    return {"oid": oid, "emails": emails, "name": str(c.get("name") or "").strip()[:100]}
