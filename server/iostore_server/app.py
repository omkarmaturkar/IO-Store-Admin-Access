"""The web server: the IT sign-in, the admin panel API and the panel pages.

Built on Starlette (the web engine under FastAPI) and run by uvicorn.
In production it listens only on 127.0.0.1 and nginx in front of it handles HTTPS.
"""

from __future__ import annotations

import asyncio
import csv
import html
import io
import ipaddress
import json
import logging
import platform
import re
import sqlite3
import threading
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import (VERSION, activity, admintime, adminwatch, agentapi, appsizes, golive, joining, offsite, retention, summary, alertq, alerts, approvals, audit, backup, enroll, graph,
               iconbank, itactivity, knownaccts, live, mailer, msauth, otherapps, otherupdates, panelnet, people, policy, requestrules, sdnotify, security, selfupdate,
               selfapproval, selfcheck, store, updates, views)
from .db import Database

log = logging.getLogger("iostore.app")

WEB_DIR = Path(__file__).resolve().parent / "web"
ASSETS_DIR = WEB_DIR / "assets"
ASSET_REF = re.compile(r'(?P<attr>(?:href|src)=")/assets/(?P<name>[A-Za-z0-9._-]+)"')


def page_html(name: str) -> str:
    """A page with every /assets/ file it uses marked with a fingerprint of that file (?v=...). After an update
    the browser sees new addresses and loads the new files at once, instead of an old copy it kept."""
    import hashlib
    text = (WEB_DIR / name).read_text(encoding="utf-8")

    def mark(m) -> str:
        f = ASSETS_DIR / m.group("name")
        tag = hashlib.sha256(f.read_bytes()).hexdigest()[:12] if f.is_file() else "0"
        return f'{m.group("attr")}/assets/{m.group("name")}?v={tag}"'
    return ASSET_REF.sub(mark, text)
COOKIE = "io_session"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
       "object-src 'none'")


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class BodyTooLarge(Exception):
    pass


# --------------------------------------------------------------------------- ASGI middleware
UPLOAD_PATH = "/api/admin/store/files"   # installer files: an address that takes large bodies
SELF_UPDATE_UPLOAD_PATH = "/api/admin/self-update/upload"   # rc.52: IO Store's own update file, large too
UPLOAD_PATHS = (UPLOAD_PATH, SELF_UPDATE_UPLOAD_PATH)


class SecurityMiddleware:
    """Adds safety headers to every answer, limits request size and checks where POSTs come from."""

    def __init__(self, app, cfg):
        self.app = app
        self.cfg = cfg
        self.max_bytes = int(cfg["max_request_kb"]) * 1024
        self.upload_bytes = int(cfg["max_upload_mb"]) * 1024 * 1024
        origins = {cfg.origin}
        if cfg.origin.startswith("http://127.0.0.1:"):
            origins.add(cfg.origin.replace("127.0.0.1", "localhost"))
        self.allowed_origins = origins

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        method = scope.get("method", "GET")
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}

        # rc.47: the panel opens only from the networks IT allows (panelnet); laptops' part is never gated
        if not panelnet.is_open_path(path):
            address = scope_address(scope, headers, self.cfg)
            if not panelnet.GATE.allows(address):
                if path.startswith("/api/"):
                    await self._reject(send, 403, "The admin panel opens only from Info Origin's office network or VPN.")
                else:
                    await self._reject_page(send)
                return

        limit = self.upload_bytes if path in UPLOAD_PATHS else self.max_bytes
        if method in UNSAFE_METHODS:
            origin = headers.get("origin")
            if origin and origin.lower() not in self.allowed_origins:
                await self._reject(send, 403, "This request came from another website and was refused.")
                return
            length = headers.get("content-length")
            if length and length.isdigit() and int(length) > limit:
                await self._reject(send, 413, "The request is too large.")
                return

        received = 0
        max_bytes = limit

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_bytes:
                    raise BodyTooLarge()
            return message

        https = self.cfg.https

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                h["X-Frame-Options"] = "DENY"
                h["Referrer-Policy"] = "no-referrer"
                h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
                h["Cross-Origin-Opener-Policy"] = "same-origin"
                h["Content-Security-Policy"] = CSP
                if https:
                    h["Strict-Transport-Security"] = "max-age=31536000"
                ctype = h.get("content-type", "")
                if path.startswith("/api/") or ctype.startswith("text/html"):
                    h["Cache-Control"] = "no-store"
                elif path.startswith("/assets/"):
                    # the browser keeps the panel's files but asks each time whether they changed (a tiny
                    # "not changed" answer when they did not), so an update is never hidden by an old copy
                    h["Cache-Control"] = "no-cache"
            await send(message)

        await self.app(scope, limited_receive, send_with_headers)

    @staticmethod
    async def _reject_page(send):
        body = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
                'content="width=device-width,initial-scale=1"><title>IO Store admin panel</title></head>'
                '<body style="font-family:Segoe UI,system-ui,sans-serif;margin:48px;max-width:560px;line-height:1.5">'
                '<h1 style="font-size:22px">The admin panel is not open from this network</h1>'
                '<p>It opens only from Info Origin\'s office network or VPN. Connect to the VPN and try again.</p>'
                '</body></html>').encode("utf-8")
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"text/html; charset=utf-8"),
                                (b"content-length", str(len(body)).encode()),
                                (b"cache-control", b"no-store"),
                                (b"x-content-type-options", b"nosniff"),
                                (b"x-frame-options", b"DENY")]})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    async def _reject(send, status: int, message: str):
        body = json.dumps({"error": message}).encode("utf-8")
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()),
                                (b"cache-control", b"no-store"),
                                (b"x-content-type-options", b"nosniff")]})
        await send({"type": "http.response.body", "body": body})


# --------------------------------------------------------------------------- helpers
def _real_address(host: str, real_ip: str, forwarded: str, cfg) -> str:
    """The computer's address: the connection's, or nginx's X-Real-IP when nginx (on 127.0.0.1) passed it on."""
    if cfg["behind_proxy"] and host in ("127.0.0.1", "::1"):
        real = real_ip or forwarded.split(",")[-1].strip()
        if real:
            try:
                host = str(ipaddress.ip_address(real))
            except ValueError:
                pass
    return host


def client_address(request: Request, cfg) -> str:
    host = request.client.host if request.client else "unknown"
    return _real_address(host, request.headers.get("x-real-ip", ""), request.headers.get("x-forwarded-for", ""), cfg)


def scope_address(scope, headers: dict, cfg) -> str:
    client = scope.get("client")
    host = client[0] if client else "unknown"
    return _real_address(host, headers.get("x-real-ip", ""), headers.get("x-forwarded-for", ""), cfg)


async def read_json(request: Request) -> dict:
    if "application/json" not in request.headers.get("content-type", ""):
        raise ApiError(415, "Send the data as JSON.")
    try:
        body = await request.body()
    except BodyTooLarge:
        raise ApiError(413, "The request is too large.")
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        raise ApiError(400, "The request is not valid JSON.")
    if not isinstance(data, dict):
        raise ApiError(400, "The request must be a JSON object.")
    return data


def text_field(data: dict, name: str, max_len: int = 500) -> str:
    value = data.get(name, "")
    if not isinstance(value, str):
        raise ApiError(400, f"{name} must be text.")
    if len(value) > max_len:
        raise ApiError(400, f"{name} is too long.")
    return value


def real_server(db: Database, cfg) -> bool:
    """The company's own server: not the demo, not a test copy (TEST-COPY.txt). Only the real server looks for the
    Microsoft Store's logos, and only the demo and test copies still take laptop codes (the self-tests)."""
    try:
        if (Path(cfg.data_dir) / "TEST-COPY.txt").exists():
            return False
        with db.conn() as c:
            row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
        return not (row and row["value"] == "1")
    except Exception:  # noqa: BLE001
        return False


store_logos_here = real_server


class Housekeeping(threading.Thread):
    """Every minute: jobs for laptops that waited too long. Every 10 minutes: ended sign-ins, old report IDs."""

    def __init__(self, db: Database, cfg):
        super().__init__(name="housekeeping", daemon=True)
        self.db, self.cfg = db, cfg
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def _store_logos(self):
        try:
            store.store_logos(self.db)
        except Exception:  # noqa: BLE001 - asked again in 10 minutes
            log.exception("The Microsoft Store's logos were not looked for now")

    def run(self):
        rounds = 0
        while not self._stop_event.wait(60):
            rounds += 1
            try:
                approvals.expire_jobs(self.db)
                approvals.expire_waiting(self.db)
                adminwatch.check(self.db, self.cfg)  # silent laptops, end not confirmed, what admin time left
                if rounds == 1:
                    store.repair_icon_marks(self.db)     # rc.34: pictures from before rc.30 get the app's own icon
                    store.fill_product_names(self.db, self.cfg)
                    store.recheck_auto_detect(self.db)   # names found under older, wider rules are checked again
                if rounds % 10 == 1:
                    store.auto_detect(self.db)       # new laptops report new apps: find names still missing
                    store.better_icons(self.db)      # a website's or company's logo -> the app's own icon (rc.30)
                    # the Microsoft Store's logo for apps no laptop has yet (rc.34; internet, in its own thread)
                    if store_logos_here(self.db, self.cfg):
                        threading.Thread(target=self._store_logos, name="store-logos", daemon=True).start()
                if rounds % 10 == 5:
                    views.check_not_reporting(self.db)  # rc.51: IO Store silent while Intune sees the laptop
                    alertq.close_quiet(self.db)         # rc.51: one-moment alerts quiet for 7 days close
                if rounds % 10 == 0:
                    security.remove_old_sessions(self.db, self.cfg)
                    agentapi.clean_old_ids(self.db)
                    store.check_licences(self.db)       # more laptops than licences: a red alert
                    joining.forget_old(self.db)         # laptops waiting or refused, not heard from for 30 days
                if summary.due(self.db):                # Monday morning: the weekly summary email
                    summary.send(self.db, self.cfg, golive=golive_view(self.db, self.cfg),
                                 offsite=offsite.view(self.db, self.cfg))
                if rounds == 3:                         # after a recovery: installer files back from SharePoint
                    offsite.fetch_missing_installers(self.db, self.cfg)
            except Exception:
                log.exception("Housekeeping problem")


def golive_view(db: Database, cfg) -> dict:
    """The go-live checks with the facts other modules give (Settings, Security; the weekly summary)."""
    lap = views.devices_list(db, "all", limit=1)["counts"]
    return golive.checks(db, cfg, {"offsite": offsite.view(db, cfg), "log_keep_months": retention.months(db),
                                   "summary_on": bool(mailer.get(db).get("summary") and mailer.get(db).get("on")),
                                   "laptops": lap})


def _named(worker, name: str):
    worker.name = name
    return worker


# --------------------------------------------------------------------------- the app
def create_app(cfg, db: Database | None = None, start_workers: bool = True) -> Starlette:
    db = db or Database(cfg)
    alerts.set_base_url(cfg["base_url"])             # rc.51: Teams messages open the exact page
    limiter = security.AddressLimiter()
    register_limiter = security.AddressLimiter(limit=10, window=600)
    join_limiter = security.AddressLimiter(limit=120, window=600)   # every challenge and join counts
    agent_auth = agentapi.AgentAuth(db)
    workers: list = []
    state = {"demo": None}
    STARTED_UTC = audit.now_utc()  # noqa: N806 - set once, when the server starts

    def is_demo() -> bool:
        if state["demo"] is None:
            try:
                with db.conn() as c:
                    row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
                state["demo"] = bool(row and row["value"] == "1")
            except Exception:
                state["demo"] = False
        return state["demo"]

    async def session_or_none(request: Request, touch: bool = True) -> dict | None:
        return await run_in_threadpool(security.session_for, db, cfg, request.cookies.get(COOKIE), touch)

    async def need(request: Request, roles: tuple | None = None, csrf: bool = False, touch: bool = True) -> dict:
        # the panel's automatic refresh sends X-IO-Background: 1, so it does not count as activity
        if request.headers.get("x-io-background") == "1":
            touch = False
        s = await session_or_none(request, touch)
        if not s:
            raise ApiError(401, "Please sign in.")
        if roles and s["role"] not in roles:
            raise ApiError(403, "Your IT role cannot do this.")
        if csrf and not security.csrf_ok(s, request.headers.get("x-csrf-token")):
            raise ApiError(403, "This page is out of date. Refresh it and try again.")
        return s

    def actor_of(s: dict) -> str:
        return f"{s['display_name']} ({s['username']})"

    # ---------------------------------------------------------------- pages
    pages = {name: page_html(name) for name in ("panel.html", "signin.html")}

    async def page_home(request: Request):
        if not await session_or_none(request):
            return RedirectResponse("/signin", status_code=303)
        return HTMLResponse(pages["panel.html"])

    async def page_signin(request: Request):
        if await session_or_none(request):
            return RedirectResponse("/", status_code=303)
        return HTMLResponse(pages["signin.html"])

    async def favicon(request: Request):
        return FileResponse(ASSETS_DIR / "favicon-32.png", media_type="image/png")

    # ---------------------------------------------------------------- API: health
    async def api_health(request: Request):
        return JSONResponse({"ok": True, "product": "IO Store + Admin Access", "version": VERSION,
                             "time_utc": audit.now_utc()})

    # ---------------------------------------------------------------- API: sign-in
    async def api_login(request: Request):
        data = await read_json(request)
        username = text_field(data, "username", 64)
        password = text_field(data, "password", 256)
        address = client_address(request, cfg)
        ua = request.headers.get("user-agent", "")
        try:
            result = await run_in_threadpool(security.sign_in, db, cfg, limiter, username, password, address, ua)
        except security.AuthError as exc:
            # the page gets one text for every refusal (security.SIGNIN_FAILED); the log keeps the real reason
            sev = "warn" if exc.code in ("now_locked", "locked") or exc.status == 429 else "info"
            kind = "IT_LOCKED" if exc.code == "now_locked" else "IT_SIGNIN_FAILED"
            await run_in_threadpool(
                audit.record, db, kind, f"Sign-in refused for '{username[:64]}': {exc.reason}",
                severity=sev, actor=f"sign-in page ({address})", details={"address": address, "username": username[:64]})
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        await run_in_threadpool(
            audit.record, db, "IT_SIGNIN", f"{result.user['display_name']} signed in to the admin panel",
            actor=f"{result.user['display_name']} ({result.user['username']})",
            details={"address": address, "role": result.user["role"]})
        await run_in_threadpool(golive.password_signin_alert, db, cfg, result.user, address)
        resp = JSONResponse({"user": result.user, "csrf": result.csrf,
                             "idle_minutes": cfg["session_idle_minutes"]})
        resp.set_cookie(COOKIE, result.token, httponly=True, samesite="strict", secure=cfg.https, path="/")
        return resp

    async def api_logout(request: Request):
        s = await need(request, csrf=True)
        await run_in_threadpool(security.end_session, db, request.cookies.get(COOKIE))
        await run_in_threadpool(audit.record, db, "IT_SIGNOUT", f"{s['display_name']} signed out",
                                actor=actor_of(s))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict", secure=cfg.https)
        return resp

    async def api_me(request: Request):
        # ?touch=0 is used by the page's background check, so it does not count as activity
        s = await need(request, touch=request.query_params.get("touch") != "0")
        user = {k: v for k, v in s.items() if k not in ("csrf",)}
        # rc.51: what still leaves the panel or the data unsafe (IT owners see it on every page until it is done)
        todo = (await run_in_threadpool(lambda: golive.urgent(db, cfg, offsite.view(db, cfg)))
                if s.get("role") == "owner" and not is_demo() else [])
        return JSONResponse({"user": user, "csrf": s["csrf"], "idle_minutes": cfg["session_idle_minutes"],
                             "version": VERSION, "org_name": cfg["org_name"], "demo": is_demo(),
                             "self_approval_until": await run_in_threadpool(selfapproval.until, db),
                             "safety_todo": todo})

    async def api_password(request: Request):
        s = await need(request, csrf=True)
        data = await read_json(request)
        current = text_field(data, "current", 256)
        new = text_field(data, "new", 256)
        try:
            await run_in_threadpool(security.change_password, db, s["id"], current, new)
        except security.AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        await run_in_threadpool(security.end_other_sessions, db, s["id"], request.cookies.get(COOKIE))
        await run_in_threadpool(audit.record, db, "IT_PASSWORD_CHANGED",
                                f"{s['display_name']} changed their password", actor=actor_of(s))
        return JSONResponse({"ok": True, "message": "Password changed. Other sign-ins of this account were ended."})

    async def api_auth_options(request: Request):
        return JSONResponse({"microsoft": await run_in_threadpool(msauth.enabled, db, cfg),
                             "org_name": cfg["org_name"]})

    async def api_profile(request: Request):
        s = await need(request, csrf=True)
        data = await read_json(request)
        try:
            user = await run_in_threadpool(
                security.update_profile, db, s["id"], text_field(data, "display_name", 100),
                text_field(data, "username", 64), text_field(data, "email", 200),
                text_field(data, "current_password", 256))
        except security.AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        changes = [k for k, old in (("name", s["display_name"]), ("username", s["username"]), ("work email", s["email"]))
                   if {"name": user["display_name"], "username": user["username"],
                       "work email": user["email"]}[k] != old]
        if changes:
            await run_in_threadpool(audit.record, db, "IT_USER_CHANGED",
                                    f"{user['display_name']} changed their own " + ", ".join(changes),
                                    actor=actor_of(s), details={"was": {"name": s["display_name"],
                                                                        "username": s["username"],
                                                                        "email": s["email"]},
                                                                "now": {"name": user["display_name"],
                                                                        "username": user["username"],
                                                                        "email": user["email"]}})
        return JSONResponse({"ok": True, "user": user})

    async def api_sessions(request: Request):
        s = await need(request)
        return JSONResponse({"sessions": await run_in_threadpool(security.list_sessions, db, s["id"],
                                                                 request.cookies.get(COOKIE))})

    async def api_sessions_end_one(request: Request):
        """rc.47: sign out one of your own sign-ins (another browser or computer), from My account."""
        s = await need(request, csrf=True)
        data = await read_json(request)
        ref = text_field(data, "ref", 32)
        if ref and request.cookies.get(COOKIE) and \
                security.session_ref(security.token_hash(request.cookies.get(COOKIE))) == ref.strip().lower():
            raise ApiError(400, "This is the sign-in you are using now: use Sign out at the top instead.")
        ended = await run_in_threadpool(security.end_session_by_ref, db, ref, s["id"])
        if not ended:
            raise ApiError(404, "This sign-in has already ended.")
        await run_in_threadpool(audit.record, db, "IT_SIGNOUT",
                                f"{s['display_name']} signed out their sign-in on {ended['browser']}"
                                + (f" ({ended['address']})" if ended["address"] else ""),
                                actor=actor_of(s), details={"address": ended["address"], "browser": ended["browser"]})
        return JSONResponse({"ok": True})

    async def api_sessions_end_others(request: Request):
        s = await need(request, csrf=True)
        await run_in_threadpool(security.end_other_sessions, db, s["id"], request.cookies.get(COOKIE))
        await run_in_threadpool(audit.record, db, "IT_SIGNOUT", f"{s['display_name']} signed out everywhere else",
                                actor=actor_of(s))
        return JSONResponse({"ok": True})

    # ---------------------------------------------------------------- Microsoft sign-in
    def hop(url: str, text: str, cookie: tuple | None = None) -> HTMLResponse:
        """A small page that moves on by itself. A same-site step after the cross-site return from
        Microsoft, so the browser sends the SameSite=Strict session cookie on the next page."""
        safe = html.escape(url, quote=True)
        resp = HTMLResponse(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="refresh" content="0;url={safe}"><title>{html.escape(text)}</title></head>'
            f'<body><p>{html.escape(text)} <a href="{safe}">Continue</a></p></body></html>')
        resp.delete_cookie("io_oidc", path="/auth/microsoft", httponly=True, samesite="lax", secure=cfg.https)
        if cookie:
            resp.set_cookie(COOKIE, cookie[0], httponly=True, samesite="strict", secure=cfg.https, path="/")
        return resp

    async def auth_ms_start(request: Request):
        address = client_address(request, cfg)
        if limiter.blocked(address):
            return hop("/signin?error=rate_limited", "Too many failed sign-ins")
        target = urlsplit(msauth.redirect_uri(cfg))
        if request.url.hostname != target.hostname and request.url.hostname in ("127.0.0.1", "localhost"):
            # the sign-in must start on the same name Microsoft sends the browser back to
            return RedirectResponse(f"{target.scheme}://{target.netloc}/auth/microsoft/start", status_code=303)
        try:
            url, state = await run_in_threadpool(msauth.start, db, cfg)
        except msauth.SignInError as exc:
            return hop(f"/signin?error={exc.code}", "Microsoft sign-in is not available")
        resp = RedirectResponse(url, status_code=303)
        resp.set_cookie("io_oidc", state, max_age=msauth.PENDING_SECONDS, httponly=True, samesite="lax",
                        secure=cfg.https, path="/auth/microsoft")
        return resp

    async def auth_ms_callback(request: Request):
        address = client_address(request, cfg)
        q = request.query_params
        if limiter.blocked(address):
            return hop("/signin?error=rate_limited", "Too many failed sign-ins")
        if q.get("error"):
            reason = (q.get("error_description") or q.get("error") or "")[:300]
            await run_in_threadpool(audit.record, db, "IT_SIGNIN_FAILED",
                                    f"Microsoft sign-in stopped at Microsoft: {reason}"[:400],
                                    actor=f"sign-in page ({address})", details={"address": address})
            return hop("/signin?error=ms_refused", "The Microsoft sign-in was stopped")
        try:
            claims = await run_in_threadpool(msauth.finish, db, cfg, q.get("state", ""),
                                             request.cookies.get("io_oidc", ""), q.get("code", ""))
            result = await run_in_threadpool(security.sign_in_microsoft, db, cfg, claims["oid"], claims["emails"],
                                             claims["name"], address, request.headers.get("user-agent", ""))
        except (msauth.SignInError, security.AuthError) as exc:
            limiter.failed(address)
            code = getattr(exc, "code", "") or "ms_failed"
            detail = getattr(exc, "detail", "") or str(exc)
            await run_in_threadpool(audit.record, db, "IT_SIGNIN_FAILED",
                                    f"Microsoft sign-in refused: {detail}"[:400], severity="info",
                                    actor=f"sign-in page ({address})", details={"address": address, "code": code})
            return hop(f"/signin?error={code}", "The Microsoft sign-in did not work")
        except Exception:  # noqa: BLE001 - the person gets the sign-in page with a message, the details go to the log
            log.exception("Microsoft sign-in failed on the server")
            await run_in_threadpool(audit.record, db, "IT_SIGNIN_FAILED",
                                    "Microsoft sign-in failed on the server (details in the server log)",
                                    severity="warn", actor=f"sign-in page ({address})", details={"address": address})
            return hop("/signin?error=ms_failed", "The Microsoft sign-in did not work")
        limiter.clear(address)
        if result.created:
            await run_in_threadpool(
                audit.record, db, "IT_USER_CREATED",
                f"IT account {result.user['username']} created at the first Microsoft sign-in of "
                f"{result.user['display_name']} ({result.user['email']}), as IT viewer",
                actor=f"Microsoft sign-in ({address})", details={"username": result.user["username"],
                                                                 "email": result.user["email"], "role": "viewer"})
        elif result.changes:
            parts = (["linked to the Microsoft account"] if result.changes.get("linked") else []) + [
                f"{k.replace('_', ' ')} from Entra ID: {v[0] or '-'} -> {v[1] or '-'}"
                for k, v in result.changes.items() if k != "linked"]
            await run_in_threadpool(
                audit.record, db, "IT_USER_CHANGED", f"IT account {result.user['username']}: " + "; ".join(parts),
                actor=f"Microsoft sign-in ({address})", details=result.changes)
        await run_in_threadpool(
            audit.record, db, "IT_SIGNIN", f"{result.user['display_name']} signed in to the admin panel with Microsoft",
            actor=f"{result.user['display_name']} ({result.user['username']})",
            details={"address": address, "role": result.user["role"], "method": "microsoft"})
        return hop("/", "Signed in", cookie=(result.token,))

    # ---------------------------------------------------------------- API: IO Store, requests, admin time
    async def in_thread(fn, *args):
        """Run a store or approvals function; its errors become answers with a message."""
        try:
            return await run_in_threadpool(fn, *args)
        except store.StoreError as exc:
            raise ApiError(exc.status, exc.message)
        except approvals.RequestError as exc:
            raise ApiError(exc.status, exc.message)
        except alertq.AlertError as exc:
            raise ApiError(exc.status, str(exc))
        except otherapps.OtherAppsError as exc:
            raise ApiError(exc.status, exc.message)
        except updates.UpdatesError as exc:
            raise ApiError(exc.status, exc.message)
        except otherupdates.OtherUpdatesError as exc:
            raise ApiError(exc.status, exc.message)

    def store_with_updates() -> list[dict]:
        apps = store.list_apps(db, with_tests=True)
        found = updates.summary(db)
        for a in apps:
            a["update_found"] = found.get(a["id"])     # the newest version the laptops found (updates.py)
        return apps

    async def api_store(request: Request):
        await need(request)
        return JSONResponse({"apps": await run_in_threadpool(store_with_updates),
                             "categories": store.CATEGORIES, "max_upload_mb": cfg["max_upload_mb"],
                             "testers": await run_in_threadpool(store.testers, db),
                             "update_wait_days": (await run_in_threadpool(updates.get, db))["wait_days"],
                             # the apps that are not in the IO Store with a newer version on some laptop
                             "others": await run_in_threadpool(otherupdates.summary, db)})

    async def api_store_release(request: Request):
        """Give a new version of an app to every laptop now (sooner than the wait, or after it was stopped)."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(updates.release, db, request.path_params["aid"], data.get("version"),
                                            actor_of(s)))

    async def api_set_updates(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            old, new = await run_in_threadpool(updates.save, db, data, s["username"])
        except updates.UpdatesError as exc:
            raise ApiError(exc.status, exc.message)
        if old != new:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Update rules changed: "
                                    + updates.describe(new), actor=actor_of(s), details={"was": old, "now": new})
        return JSONResponse({"ok": True, "rules": new})

    # ---------------------------------------------------------------- API: updates of apps not in the IO Store
    async def api_other_updates(request: Request):
        await need(request)
        return JSONResponse(await run_in_threadpool(otherupdates.summary, db))

    async def api_other_updates_rule(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        old, new = await in_thread(otherupdates.save_rule, db, data.get("rule"), actor_of(s))
        return JSONResponse({"ok": True, "rules": new})

    async def api_other_updates_hold(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        return JSONResponse({"ok": True, "rules": await in_thread(otherupdates.set_hold, db, data.get("winget_id"),
                                                                  data.get("hold"), actor_of(s))})

    async def api_other_updates_everywhere(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(otherupdates.update_everywhere, db, data.get("winget_id"), actor_of(s)))

    async def api_other_updates_release(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(otherupdates.release, db, data.get("winget_id"), data.get("version"),
                                            actor_of(s)))

    async def api_device_other_updates(request: Request):
        """IT updates apps that are not in the IO Store on this laptop: the ones named, or all."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        ids = "all" if data.get("all") is True else data.get("winget_ids")
        return JSONResponse(await in_thread(otherupdates.update_by_it, db, request.path_params["did"], ids,
                                            actor_of(s)))

    async def api_updates_check_now(request: Request):
        """Every laptop checks for newer versions of its IO Store apps at its next heartbeat."""
        s = await need(request, roles=("owner",), csrf=True)
        return JSONResponse({"ok": True, "rules": await run_in_threadpool(updates.check_now, db, actor_of(s))})

    async def api_store_stage(request: Request):
        """Publish an app (everyone sees it) or take it back to testing (only test laptops see it)."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        stage = data.get("stage")
        untested_ok = data.get("untested_ok", False)
        if not isinstance(untested_ok, bool):
            raise ApiError(400, "untested_ok must be true or false.")
        return JSONResponse({"ok": True, "app": await in_thread(store.set_stage, db, request.path_params["aid"], stage,
                                                                actor_of(s), untested_ok)})

    async def api_device_tester(request: Request):
        """Mark a laptop as a test laptop for new IO Store apps (IT's own laptops)."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        if not isinstance(data.get("on"), bool):
            raise ApiError(400, "on must be true or false.")
        return JSONResponse(await in_thread(store.set_tester, db, request.path_params["did"], data["on"], actor_of(s)))

    async def api_store_create(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        app = await in_thread(store.create_app, db, data, actor_of(s))
        if await in_thread(store_logos_here, db, cfg):
            store.store_logos_later(db, app["id"])     # the Microsoft Store's logo, in the background
        return JSONResponse({"ok": True, "app": app})

    async def api_store_change(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        app = await in_thread(store.update_app, db, request.path_params["aid"], data, actor_of(s))
        if await in_thread(store_logos_here, db, cfg):
            store.store_logos_later(db, app["id"])     # the Microsoft Store's logo, in the background
        return JSONResponse({"ok": True, "app": app})

    async def api_store_upload(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        try:
            up = store.Upload(cfg, urllib.parse.unquote(request.headers.get("x-file-name", "")))
        except store.StoreError as exc:
            raise ApiError(exc.status, exc.message)
        try:
            async for chunk in request.stream():
                if chunk:
                    up.write(chunk)
            result = await run_in_threadpool(up.finish, db, actor_of(s))
        except store.StoreError as exc:
            up.abort()
            raise ApiError(exc.status, exc.message)
        except BodyTooLarge:
            up.abort()
            raise ApiError(413, f"The file is larger than {cfg['max_upload_mb']} MB.")
        except BaseException:
            up.abort()
            raise
        return JSONResponse({"ok": True, **result})

    async def api_store_icon_upload(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        try:
            data = await request.body()
        except BodyTooLarge:
            raise ApiError(413, "The icon is too large.")
        return JSONResponse({"ok": True, **await in_thread(store.save_icon, db, data, actor_of(s))})

    async def api_app_picture(request: Request):
        """IT sets the picture of an app that is not in the IO Store (the panel shows its first letter until then)."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(iconbank.set_by_it, db, data.get("name"), data.get("sha256"), actor_of(s)))

    async def page_store_icon(request: Request):
        """An app icon, for the panel (signed-in IT only). Icons never change, so the browser may keep them."""
        if not await session_or_none(request, touch=False):
            return JSONResponse({"error": "Please sign in."}, status_code=401)
        icon = await run_in_threadpool(store.get_icon, db, request.path_params["sha"])
        if icon is None:
            return JSONResponse({"error": "No such icon."}, status_code=404)
        return Response(icon[1], media_type=icon[0], headers={"Cache-Control": "private, max-age=604800, immutable"})

    async def api_agent_icon(request: Request):
        """An app icon, for the IO Store app on a laptop (only icons of apps in the store)."""
        address = client_address(request, cfg)
        try:
            body = await agent_body(request)
            await run_in_threadpool(agent_auth.verify, request.method, request.url.path, request.headers, body, address)
            data = agent_json(body)
        except agentapi.AgentError as exc:
            return agent_error(exc)
        icon = await run_in_threadpool(store.get_icon, db, str(data.get("sha256") or "").lower(), True)
        if icon is None:
            return JSONResponse({"error": "No such icon in the store.", "code": "no_icon"}, status_code=404)
        return Response(icon[1], media_type=icon[0])

    REQUEST_LISTS = ("waiting", "open", "recent", "")

    async def api_requests(request: Request):
        await need(request)
        q = request.query_params
        status = q.get("status", "waiting")
        if status not in REQUEST_LISTS:
            raise ApiError(400, "status must be waiting, open or recent.")
        ids = {}
        for name in ("person", "device"):
            if q.get(name):
                if not q[name].isdigit():
                    raise ApiError(400, f"{name} must be a number.")
                ids[name] = int(q[name])
        rows = await run_in_threadpool(lambda: approvals.list_requests(
            db, status, person_id=ids.get("person"), device_id=ids.get("device"), limit=200))
        rules = await run_in_threadpool(admintime.get, db)
        return JSONResponse({"rows": rows, "minutes_choices": admintime.give_choices(rules), "rules": rules})

    async def api_request_approve(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        minutes = data.get("minutes")
        if minutes is not None and not isinstance(minutes, int):
            raise ApiError(400, "minutes must be a number.")
        note = text_field(data, "note", 300)
        return JSONResponse({"ok": True, "request": await in_thread(approvals.approve, db, request.path_params["rid"],
                                                                    actor_of(s), minutes, note, s.get("email") or "")})

    async def api_request_deny(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        note = text_field(data, "note", 300)
        return JSONResponse({"ok": True, "request": await in_thread(approvals.deny, db, request.path_params["rid"],
                                                                    actor_of(s), note)})

    async def api_admin_time(request: Request):
        await need(request)
        rules = await run_in_threadpool(admintime.get, db)
        return JSONResponse({"rows": await run_in_threadpool(approvals.running_sessions, db),
                             "left_choices": admintime.left_choices(rules), "rules": rules})

    async def api_admin_time_change(request: Request):
        """IT sets the time left on running admin time (more, or less)."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(approvals.change_time, db, request.path_params["sid"], actor_of(s),
                                            data.get("minutes_left")))

    async def api_admin_time_targets(request: Request):
        """Laptops with someone signed in, for Give admin time. Each says whether the person is you (nobody gives
        admin time to themselves, unless an IT owner allows it for testing: self_until)."""
        s = await need(request, roles=("owner",))
        rules = await run_in_threadpool(admintime.get, db)
        rows = await run_in_threadpool(approvals.give_targets, db)
        me = (s.get("email") or "").strip().lower()
        for r in rows:
            r["self"] = bool(me) and str(r["person"].get("upn") or "").strip().lower() == me
        from . import selfapproval
        return JSONResponse({"rows": rows, "choices": admintime.give_choices(rules), "max": rules["max"],
                             "self_until": await run_in_threadpool(selfapproval.until, db)})

    async def api_admin_time_give(request: Request):
        """An IT owner gives admin time to the person signed in on a laptop, without a request."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        did = data.get("device_id")
        if not isinstance(did, int) or isinstance(did, bool):
            raise ApiError(400, "Choose the laptop.")
        note = text_field(data, "note", 400)
        return JSONResponse(await in_thread(approvals.give, db, did, actor_of(s), data.get("minutes"), note,
                                            s.get("email") or "", cfg["org_name"]))

    async def api_admin_time_end_all(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        return JSONResponse(await in_thread(approvals.end_all, db, actor_of(s), cfg["org_name"]))

    async def api_set_request_rules(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            old, new = await run_in_threadpool(requestrules.save, db, data, s["username"])
        except requestrules.RulesError as exc:
            raise ApiError(400, exc.message)
        if old != new:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Request rules changed: "
                                    + requestrules.describe(new), actor=actor_of(s), details={"was": old, "now": new})
            live.LIVE.store_changed()      # every laptop hears it now (it comes with the next heartbeat)
        return JSONResponse({"ok": True, "rules": new})

    async def api_set_self_approval(request: Request):
        """Testing only: IT may approve their own requests for 1 to 30 days (0 turns it off). IT owners."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            was, now = await run_in_threadpool(selfapproval.save, db, data.get("days"), s["username"])
        except selfapproval.SelfApprovalError as exc:
            raise ApiError(400, exc.message)
        if was != now:
            await run_in_threadpool(
                audit.record, db, "SELF_APPROVAL_TESTING",
                (f"IT may approve their own requests (testing) until {now}" if now
                 else "IT may no longer approve their own requests (testing ended)"),
                severity="warn" if now else "info", actor=actor_of(s), details={"was": was, "now": now})
        return JSONResponse({"ok": True, "until": now})

    async def api_set_admin_rules(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            old, new = await run_in_threadpool(admintime.save, db, data, s["username"])
        except admintime.RulesError as exc:
            raise ApiError(400, exc.message)
        if old != new:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Admin time rules changed: "
                                    + admintime.describe(new), actor=actor_of(s), details={"was": old, "now": new})
            live.LIVE.store_changed()      # every laptop hears it now (the lengths come with the next heartbeat)
        return JSONResponse({"ok": True, "rules": new})

    async def api_admin_time_end(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        return JSONResponse(await in_thread(approvals.end_now, db, request.path_params["sid"], actor_of(s)))

    async def api_device_check(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        return JSONResponse(await in_thread(approvals.check_device, db, request.path_params["did"], actor_of(s)))

    async def api_device_uninstall_other(request: Request):
        """IT uninstalls an app that is not from the IO Store (runs as SYSTEM on the laptop)."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(otherapps.uninstall_by_it, db, request.path_params["did"],
                                            data.get("key"), actor_of(s)))

    async def api_set_other_apps(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            old, new = await run_in_threadpool(otherapps.save, db, data, s["username"])
        except otherapps.OtherAppsError as exc:
            raise ApiError(exc.status, exc.message)
        if old != new:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Installed apps rules changed: "
                                    + otherapps.describe(new), actor=actor_of(s), details={"was": old, "now": new})
            live.LIVE.store_changed()
        return JSONResponse({"ok": True, "rules": new})

    async def api_store_known_names(request: Request):
        """How Windows lists apps on the laptops, for "How Windows lists it" in the IO Store form."""
        await need(request, roles=("owner",))
        q = request.query_params.get("q", "")
        return JSONResponse({"names": await run_in_threadpool(store.known_names, db, q)})

    async def api_store_check_laptops(request: Request):
        """The laptops a winget ID can be checked on (IO Store form, Check)."""
        await need(request, roles=("owner",))
        return JSONResponse({"ok": True, "laptops": await run_in_threadpool(approvals.check_laptops, db)})

    async def api_store_check(request: Request):
        """IT checks a winget ID on a laptop: does winget know it, and who does it install for."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(approvals.start_winget_check, db, data.get("winget_id"),
                                            data.get("device_id"), actor_of(s)))

    async def api_job(request: Request):
        """One job as the panel follows it (the Check of a winget ID)."""
        await need(request, roles=("owner", "approver"))
        return JSONResponse(await in_thread(approvals.job_for_it, db, request.path_params["jid"]))

    async def api_store_history(request: Request):
        """An IO Store app's last installs and uninstalls, with why a failed one failed and what to do."""
        await need(request, roles=("owner", "approver"))
        return JSONResponse(await in_thread(approvals.app_history, db, request.path_params["aid"]))

    async def api_device_uninstall(request: Request):
        """IT uninstalls an IO Store app from this laptop (runs as SYSTEM on the laptop)."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(approvals.uninstall_by_it, db, request.path_params["did"],
                                            data.get("app_id"), actor_of(s)))

    # ---------------------------------------------------------------- API: activity log
    ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def event_filters(request: Request) -> dict:
        q = request.query_params
        out = {}
        for name, key in (("person", "person_id"), ("device", "device_id")):
            if q.get(name):
                if not q[name].isdigit():
                    raise ApiError(400, f"{name} must be a number.")
                out[key] = int(q[name])
        for name in ("since", "until"):
            if q.get(name):
                if not ISO_RE.match(q[name]):
                    raise ApiError(400, f"{name} must look like 2026-12-31T18:30:00Z.")
                out[name] = q[name]
        if q.get("category") and q["category"] != "all":
            out["category"] = q["category"][:20]
        if q.get("type"):
            out["type_"] = q["type"][:40]
        if q.get("q"):
            out["q"] = q["q"].strip()[:100]
        if q.get("hidden") == "1":
            out["hidden"] = True          # also Windows' own changes (hidden by default)
        return out

    def with_hidden_count(items: list, before, count) -> dict:
        """The answer of an activity list: the events, and on the first page how many are hidden."""
        out = {"events": items}
        if not before:
            out["hidden_count"] = count()
        return out

    async def api_events(request: Request):
        s = await need(request)
        q = request.query_params
        try:
            limit = int(q.get("limit", "100"))
            before = int(q["before"]) if q.get("before") else None
            after = int(q["after"]) if q.get("after") else None
        except ValueError:
            raise ApiError(400, "limit, before and after must be numbers.")
        filters = event_filters(request)
        if s["role"] != "owner":
            filters["private_it"] = True          # IT accounts' sign-ins and account changes: IT owners only
        items = await run_in_threadpool(lambda: audit.list_events(db, limit, before, after_seq=after, **filters))
        out = await run_in_threadpool(with_hidden_count, items, before or after,
                                      lambda: audit.count_hidden(db, **filters))
        if q.get("total") == "1":                 # the paged list of the Activity page: how many in all, per kind
            out["total"] = await run_in_threadpool(lambda: audit.count_events(db, **filters))
            out["kinds"] = await run_in_threadpool(lambda: activity.kind_counts(db, **filters))
        return JSONResponse(out)

    async def api_activity_laptops(request: Request):
        """Activity page, "By laptop": what each laptop had in the period, the laptops needing attention first."""
        await need(request)
        f = event_filters(request)
        q = request.query_params
        return JSONResponse(await run_in_threadpool(lambda: activity.laptops(
            db, f.get("since"), f.get("until"), f.get("q"), int_param(request, "page", 1, 1, 100000),
            int_param(request, "per_page", 25, 10, 100), (q.get("sort") or "attention")[:20], bool(f.get("hidden")))))

    # ---------------------------------------------------------------- API: the alert queue
    async def api_alerts(request: Request):
        await need(request)
        q = request.query_params
        for name in ("device", "person"):
            if q.get(name) and not q[name].isdigit():
                raise ApiError(400, f"{name} must be a number.")
        return JSONResponse(await run_in_threadpool(lambda: alertq.list_alerts(
            db, (q.get("view") or "active")[:20], (q.get("kind") or "")[:20] or None, (q.get("q") or "").strip()[:100],
            int_param(request, "page", 1, 1, 100000), int_param(request, "per_page", 50, 10, 200),
            int(q["device"]) if q.get("device") else None, int(q["person"]) if q.get("person") else None)))

    async def api_alert(request: Request):
        await need(request)
        a = await run_in_threadpool(alertq.get_alert, db, request.path_params["aid"])
        if a is None:
            raise ApiError(404, "This alert does not exist.")
        return JSONResponse(a)

    async def api_alerts_action(request: Request):
        """Acknowledge, resolve or reopen alerts (owner and approver; a viewer only looks)."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(alertq.act, db, data.get("ids"), str(data.get("action") or ""),
                                            actor_of(s), data.get("note") or ""))

    async def api_events_csv(request: Request):
        s = await need(request)
        filters = event_filters(request)
        if s["role"] != "owner":
            filters["private_it"] = True
        rows = await run_in_threadpool(lambda: audit.iter_events(db, **filters))
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["Number", "Time (UTC)", "Type", "Severity", "Person", "Laptop", "What happened", "Done by",
                    "Hidden", "Details"])
        for r in rows:
            w.writerow([people._csv_cell(x) for x in (
                r["seq"], r["ts_utc"], audit.TYPE_TEXT.get(r["type"], r["type"]), r["severity"], r["person_name"],
                r["device_name"], r["summary"], r["actor"], people._hidden_of(r["details"]), r["details"])])
        described = ", ".join(f"{k}={v}" for k, v in filters.items()) or "everything"
        await run_in_threadpool(audit.record, db, "LOG_DOWNLOADED",
                                f"Activity log downloaded as CSV ({len(rows)} rows; {described})"[:400],
                                actor=actor_of(s), details={"rows": len(rows), "filters": filters})
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="activity-{stamp}.csv"'})

    # ---------------------------------------------------------------- API: IT activity (IT owners only, rc.44)
    def it_activity_filters(request: Request) -> dict:
        q = request.query_params
        for name in ("since", "until"):
            if q.get(name) and not ISO_RE.match(q[name]):
                raise ApiError(400, f"{name} must look like 2026-12-31T18:30:00Z.")
        try:
            return itactivity.filters(db, (q.get("who") or "")[:64], (q.get("kind") or "all")[:10],
                                      (q.get("q") or "")[:100], q.get("since") or "", q.get("until") or "")
        except ValueError as exc:
            raise ApiError(400, str(exc))

    async def api_it_activity(request: Request):
        """Who of IT signed in, when and from where, and what each one did in the panel."""
        await need(request, roles=("owner",))
        q = request.query_params
        try:
            limit = max(1, min(int(q.get("limit", "50")), 200))
            before = int(q["before"]) if q.get("before") else None
            after = int(q["after"]) if q.get("after") else None
        except ValueError:
            raise ApiError(400, "limit, before and after must be numbers.")
        flt = it_activity_filters(request)
        out = await run_in_threadpool(itactivity.page, db, flt, limit, before, after)
        out["accounts"] = await run_in_threadpool(itactivity.accounts, db)
        out["signed_in"] = await run_in_threadpool(itactivity.signed_in_now, db, cfg["session_idle_minutes"])
        mine = request.cookies.get(COOKIE)
        here = security.session_ref(security.token_hash(mine)) if mine else ""
        for x in out["signed_in"]:
            x["current"] = x.get("ref") == here
        return JSONResponse(out)

    async def api_it_activity_sign_out(request: Request):
        """rc.47: an IT owner ends one sign-in of any IT account (a stolen laptop, a browser left open)."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        ref = text_field(data, "ref", 32)
        mine = request.cookies.get(COOKIE)
        if ref and mine and security.session_ref(security.token_hash(mine)) == ref.strip().lower():
            raise ApiError(400, "This is the sign-in you are using now: use Sign out at the top instead.")
        ended = await run_in_threadpool(security.end_session_by_ref, db, ref, None)
        if not ended:
            raise ApiError(404, "This sign-in has already ended.")
        whose = "their own" if ended["user_id"] == s["id"] else f"{ended['name']}'s ({ended['username']})"
        await run_in_threadpool(audit.record, db, "IT_SIGNOUT",
                                f"{s['display_name']} signed out {whose} sign-in on {ended['browser']}"
                                + (f" ({ended['address']})" if ended["address"] else ""),
                                severity="warn" if ended["user_id"] != s["id"] else "info", actor=actor_of(s),
                                details={"address": ended["address"], "browser": ended["browser"],
                                         "account": ended["username"]})
        return JSONResponse({"ok": True})

    async def api_it_activity_csv(request: Request):
        s = await need(request, roles=("owner",))
        flt = it_activity_filters(request)
        rows = await run_in_threadpool(lambda: audit.iter_events(db, **flt))
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["Number", "Time (UTC)", "Type", "Severity", "Done by", "What happened", "Laptop", "Person", "Details"])
        for r in rows:
            w.writerow([people._csv_cell(x) for x in (
                r["seq"], r["ts_utc"], audit.TYPE_TEXT.get(r["type"], r["type"]), r["severity"], r["actor"],
                r["summary"], r["device_name"], r["person_name"], r["details"])])
        described = ", ".join(f"{k}={v}" for k, v in flt.items() if k != "it_actors") or "everything"
        await run_in_threadpool(audit.record, db, "LOG_DOWNLOADED",
                                f"IT activity downloaded as CSV ({len(rows)} rows; {described})"[:400],
                                actor=actor_of(s), details={"rows": len(rows), "it_activity": True})
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="it-activity-{stamp}.csv"'})

    async def api_events_verify(request: Request):
        s = await need(request, roles=("owner", "approver"))
        result = await run_in_threadpool(audit.verify, db)
        if result["ok"]:
            await run_in_threadpool(audit.record, db, "LOG_CHECKED",
                                    f"Activity log checked: {result['checked']} events, chain is whole",
                                    actor=actor_of(s), details={"checked": result["checked"]})
        else:
            await run_in_threadpool(
                audit.record, db, "LOG_BROKEN", f"Activity log damaged: {result['problem']}", severity="alert",
                actor=actor_of(s), details=result,
                teams={"title": "Activity log damaged", "text": result["problem"], "org": cfg["org_name"]})
        result["seal"] = await run_in_threadpool(audit.seal, db)
        return JSONResponse(result)

    async def api_events_check_seal(request: Request):
        """rc.47: is a seal kept off the VM (the weekly email, the copy on SharePoint) still true for the log?"""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        text = text_field(data, "seal", 200)
        result = await run_in_threadpool(audit.check_seal, db, text)
        if result["ok"] is False and result.get("seq") is not None:
            await run_in_threadpool(
                audit.record, db, "LOG_BROKEN", f"Activity log seal does not match: {result['problem']}", severity="alert",
                actor=actor_of(s), details={**result, "seal": text[:100]},
                teams={"title": "Activity log seal does not match", "text": result["problem"], "org": cfg["org_name"]})
        elif result["ok"]:
            await run_in_threadpool(audit.record, db, "LOG_CHECKED",
                                    f"Activity log seal checked: row {result['seq']} matches, chain is whole",
                                    actor=actor_of(s), details={"seal": text[:100]})
        return JSONResponse(result)

    # ---------------------------------------------------------------- API: settings
    async def api_settings(request: Request):
        await need(request, roles=("owner",))
        url = cfg.secret("teams_webhook_url")
        outbox = await run_in_threadpool(alerts.outbox_counts, db)
        return JSONResponse({
            "teams": {"set": bool(url), "host": alerts.webhook_host(url), "outbox": outbox},
            "mail": {**(await run_in_threadpool(mailer.get, db)), "outbox": await run_in_threadpool(mailer.outbox_counts, db),
                     "max_to": mailer.MAX_TO, "password_set": bool(cfg.secret(mailer.PASSWORD_SECRET))},
            "security": await run_in_threadpool(golive.rules, db),
            "known_accounts": {"names": await run_in_threadpool(knownaccts.names, db), "max": knownaccts.MAX_NAMES,
                               "standard": await run_in_threadpool(knownaccts.is_standard, db)},
            "panel_networks": await run_in_threadpool(panelnet.view, db, client_address(request, cfg)),
            "offsite": await run_in_threadpool(offsite.view, db, cfg),
            "retention": {"months": await run_in_threadpool(retention.months, db), "min": retention.MIN_MONTHS,
                          "max": retention.MAX_MONTHS, "anchor": await run_in_threadpool(retention.anchor, db)},
            "backup": {"time": cfg["backup_time"], "keep": cfg["backup_keep"],
                       "recent": backup.list_backups(cfg)[:5],
                       "last_date": await run_in_threadpool(db.get_setting, "last_backup_date")},
            "graph": await run_in_threadpool(graph.settings, db, cfg),
            "admin_time": {"rules": await run_in_threadpool(admintime.get, db), "lengths": list(admintime.LENGTHS),
                           "self_approval_until": await run_in_threadpool(selfapproval.until, db),
                           "self_approval_days_max": selfapproval.DAYS_MAX,
                           "per_day_max": admintime.PER_DAY_MAX, "minutes_max": admintime.MINUTES_MAX,
                           "ask_max": admintime.ASK_MAX, "warn_max": admintime.WARN_MAX},
            "requests": {"rules": await run_in_threadpool(requestrules.get, db), "tz": requestrules.tz_name(),
                         "pause_default": requestrules.PAUSE_DEFAULT, "conduct_max": requestrules.CONDUCT_MAX,
                         "expire_max": requestrules.EXPIRE_MAX, "days": list(requestrules.DAYS)},
            "other_apps": {"rules": await run_in_threadpool(otherapps.get, db),
                           "defaults": otherapps.DEFAULT_PROTECTED},
            "updates": {"rules": await run_in_threadpool(updates.get, db), "wait_max": updates.WAIT_MAX,
                        "close_days_max": updates.CLOSE_DAYS_MAX,
                        "check_hours": updates.CHECK_HOURS,
                        "others": await run_in_threadpool(otherupdates.get, db)},
            "org": {**{k: cfg[k] for k in ("org_name", "support_email", "support_phone", "support_url", "offline_message")},
                    "offline_message_default": policy.default_offline_message(cfg["org_name"]),
                    "offline_message_max": policy.OFFLINE_MESSAGE_MAX},
            "microsoft_signin": {"on": await run_in_threadpool(msauth.setting_on, db),
                                 "redirect_uri": msauth.redirect_uri(cfg), "access_role": msauth.ACCESS_ROLE},
            "server": {"version": VERSION, "base_url": cfg["base_url"], "data_dir": str(cfg.data_dir),
                       "session_idle_minutes": cfg["session_idle_minutes"],
                       **await run_in_threadpool(server_facts)},
        })

    def server_facts() -> dict:
        """Facts IT support asks for: what runs, since when, and how big the database is."""
        size = 0
        with db.conn() as c:
            events = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if db.is_pg:
                size = int(c.execute("SELECT pg_database_size(current_database())").fetchone()[0])
                engine = "PostgreSQL " + str(c.execute("SHOW server_version").fetchone()[0]).split(" ")[0]
            else:
                engine = "SQLite " + sqlite3.sqlite_version
        if not db.is_pg:
            for suffix in ("", "-wal"):
                try:
                    size += Path(str(cfg.db_path) + suffix).stat().st_size
                except OSError:
                    pass
        return {"schema": db.schema_version(), "started_utc": STARTED_UTC, "db_bytes": size, "events": events,
                "db_engine": engine,
                "python": platform.python_version(), "system": f"{platform.system()} {platform.release()}".strip()}

    PANEL_DB_KEYS = {k: "panel:" + k for k in cfg.PANEL_KEYS}

    def load_panel_settings() -> None:
        values = {k: db.get_setting(key) for k, key in PANEL_DB_KEYS.items()}
        cfg.apply_panel_settings({k: v for k, v in values.items() if v not in (None, "")})

    def save_panel_settings(values: dict, actor: str) -> None:
        for k, v in values.items():
            db.set_setting(PANEL_DB_KEYS[k], str(v), actor)
        cfg.apply_panel_settings(values)

    EMAIL_RE = re.compile(r"^[^@\s]{1,100}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")

    async def api_set_org(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        name = text_field(data, "org_name", 80).strip()
        email = text_field(data, "support_email", 200).strip()
        phone = text_field(data, "support_phone", 40).strip()
        url = text_field(data, "support_url", 300).strip()
        offline = " ".join(text_field(data, "offline_message", policy.OFFLINE_MESSAGE_MAX + 50).split())
        if not name:
            raise ApiError(400, "Type the organization's name.")
        if len(offline) > policy.OFFLINE_MESSAGE_MAX:
            raise ApiError(400, f"The office network message may have at most {policy.OFFLINE_MESSAGE_MAX} characters.")
        if email and not EMAIL_RE.match(email):
            raise ApiError(400, "The IT support email must look like it.support@infoorigin.com.")
        if phone and not re.match(r"^[0-9+()\- ]{4,40}$", phone):
            raise ApiError(400, "The IT support phone may only have digits, spaces, +, - and brackets.")
        if url and not re.match(r"^https://[^\s]{4,290}$", url):
            raise ApiError(400, "The IT help link must start with https://")
        values = {"org_name": name, "support_email": email, "support_phone": phone, "support_url": url,
                  "offline_message": offline}
        changed = {k: v for k, v in values.items() if cfg[k] != v}
        await run_in_threadpool(save_panel_settings, values, s["username"])
        if changed:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                    "Organization details changed: " + ", ".join(k.replace("_", " ") for k in changed),
                                    actor=actor_of(s), details={"changed": changed})
        return JSONResponse({"ok": True})

    async def api_set_backup(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        time_ = text_field(data, "time", 5).strip()
        keep = data.get("keep")
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", time_):
            raise ApiError(400, "The backup time must look like 02:30 (24-hour clock).")
        if not isinstance(keep, int) or isinstance(keep, bool) or not 3 <= keep <= 365:
            raise ApiError(400, "Keep between 3 and 365 backups.")
        await run_in_threadpool(save_panel_settings, {"backup_time": time_, "backup_keep": keep}, s["username"])
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                f"Backups: every day at {time_}, keep the last {keep}", actor=actor_of(s),
                                details={"backup_time": time_, "backup_keep": keep})
        return JSONResponse({"ok": True})

    async def api_set_ms_signin(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        on = data.get("on")
        if not isinstance(on, bool):
            raise ApiError(400, "on must be true or false.")
        if on and not (await run_in_threadpool(graph.settings, db, cfg))["configured"]:
            raise ApiError(400, "Connect Microsoft Graph first (the same app registration is used for sign-in).")
        await run_in_threadpool(db.set_setting, "ms_signin", "1" if on else "0", s["username"])
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                "Microsoft sign-in for IT accounts " + ("turned on" if on else "turned off"),
                                severity="warn", actor=actor_of(s), details={"ms_signin": on})
        return JSONResponse({"ok": True})

    async def api_set_teams(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        url = text_field(data, "url", 2000).strip()
        if url:
            problem = alerts.webhook_problem(url)
            if problem:
                raise ApiError(400, problem)
        cfg.set_secret("teams_webhook_url", url)
        await run_in_threadpool(
            audit.record, db, "SETTINGS_CHANGED",
            "Teams link " + ("changed" if url else "removed"), actor=actor_of(s),
            details={"setting": "teams_webhook_url", "host": alerts.webhook_host(url)})
        return JSONResponse({"ok": True, "host": alerts.webhook_host(url)})

    async def api_test_teams(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        ok, msg = await run_in_threadpool(alerts.send_test, cfg, s["display_name"])
        await run_in_threadpool(audit.record, db, "TEAMS_TEST",
                                "Teams test message " + ("accepted" if ok else f"failed: {msg}"),
                                severity="info" if ok else "warn", actor=actor_of(s), details={"result": msg})
        if not ok:
            raise ApiError(502, f"Teams did not accept the message ({msg}).")
        return JSONResponse({"ok": True, "message": "Teams accepted the test message."})

    async def api_set_mail(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        saved = bool(cfg.secret(mailer.PASSWORD_SECRET))
        try:
            new, password = mailer.check(data, password_saved=saved)
        except ValueError as exc:
            raise ApiError(400, str(exc))
        await run_in_threadpool(mailer.save, db, cfg, new, password, s["username"])
        summary = (f"Email alerts on: {mailer.describe(new)}, to {', '.join(new['to'])}" if new["on"]
                   else "Email alerts turned off")
        pw = "removed" if password == "" and saved else "changed" if password else "kept" if saved else "none"
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", summary[:500], actor=actor_of(s),
                                details={"setting": "mail_alerts", **new, "smtp_password": pw})   # never the password
        return JSONResponse({"ok": True, "mail": {**new, "password_set": bool(cfg.secret(mailer.PASSWORD_SECRET))}})

    async def api_test_mail(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        ok, msg = await run_in_threadpool(mailer.send_test, db, cfg, s["display_name"])
        await run_in_threadpool(audit.record, db, "MAIL_TEST", "Test email " + ("sent" if ok else f"failed: {msg}")[:400],
                                severity="info" if ok else "warn", actor=actor_of(s), details={"result": msg})
        if not ok:
            raise ApiError(502, msg)
        return JSONResponse({"ok": True, "message": msg})

    async def api_backup_now(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        result = await run_in_threadpool(backup.backup_now, cfg, db, actor_of(s))
        if not result["ok"]:
            raise ApiError(500, result["message"])
        return JSONResponse(result)

    # ---------------------------------------------------------------- API: go-live checks, security, copy off the VM
    async def api_golive(request: Request):
        await need(request, roles=("owner", "approver"))
        return JSONResponse(await run_in_threadpool(golive_view, db, cfg))

    async def api_golive_tick(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        done = data.get("done")
        if not isinstance(done, bool):
            raise ApiError(400, "done must be true or false.")
        try:
            await run_in_threadpool(golive.tick, db, request.path_params["key"], done,
                                    text_field(data, "note", 300), actor_of(s))
        except ValueError as exc:
            raise ApiError(400, str(exc))
        return JSONResponse(await run_in_threadpool(golive_view, db, cfg))

    async def api_set_security(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        on = data.get("password_alert")
        if not isinstance(on, bool):
            raise ApiError(400, "password_alert must be true or false.")
        new = await run_in_threadpool(golive.save_rules, db, on, actor_of(s))
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                "Security: a password sign-in is " + ("a red alert" if on else "not an alert"),
                                actor=actor_of(s), details=new)
        return JSONResponse({"ok": True, "rules": new})

    async def api_set_known_accounts(request: Request):
        """IT's own local accounts on the laptops (rc.42): information in the activity log, not red alerts."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            out = await run_in_threadpool(knownaccts.save, db, data.get("names"), actor_of(s))
        except knownaccts.KnownError as exc:
            raise ApiError(400, str(exc))
        names = out["names"]
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Known IT accounts on the laptops: " + (
            ", ".join(names) if names else "none") + (f" ({out['resolved']} open alert(s) about them resolved)"
                                                      if out["resolved"] else ""),
            actor=actor_of(s), details=out)
        return JSONResponse({"ok": True, **out})

    async def api_set_panel_networks(request: Request):
        """rc.47: who can open the admin panel (networks). Refused when it would shut out the person saving it."""
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        raw = data.get("networks")
        if not isinstance(raw, (str, list)):
            raise ApiError(400, "networks must be a text or a list.")
        try:
            out = await run_in_threadpool(panelnet.save, db, raw, client_address(request, cfg), actor_of(s))
        except panelnet.GateError as exc:
            raise ApiError(400, str(exc))
        return JSONResponse({"ok": True, **out})

    async def api_set_offsite(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            new = offsite.check(data)
        except offsite.OffsiteError as exc:
            raise ApiError(400, str(exc))
        if new["on"] and not (await run_in_threadpool(graph.settings, db, cfg))["configured"]:
            raise ApiError(400, "Connect Microsoft 365 first (Settings, Microsoft 365): the copy uses the same app "
                                "registration.")
        await run_in_threadpool(offsite.save, db, new, actor_of(s))
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED", "Copy off the VM: " + (
            f"on, to {new['site_url']}, folder {new['folder']}, keep {new['keep']}" if new["on"] else "off"),
            actor=actor_of(s), details=new)
        return JSONResponse({"ok": True, "offsite": await run_in_threadpool(offsite.view, db, cfg)})

    async def api_offsite_key(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        had = bool(await run_in_threadpool(offsite.public_key, db))
        if had and data.get("replace") is not True:
            raise ApiError(409, "A recovery key exists. Making a new one means the copies made from now on need the "
                                "new key (keep the old one for the older copies). Confirm to go on.")
        private, pub, fp = await run_in_threadpool(offsite.make_key)
        await run_in_threadpool(offsite.save_public_key, db, cfg, pub, actor_of(s))
        await run_in_threadpool(audit.record, db, "RECOVERY_KEY_MADE",
                                f"Recovery key {'replaced' if had else 'made'} for the copy off the VM (key {fp}); "
                                "only its public half is kept on the server", severity="warn" if had else "info",
                                actor=actor_of(s), details={"fingerprint": fp, "replaced": had})
        return JSONResponse({"ok": True, "key": private, "fingerprint": fp})

    async def api_offsite_copy(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        result = await run_in_threadpool(offsite.copy_now, db, cfg, actor_of(s), False)
        if not result["ok"]:
            raise ApiError(502, result["message"])
        return JSONResponse({**result, "offsite": await run_in_threadpool(offsite.view, db, cfg)})

    async def api_set_retention(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            months = await run_in_threadpool(retention.save_months, db, data.get("months"), actor_of(s))
        except ValueError as exc:
            raise ApiError(400, str(exc))
        await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                f"Activity log: kept for {months} months, then archived", actor=actor_of(s),
                                details={"months": months})
        return JSONResponse({"ok": True, "months": months})

    async def api_summary_send(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        result = await run_in_threadpool(lambda: summary.send(db, cfg, actor_of(s), golive_view(db, cfg),
                                                              offsite.view(db, cfg)))
        if not result["ok"]:
            raise ApiError(400, result["message"])
        return JSONResponse(result)

    # ---------------------------------------------------------------- API: people and laptops
    def int_param(request: Request, name: str, default: int, low: int, high: int) -> int:
        raw = request.query_params.get(name)
        if raw in (None, ""):
            return default
        try:
            return max(low, min(int(raw), high))
        except ValueError:
            raise ApiError(400, f"{name} must be a number.")

    async def api_summary(request: Request):
        await need(request)
        return JSONResponse(await run_in_threadpool(people.summary, db))

    async def api_people(request: Request):
        await need(request)
        q = request.query_params
        result = await run_in_threadpool(people.people_list, db, q.get("filter", "all"), q.get("q", ""),
                                         int_param(request, "limit", 50, 1, 200),
                                         int_param(request, "offset", 0, 0, 1000000),
                                         q.get("sort", ""), q.get("desc") == "1")
        return JSONResponse(result)

    async def api_people_csv(request: Request):
        """rc.51: the Users list as a CSV file, with the filter, search and sort in use."""
        s = await need(request)
        q = request.query_params
        text = await run_in_threadpool(people.people_csv, db, q.get("filter", "all"), q.get("q", ""),
                                       q.get("sort", ""), q.get("desc") == "1")
        await run_in_threadpool(audit.record, db, "LOG_DOWNLOADED", "Users list downloaded as CSV",
                                actor=actor_of(s), details={"filter": q.get("filter", "all"), "q": q.get("q", "")})
        name = f"users-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
        return Response("\ufeff" + text, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    async def api_person(request: Request):
        await need(request)
        detail = await run_in_threadpool(people.person_detail, db, request.path_params["pid"])
        if not detail:
            raise ApiError(404, "This person does not exist.")
        return JSONResponse(detail)

    async def api_person_events(request: Request):
        await need(request)
        q = request.query_params
        before = int_param(request, "before", 0, 0, 10 ** 12) or None
        pid = request.path_params["pid"]
        cat = q.get("category", "all")
        hidden = q.get("hidden") == "1"
        items = await run_in_threadpool(people.person_events, db, pid, cat, before,
                                        int_param(request, "limit", 50, 1, 200), hidden)
        return JSONResponse(await run_in_threadpool(with_hidden_count, items, before, lambda: audit.count_hidden(
            db, person_id=pid, category=None if cat in ("", "all") else cat)))

    async def api_person_events_csv(request: Request):
        s = await need(request)
        pid = request.path_params["pid"]
        who = await run_in_threadpool(people.person_name, db, pid)
        if not who:
            raise ApiError(404, "This person does not exist.")
        text, name = await run_in_threadpool(people.person_events_csv, db, pid)
        await run_in_threadpool(audit.record, db, "LOG_DOWNLOADED", f"Activity log of {who} downloaded as CSV",
                                actor=actor_of(s), person_id=pid)
        return Response("\ufeff" + text, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


    async def api_person_admin_time(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        allowed = data.get("allowed")
        if not isinstance(allowed, bool):
            raise ApiError(400, "allowed must be true or false.")
        ok = await run_in_threadpool(people.set_admin_allowed, db, request.path_params["pid"], allowed, actor_of(s))
        if not ok:
            raise ApiError(404, "This person does not exist.")
        return JSONResponse({"ok": True, "allowed": allowed})

    async def api_live(request: Request):
        """The panel keeps this open; it is answered as soon as anything is written to the activity log."""
        await need(request, touch=False)
        q = request.query_params
        since = int(q["since"]) if q.get("since", "").isdigit() else 0
        return JSONResponse(await live.LIVE.wait_events(since, q.get("epoch", "")[:40]))

    async def api_person_admin_limit(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        per_day = data.get("per_day")
        if per_day is not None and (not isinstance(per_day, int) or isinstance(per_day, bool)
                                    or not 1 <= per_day <= approvals.ADMIN_REQUESTS_MAX_SETTING):
            raise ApiError(400, f"per_day must be a number from 1 to {approvals.ADMIN_REQUESTS_MAX_SETTING}, "
                                "or empty for the standard number.")
        ok = await run_in_threadpool(people.set_admin_limit, db, request.path_params["pid"], per_day, actor_of(s))
        if not ok:
            raise ApiError(404, "This person does not exist.")
        return JSONResponse({"ok": True, "per_day": per_day})

    # ---------------------------------------------------------------- API: IT accounts (owner)
    async def api_it_users(request: Request):
        await need(request, roles=("owner",))
        return JSONResponse({"users": await run_in_threadpool(security.list_users, db)})

    async def api_it_user_create(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        username = text_field(data, "username", 64).strip()
        display = text_field(data, "display_name", 100).strip()
        role = text_field(data, "role", 20)
        password = text_field(data, "password", 256)
        email = text_field(data, "email", 200).strip()
        pw_login = data.get("password_login", True)
        if not isinstance(pw_login, bool):
            raise ApiError(400, "password_login must be true or false.")
        try:
            uid = await run_in_threadpool(security.create_user, db, username, display or username, role, password,
                                          email, pw_login)
        except ValueError as exc:
            raise ApiError(400, str(exc)[:1].upper() + str(exc)[1:])
        await run_in_threadpool(audit.record, db, "IT_USER_CREATED", f"IT account {username} created ({role})",
                                actor=actor_of(s), details={"username": username, "role": role, "email": email,
                                                            "password_login": pw_login})
        return JSONResponse({"ok": True, "id": uid})

    async def api_it_user_change(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        uid = request.path_params["uid"]
        role = data.get("role")
        active = data.get("active")
        display = data.get("display_name")
        password = data.get("password")
        username = data.get("username")
        email = data.get("email")
        pw_login = data.get("password_login")
        for name, value in (("username", username), ("email", email)):
            if value is not None and (not isinstance(value, str) or len(value) > 200):
                raise ApiError(400, f"{name} must be text.")
        if pw_login is not None and not isinstance(pw_login, bool):
            raise ApiError(400, "password_login must be true or false.")
        if role is not None and not isinstance(role, str):
            raise ApiError(400, "role must be text.")
        if active is not None and not isinstance(active, bool):
            raise ApiError(400, "active must be true or false.")
        if display is not None and not isinstance(display, str):
            raise ApiError(400, "display_name must be text.")
        try:
            if password is not None:
                if not isinstance(password, str) or len(password) > 256:
                    raise ApiError(400, "password must be text.")
                if uid == s["id"]:
                    raise ApiError(400, "Change your own password with 'Change my password'.")
                target = next((u for u in await run_in_threadpool(security.list_users, db) if u["id"] == uid), None)
                if target and not target["password_login"]:
                    raise ApiError(400, "This account signs in with Microsoft only. Turn on password sign-in first.")
                name = await run_in_threadpool(security.admin_set_password, db, uid, password)
                await run_in_threadpool(audit.record, db, "IT_PASSWORD_CHANGED", f"Password of {name} set by {s['display_name']}",
                                        severity="warn", actor=actor_of(s), details={"username": name})
            user = None
            if any(v is not None for v in (role, active, display, username, email, pw_login)):
                before = next((u for u in await run_in_threadpool(security.list_users, db) if u["id"] == uid), None)
                user = await run_in_threadpool(security.update_user, db, uid, s["id"], role, active, display,
                                               username, email, pw_login)
                diff = [f"{label} {before[k]!s} \u2192 {user[k]!s}" for k, label in (
                    ("display_name", "name"), ("username", "username"), ("email", "work email"), ("role", "role"),
                    ("active", "can sign in"), ("password_login", "password sign-in")) if before and before[k] != user[k]]
                await run_in_threadpool(audit.record, db, "IT_USER_CHANGED",
                                        f"IT account {user['username']} changed: " + ("; ".join(diff) or "nothing"),
                                        severity="warn" if before and before["role"] != user["role"] else "info",
                                        actor=actor_of(s), details={"username": user["username"], "changes": diff})
        except ValueError as exc:
            raise ApiError(400, str(exc))
        return JSONResponse({"ok": True, "user": user})

    # ---------------------------------------------------------------- API: laptop codes (demo and test copies only)
    async def codes_off() -> bool:
        return await run_in_threadpool(real_server, db, cfg)

    async def api_codes(request: Request):
        await need(request, roles=("owner",))
        if await codes_off():
            raise ApiError(404, "Laptop codes are not used any more: laptops join by themselves (Devices, Waiting "
                           "to join).")
        return JSONResponse({"codes": await run_in_threadpool(enroll.list_codes, db)})

    async def api_code_create(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        if await codes_off():
            raise ApiError(404, "Laptop codes are not used any more: laptops join by themselves (Devices, Waiting "
                           "to join).")
        data = await read_json(request)
        label = text_field(data, "label", 80)
        try:
            uses = int(data.get("uses", 200))
            days = int(data.get("days", 30))
        except (TypeError, ValueError):
            raise ApiError(400, "uses and days must be numbers.")
        result = await run_in_threadpool(enroll.create, db, label, uses, days, s["id"], actor_of(s))
        return JSONResponse(result)

    async def api_code_revoke(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        ok = await run_in_threadpool(enroll.revoke, db, request.path_params["cid"], actor_of(s))
        if not ok:
            raise ApiError(404, "This code does not exist.")
        return JSONResponse({"ok": True})

    # ---------------------------------------------------------------- API: laptops waiting to join
    async def api_joins(request: Request):
        await need(request)
        return JSONResponse(await run_in_threadpool(joining.waiting_list, db))

    async def api_join_decide(request: Request):
        s = await need(request, roles=("owner", "approver"), csrf=True)
        if request.path_params["what"] not in ("allow", "refuse"):
            raise ApiError(404, "Not found.")
        allow = request.path_params["what"] == "allow"
        try:
            result = await run_in_threadpool(joining.decide, db, request.path_params["jid"], allow, actor_of(s))
        except agentapi.AgentError as exc:
            raise ApiError(exc.status, exc.message)
        return JSONResponse(result)

    # ---------------------------------------------------------------- API: overview, devices, apps
    async def api_overview(request: Request):
        await need(request)
        g = await run_in_threadpool(graph.settings, db, cfg)
        return JSONResponse(await run_in_threadpool(views.overview, db, g))

    async def api_devices(request: Request):
        await need(request)
        q = request.query_params
        return JSONResponse(await run_in_threadpool(
            views.devices_list, db, q.get("filter", "all"), q.get("q", ""),
            int_param(request, "limit", 100, 1, 500), int_param(request, "offset", 0, 0, 1000000),
            q.get("sort", ""), q.get("desc") == "1"))

    async def api_devices_csv(request: Request):
        """rc.51: the Devices list as a CSV file, with the filter, search and sort in use."""
        s = await need(request)
        q = request.query_params
        text = await run_in_threadpool(views.devices_csv, db, q.get("filter", "all"), q.get("q", ""),
                                       q.get("sort", ""), q.get("desc") == "1")
        await run_in_threadpool(audit.record, db, "LOG_DOWNLOADED", "Devices list downloaded as CSV",
                                actor=actor_of(s), details={"filter": q.get("filter", "all"), "q": q.get("q", "")})
        name = f"laptops-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
        return Response("\ufeff" + text, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    async def api_devices_bulk(request: Request):
        """rc.51: one action on many laptops (ticked in Devices): check the agent, update their apps, remove (an IT
        owner), bring back (an IT owner). Each laptop is done on its own; the answer says how each went."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        action = data.get("action")
        ids = data.get("ids")
        if action not in ("check", "update", "remove", "bring_back", "install"):
            raise ApiError(400, "action must be check, update, install, remove or bring_back.")
        app_id = data.get("app_id")
        if action == "install" and not (isinstance(app_id, int) and not isinstance(app_id, bool)):
            raise ApiError(400, "Choose the app to install.")
        if action in ("remove", "bring_back") and s.get("role") != "owner":
            raise ApiError(403, "Only an IT owner can remove laptops or bring them back.")
        if not isinstance(ids, list) or not ids or len(ids) > 500 or \
                not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
            raise ApiError(400, "ids must be a list of 1 to 500 laptop numbers.")
        actor = actor_of(s)

        def work() -> dict:
            done, failed = [], []
            for did in dict.fromkeys(ids):
                try:
                    if action == "check":
                        approvals.check_device(db, did, actor)
                    elif action == "update":
                        otherupdates.update_by_it(db, did, "all", actor)
                    elif action == "install":
                        approvals.install_by_it(db, did, app_id, actor)
                    elif action == "remove":
                        if not agentapi.remove_device(db, did, actor):
                            raise ValueError("not a laptop in use")
                    elif not agentapi.bring_back(db, did, actor):
                        raise ValueError("only a laptop removed in the admin panel can be brought back")
                    done.append(did)
                except (approvals.RequestError, otherupdates.OtherUpdatesError) as exc:
                    failed.append({"id": did, "why": exc.message})
                except ValueError as exc:
                    failed.append({"id": did, "why": str(exc)})
            return {"ok": True, "done": done, "failed": failed}
        return JSONResponse(await run_in_threadpool(work))

    async def api_device(request: Request):
        await need(request)
        d = await run_in_threadpool(views.device_detail, db, request.path_params["did"])
        if not d:
            raise ApiError(404, "This laptop does not exist.")
        d["store"] = await run_in_threadpool(approvals.store_on_device, db, request.path_params["did"])
        d["other_updates"] = await run_in_threadpool(otherupdates.on_device, db, request.path_params["did"])
        return JSONResponse(d)

    async def api_device_events(request: Request):
        await need(request)
        q = request.query_params
        before = int_param(request, "before", 0, 0, 10 ** 12) or None
        cat = None if q.get("category", "all") in ("", "all") else q.get("category")
        did = request.path_params["did"]
        hidden = q.get("hidden") == "1"
        items = await run_in_threadpool(lambda: audit.list_events(
            db, int_param(request, "limit", 50, 1, 200), before, device_id=did, category=cat, hidden=hidden))
        return JSONResponse(await run_in_threadpool(with_hidden_count, items, before, lambda: audit.count_hidden(
            db, device_id=did, category=cat)))

    async def api_device_apps(request: Request):
        await need(request)
        return JSONResponse(await run_in_threadpool(views.device_apps, db, request.path_params["did"],
                                                    request.query_params.get("q", "")))

    async def api_mdm_device(request: Request):
        await need(request)
        d = await run_in_threadpool(views.intune_device_detail, db, request.path_params["iid"])
        if not d:
            raise ApiError(404, "This laptop is not in the Intune list.")
        return JSONResponse(d)

    # ---------------------------------------------------------------- API: Microsoft Graph (owner)
    async def api_set_graph(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        secret = text_field(data, "client_secret", 500).strip() or None
        try:
            await run_in_threadpool(graph.save_settings, db, cfg, text_field(data, "tenant_id", 100),
                                    text_field(data, "client_id", 100), secret, actor_of(s))
        except graph.GraphError as exc:
            raise ApiError(400, str(exc))
        return JSONResponse({"ok": True, "graph": await run_in_threadpool(graph.settings, db, cfg)})

    async def api_graph_test(request: Request):
        await need(request, roles=("owner",), csrf=True)
        try:
            result = await run_in_threadpool(graph.test, db, cfg)
        except graph.GraphError as exc:
            return JSONResponse({"ok": False, "message": str(exc)})
        return JSONResponse(result)

    async def api_graph_sync(request: Request):
        s = await need(request, roles=("owner",), csrf=True)

        def work():
            with graph.SYNC_LOCK:
                try:
                    return {"ok": True, "result": graph.sync(db, cfg, actor_of(s))}
                except graph.GraphError as exc:
                    graph.record_failure(db, cfg, str(exc), actor_of(s), exc.network)
                    return {"ok": False, "message": str(exc)}
        return JSONResponse(await run_in_threadpool(work))

    async def api_graph_remove(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        await run_in_threadpool(graph.remove_settings, db, cfg, actor_of(s))
        return JSONResponse({"ok": True})

    # ---------------------------------------------------------------- API: laptops (owner)
    async def api_device_remove(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        ok = await run_in_threadpool(agentapi.remove_device, db, request.path_params["did"], actor_of(s))
        if not ok:
            raise ApiError(404, "This laptop does not exist or was already removed.")
        return JSONResponse({"ok": True})

    # ---------------------------------------------------------------- API: IO Store updates itself (rc.51)
    async def api_self_update(request: Request):
        await need(request, roles=("owner",))
        return JSONResponse(await run_in_threadpool(selfupdate.view, db))

    async def api_self_update_upload(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        try:
            up = selfupdate.UpdateUpload(cfg, urllib.parse.unquote(request.headers.get("x-file-name", "")))
        except store.StoreError as exc:
            raise ApiError(exc.status, exc.message)
        try:
            async for chunk in request.stream():
                if chunk:
                    up.write(chunk)
            result = await run_in_threadpool(up.finish, db, actor_of(s))
        except store.StoreError as exc:
            up.abort()
            raise ApiError(exc.status, exc.message)
        except BodyTooLarge:
            up.abort()
            raise ApiError(413, f"The file is larger than {cfg['max_upload_mb']} MB.")
        except BaseException:
            up.abort()
            raise
        return JSONResponse({"ok": True, **result})

    async def api_self_update_release(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            return JSONResponse(await run_in_threadpool(selfupdate.release, db, cfg, data.get("sha256"),
                                                        data.get("sig"), actor_of(s), data.get("new_key") is True))
        except selfupdate.SelfUpdateError as exc:
            raise ApiError(exc.status, exc.message)

    async def api_self_update_ring(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        data = await read_json(request)
        try:
            return JSONResponse(await run_in_threadpool(selfupdate.set_ring, db, data.get("ring"), actor_of(s)))
        except selfupdate.SelfUpdateError as exc:
            raise ApiError(exc.status, exc.message)

    async def api_self_update_retry(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        try:
            return JSONResponse(await run_in_threadpool(selfupdate.retry, db, request.path_params["did"], actor_of(s)))
        except selfupdate.SelfUpdateError as exc:
            raise ApiError(exc.status, exc.message)

    async def api_device_install(request: Request):
        """rc.52: IT installs an IO Store app on this laptop (without the person asking)."""
        s = await need(request, roles=("owner", "approver"), csrf=True)
        data = await read_json(request)
        return JSONResponse(await in_thread(approvals.install_by_it, db, request.path_params["did"], data.get("app_id"),
                                            actor_of(s)))

    async def api_device_bring_back(request: Request):
        s = await need(request, roles=("owner",), csrf=True)
        ok = await run_in_threadpool(agentapi.bring_back, db, request.path_params["did"], actor_of(s))
        if not ok:
            raise ApiError(409, "Only a laptop removed in the admin panel can be brought back (and no other laptop in "
                                "use may have its name).")
        return JSONResponse({"ok": True})

    # ---------------------------------------------------------------- API: the laptop agent
    def agent_error(exc: agentapi.AgentError) -> JSONResponse:
        return JSONResponse(exc.body(), status_code=exc.status)

    async def agent_body(request: Request) -> bytes:
        if "application/json" not in request.headers.get("content-type", ""):
            raise agentapi.AgentError(415, "Send the data as JSON.", "bad_request")
        try:
            return await request.body()
        except BodyTooLarge:
            raise agentapi.AgentError(413, "The request is too large.", "too_large")

    def agent_json(body: bytes) -> dict:
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            raise agentapi.AgentError(400, "The request is not valid JSON.", "bad_request")
        if not isinstance(data, dict):
            raise agentapi.AgentError(400, "The request must be a JSON object.", "bad_request")
        return data

    async def api_agent_register(request: Request):
        address = client_address(request, cfg)
        if register_limiter.blocked(address):
            return JSONResponse({"error": "Too many failed registrations from this address. Wait 10 minutes.",
                                 "code": "rate_limited"}, status_code=429)
        try:
            data = agent_json(await agent_body(request))
            codes = not await run_in_threadpool(real_server, db, cfg)
            result = await run_in_threadpool(agentapi.register, db, data, address, codes)
        except agentapi.AgentError as exc:
            if exc.code in ("bad_code", "bad_request", "already_active"):
                register_limiter.failed(address)
            return agent_error(exc)
        return JSONResponse(result)

    async def api_agent_join_challenge(request: Request):
        address = client_address(request, cfg)
        if join_limiter.blocked(address):
            return JSONResponse({"error": "Too many tries from this address. Wait 10 minutes.", "code": "rate_limited"},
                                status_code=429)
        join_limiter.failed(address)
        return JSONResponse({"ok": True, "nonce": joining.CHALLENGES.issue(), "seconds": joining.CHALLENGE_SECONDS})

    async def api_agent_join(request: Request):
        address = client_address(request, cfg)
        if join_limiter.blocked(address):
            return JSONResponse({"error": "Too many tries from this address. Wait 10 minutes.", "code": "rate_limited"},
                                status_code=429)
        join_limiter.failed(address)
        try:
            data = agent_json(await agent_body(request))
            status, result = await run_in_threadpool(joining.join, db, cfg, data, address)
        except agentapi.AgentError as exc:
            return agent_error(exc)
        return JSONResponse(result, status_code=status)

    def agent_handler(work):
        async def handler(request: Request):
            address = client_address(request, cfg)
            try:
                body = await agent_body(request)
                path = request.url.path + (("?" + request.url.query) if request.url.query else "")
                device = await run_in_threadpool(agent_auth.verify, request.method, path, request.headers, body, address)
                data = agent_json(body)
                result = await run_in_threadpool(work, device, data, address)
            except agentapi.AgentError as exc:
                return agent_error(exc)
            return JSONResponse(result)
        return handler

    def heartbeat_work(device, data, address):
        old_version = device.get("agent_version") or ""
        answer = agentapi.heartbeat(db, device, data, address, cfg["org_name"])
        try:                                                # rc.51: IO Store updates itself from this server
            selfupdate.after_heartbeat(db, device["id"], old_version, str(data.get("agent_version") or ""))
            upd = selfupdate.offer(db, device["id"])
            if upd:
                answer["self_update"] = upd
        except Exception:  # noqa: BLE001 - never a reason for a heartbeat to fail
            log.exception("The IO Store update could not be offered")
        answer["notice"] = policy.notice_for_agent(cfg)     # what the IO Store app shows when the server is away
        # jobs the agent took before it restarted (and is not doing now) fail at once, with the reason
        approvals.fail_interrupted(db, device["id"], data.get("uptime_seconds"), data.get("busy_job"),
                                   data.get("keep_jobs"))
        try:
            measure = appsizes.to_measure(db, device)       # rc.47: winget apps whose download size is wanted
        except Exception:  # noqa: BLE001 - never a reason for a heartbeat to fail
            log.exception("Download sizes to measure could not be chosen")
            measure = []
        if measure:
            answer["measure"] = measure
        return answer
    api_agent_heartbeat = agent_handler(heartbeat_work)
    api_agent_inventory = agent_handler(lambda device, data, address: agentapi.inventory(db, device, data))
    api_agent_sizes = agent_handler(lambda device, data, address: appsizes.save(db, device, data))
    api_agent_self_update = agent_handler(lambda device, data, address: selfupdate.report(db, device, data, address))
    # rc.50: IO Store is being removed from the laptop (Remove-IOStore.ps1 or the package's uninstall)
    api_agent_goodbye = agent_handler(lambda device, data, address: agentapi.goodbye(db, device, data, address))
    api_agent_events = agent_handler(
        lambda device, data, address: agentapi.agent_events(db, device, data, cfg["org_name"]))

    def agent_call(fn):
        """An agent call that uses the request and approvals rules: their errors become agent answers."""
        def work(device, data, address):
            try:
                return fn(device, data)
            except approvals.RequestError as exc:
                raise agentapi.AgentError(exc.status, exc.message, exc.code)
            except otherapps.OtherAppsError as exc:
                raise agentapi.AgentError(exc.status, exc.message, exc.code)
            except otherupdates.OtherUpdatesError as exc:
                raise agentapi.AgentError(exc.status, exc.message, "refused")
            except iconbank.IconError as exc:
                raise agentapi.AgentError(exc.status, exc.message, "bad_request")
        return work

    api_agent_store = agent_handler(agent_call(lambda device, data: {
        "ok": True, "apps": store.catalog_for_agent(db, device["id"]),
        # the apps that are not in the IO Store: the rule, the held ones, and when this laptop gets each update
        "other_updates": otherupdates.for_laptop(db, device["id"])}))
    api_agent_other_updates = agent_handler(agent_call(
        lambda device, data: otherupdates.ask_from_person(db, device, data)))
    api_agent_icons = agent_handler(agent_call(lambda device, data: iconbank.from_agent(db, device, data)))
    api_agent_request = agent_handler(agent_call(lambda device, data: approvals.create_from_agent(db, device, data,
                                                                                               cfg["org_name"])))
    api_agent_my_requests = agent_handler(agent_call(lambda device, data: approvals.list_for_agent(db, device, data)))
    api_agent_library = agent_handler(agent_call(lambda device, data: approvals.library_for_agent(db, device, data)))
    api_agent_jobs = agent_handler(agent_call(lambda device, data: approvals.jobs_for_device(db, device)))
    api_agent_uninstall = agent_handler(agent_call(lambda device, data: approvals.uninstall_from_agent(db, device, data)))
    api_agent_uninstall_other = agent_handler(agent_call(lambda device, data: otherapps.ask_uninstall(db, device, data)))

    async def api_agent_wait(request: Request):
        """The agent keeps this open; it is answered as soon as something changes for its laptop (live.py)."""
        address = client_address(request, cfg)
        try:
            body = await agent_body(request)
            device = await run_in_threadpool(agent_auth.verify, request.method, request.url.path, request.headers, body,
                                             address)
            data = agent_json(body)
        except agentapi.AgentError as exc:
            return agent_error(exc)
        since = data.get("since") if isinstance(data.get("since"), int) and not isinstance(data.get("since"), bool) else 0
        seconds = data.get("seconds")
        seconds = float(seconds) if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) else live.WAIT_SECONDS
        return JSONResponse(await live.LIVE.wait_device(device["id"], since, str(data.get("epoch") or "")[:40], seconds))

    async def api_agent_request_cancel(request: Request):
        rid = request.path_params["rid"]
        return await agent_handler(agent_call(
            lambda device, data: approvals.cancel_from_agent(db, device, rid, data)))(request)
    api_agent_admin_time = agent_handler(agent_call(lambda device, data: approvals.admin_time_report(db, device, data)))

    async def api_agent_job_result(request: Request):
        jid = request.path_params["jid"]
        return await agent_handler(agent_call(
            lambda device, data: approvals.job_result(db, device, jid, data, cfg["org_name"])))(request)

    async def api_agent_job_waiting(request: Request):
        """The laptop keeps an update until its app is closed (it is open): the job stays open meanwhile."""
        jid = request.path_params["jid"]
        return await agent_handler(agent_call(
            lambda device, data: approvals.job_waiting(db, device, jid, data)))(request)

    async def api_agent_file(request: Request):
        """An installer file, only for a laptop that has an install job using it."""
        address = client_address(request, cfg)
        try:
            body = await agent_body(request)
            device = await run_in_threadpool(agent_auth.verify, request.method, request.url.path, request.headers, body,
                                             address)
            data = agent_json(body)
        except agentapi.AgentError as exc:
            return agent_error(exc)
        sha = str(data.get("sha256") or "").lower()
        allowed = store.SHA_RE.match(sha) and (await run_in_threadpool(approvals.file_allowed, db, device["id"], sha)
                                               or await run_in_threadpool(selfupdate.file_allowed, db, device["id"], sha))
        if not allowed:
            return JSONResponse({"error": "No install job on this laptop uses this file.", "code": "no_file"},
                                status_code=404)
        path = store.file_path(cfg, sha)
        if not path.is_file():
            return JSONResponse({"error": "The installer file is missing on the server.", "code": "no_file"},
                                status_code=404)
        return FileResponse(path, media_type="application/octet-stream", headers={"X-SHA256": sha})

    # ---------------------------------------------------------------- errors
    async def on_api_error(request: Request, exc: ApiError):
        return JSONResponse({"error": exc.message}, status_code=exc.status)

    async def on_body_too_large(request: Request, exc: BodyTooLarge):
        return JSONResponse({"error": "The request is too large."}, status_code=413)

    async def on_http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": exc.detail or "Not found."}, status_code=exc.status_code)
        return HTMLResponse(f"<!doctype html><title>{exc.status_code}</title>"
                            f"<p style='font-family:Segoe UI,sans-serif'>{exc.status_code}: page not found. "
                            "<a href='/'>Go to the admin panel</a></p>", status_code=exc.status_code)

    async def on_crash(request: Request, exc: Exception):
        log.exception("Unexpected error on %s %s", request.method, request.url.path)
        return JSONResponse({"error": "Something went wrong on the server. The details are in the server log."},
                            status_code=500)

    # ---------------------------------------------------------------- start and stop
    @asynccontextmanager
    async def lifespan(app):
        live.LIVE.attach(asyncio.get_running_loop())
        copy = await run_in_threadpool(backup.copy_before_update, cfg, db)
        applied = await run_in_threadpool(db.migrate)
        filled = await run_in_threadpool(alertq.fill, db)       # once: the alerts already in the log
        if filled:
            log.info("Alert list made from the activity log: %d alert(s)", filled)
        closed = await run_in_threadpool(knownaccts.apply_standard, db)    # once: Admin is IT's own account (rc.45)
        if closed:
            await run_in_threadpool(audit.record, db, "SETTINGS_CHANGED",
                                    "Known IT accounts on the laptops: " + ", ".join(knownaccts.STANDARD) +
                                    f" (the standard; {closed} open alert(s) about it resolved)",
                                    actor="IO Store", details={"names": knownaccts.STANDARD, "resolved": closed})
        await run_in_threadpool(load_panel_settings)
        if applied:
            await run_in_threadpool(audit.record, db, "DB_UPDATED", f"Database updated to version {max(applied)}",
                                    details={"applied": applied, "copy_before": copy})
        notifier = sdnotify.Notifier()
        watchdog_task = None
        if start_workers:
            # each background job can be made again: the self-check starts a new one if one stops
            makers = {"alerts": lambda: alerts.AlertWorker(db, cfg), "mail": lambda: mailer.MailWorker(db, cfg),
                      "backup": lambda: backup.BackupScheduler(db, cfg),
                      "housekeeping": lambda: Housekeeping(db, cfg), "graph": lambda: graph.GraphScheduler(db, cfg)}
            factories = {n: (lambda n=n, m=m: _named(m(), n)) for n, m in makers.items()}
            workers.extend(make() for make in factories.values())
            workers.append(selfcheck.SelfCheck(db, cfg, workers, factories))
            for w in workers:
                w.start()
        await run_in_threadpool(audit.record, db, "SERVER_STARTED", f"Server {VERSION} started",
                                details={"base_url": cfg["base_url"], "schema": db.schema_version()})
        log.info("IO Store server %s ready on %s", VERSION, cfg["base_url"])
        if notifier.send("READY=1"):
            log.info("systemd told: ready (watchdog every %.0f s)", notifier.watchdog_seconds)
            watchdog_task = asyncio.create_task(notifier.watchdog(lambda: selfcheck.db_answers(db)))
        try:
            yield
        finally:
            notifier.send("STOPPING=1")
            if watchdog_task is not None:
                watchdog_task.cancel()
            for w in reversed(workers):          # the self-check first, so it starts nothing again while stopping
                w.stop()
            await run_in_threadpool(audit.record, db, "SERVER_STOPPED", f"Server {VERSION} stopped")
            log.info("IO Store server stopped")

    routes = [
        Route("/", page_home, methods=["GET"]),
        Route("/signin", page_signin, methods=["GET"]),
        Route("/favicon.ico", favicon, methods=["GET"]),
        Route("/api/health", api_health, methods=["GET"]),
        Route("/api/auth/login", api_login, methods=["POST"]),
        Route("/api/auth/logout", api_logout, methods=["POST"]),
        Route("/api/auth/me", api_me, methods=["GET"]),
        Route("/api/auth/password", api_password, methods=["POST"]),
        Route("/api/admin/events", api_events, methods=["GET"]),
        Route("/api/admin/activity/laptops", api_activity_laptops, methods=["GET"]),
        Route("/api/admin/alerts", api_alerts, methods=["GET"]),
        Route("/api/admin/alerts/action", api_alerts_action, methods=["POST"]),
        Route("/api/admin/alerts/{aid:int}", api_alert, methods=["GET"]),
        Route("/api/admin/events.csv", api_events_csv, methods=["GET"]),
        Route("/api/admin/it-activity", api_it_activity, methods=["GET"]),
        Route("/api/admin/it-activity.csv", api_it_activity_csv, methods=["GET"]),
        Route("/api/admin/it-activity/sign-out", api_it_activity_sign_out, methods=["POST"]),
        Route("/api/admin/overview", api_overview, methods=["GET"]),
        Route("/api/admin/devices", api_devices, methods=["GET"]),
        Route("/api/admin/devices.csv", api_devices_csv, methods=["GET"]),
        Route("/api/admin/devices/bulk", api_devices_bulk, methods=["POST"]),
        Route("/api/admin/devices/{did:int}", api_device, methods=["GET"]),
        Route("/api/admin/devices/{did:int}/events", api_device_events, methods=["GET"]),
        Route("/api/admin/devices/{did:int}/apps", api_device_apps, methods=["GET"]),
        Route("/api/admin/mdm/{iid:int}", api_mdm_device, methods=["GET"]),
        Route("/api/admin/settings/graph", api_set_graph, methods=["POST"]),
        Route("/api/admin/settings/org", api_set_org, methods=["POST"]),
        Route("/api/admin/settings/backup", api_set_backup, methods=["POST"]),
        Route("/api/admin/settings/microsoft-signin", api_set_ms_signin, methods=["POST"]),
        Route("/api/auth/options", api_auth_options, methods=["GET"]),
        Route("/api/auth/profile", api_profile, methods=["POST"]),
        Route("/api/auth/sessions", api_sessions, methods=["GET"]),
        Route("/api/auth/sessions/end-others", api_sessions_end_others, methods=["POST"]),
        Route("/api/auth/sessions/end", api_sessions_end_one, methods=["POST"]),
        Route("/auth/microsoft/start", auth_ms_start, methods=["GET"]),
        Route("/auth/microsoft/callback", auth_ms_callback, methods=["GET"]),
        Route("/api/admin/settings/graph/test", api_graph_test, methods=["POST"]),
        Route("/api/admin/settings/graph/sync", api_graph_sync, methods=["POST"]),
        Route("/api/admin/settings/graph/remove", api_graph_remove, methods=["POST"]),
        Route("/api/admin/events/verify", api_events_verify, methods=["GET"]),
        Route("/api/admin/settings", api_settings, methods=["GET"]),
        Route("/api/admin/settings/teams", api_set_teams, methods=["POST"]),
        Route("/api/admin/settings/teams/test", api_test_teams, methods=["POST"]),
        Route("/api/admin/settings/mail", api_set_mail, methods=["POST"]),
        Route("/api/admin/settings/mail/test", api_test_mail, methods=["POST"]),
        Route("/api/admin/backup", api_backup_now, methods=["POST"]),
        Route("/api/admin/golive", api_golive, methods=["GET"]),
        Route("/api/admin/golive/{key}", api_golive_tick, methods=["POST"]),
        Route("/api/admin/settings/security", api_set_security, methods=["POST"]),
        Route("/api/admin/settings/known-accounts", api_set_known_accounts, methods=["POST"]),
        Route("/api/admin/settings/panel-networks", api_set_panel_networks, methods=["POST"]),
        Route("/api/admin/events/check-seal", api_events_check_seal, methods=["POST"]),
        Route("/api/admin/settings/offsite", api_set_offsite, methods=["POST"]),
        Route("/api/admin/settings/offsite/key", api_offsite_key, methods=["POST"]),
        Route("/api/admin/settings/offsite/copy", api_offsite_copy, methods=["POST"]),
        Route("/api/admin/settings/retention", api_set_retention, methods=["POST"]),
        Route("/api/admin/settings/summary/send", api_summary_send, methods=["POST"]),
        Route("/api/admin/summary", api_summary, methods=["GET"]),
        Route("/api/admin/people", api_people, methods=["GET"]),
        Route("/api/admin/people.csv", api_people_csv, methods=["GET"]),
        Route("/api/admin/people/{pid:int}", api_person, methods=["GET"]),
        Route("/api/admin/people/{pid:int}/events", api_person_events, methods=["GET"]),
        Route("/api/admin/people/{pid:int}/events.csv", api_person_events_csv, methods=["GET"]),
        Route("/api/admin/people/{pid:int}/admin-time", api_person_admin_time, methods=["POST"]),
        Route("/api/admin/people/{pid:int}/admin-limit", api_person_admin_limit, methods=["POST"]),
        Route("/api/admin/it-users", api_it_users, methods=["GET"]),
        Route("/api/admin/it-users", api_it_user_create, methods=["POST"]),
        Route("/api/admin/it-users/{uid:int}", api_it_user_change, methods=["POST"]),
        Route("/api/admin/enroll-codes", api_codes, methods=["GET"]),
        Route("/api/admin/enroll-codes", api_code_create, methods=["POST"]),
        Route("/api/admin/enroll-codes/{cid:int}/revoke", api_code_revoke, methods=["POST"]),
        Route("/api/admin/joins", api_joins, methods=["GET"]),
        Route("/api/admin/joins/{jid:int}/{what:str}", api_join_decide, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/remove", api_device_remove, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/bring-back", api_device_bring_back, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/install", api_device_install, methods=["POST"]),
        Route("/api/admin/self-update", api_self_update, methods=["GET"]),
        Route(SELF_UPDATE_UPLOAD_PATH, api_self_update_upload, methods=["POST"]),
        Route("/api/admin/self-update/release", api_self_update_release, methods=["POST"]),
        Route("/api/admin/self-update/ring", api_self_update_ring, methods=["POST"]),
        Route("/api/admin/self-update/retry/{did:int}", api_self_update_retry, methods=["POST"]),
        Route("/api/agent/register", api_agent_register, methods=["POST"]),
        Route("/api/agent/join/challenge", api_agent_join_challenge, methods=["POST"]),
        Route("/api/agent/join", api_agent_join, methods=["POST"]),
        Route("/api/agent/heartbeat", api_agent_heartbeat, methods=["POST"]),
        Route("/api/agent/inventory", api_agent_inventory, methods=["POST"]),
        Route("/api/agent/sizes", api_agent_sizes, methods=["POST"]),
        Route("/api/agent/goodbye", api_agent_goodbye, methods=["POST"]),
        Route("/api/agent/self-update", api_agent_self_update, methods=["POST"]),
        Route("/api/agent/events", api_agent_events, methods=["POST"]),
        Route("/api/agent/store", api_agent_store, methods=["POST"]),
        Route("/api/agent/library", api_agent_library, methods=["POST"]),
        Route("/api/agent/requests", api_agent_request, methods=["POST"]),
        Route("/api/agent/my-requests", api_agent_my_requests, methods=["POST"]),
        Route("/api/agent/requests/{rid:int}/cancel", api_agent_request_cancel, methods=["POST"]),
        Route("/api/agent/wait", api_agent_wait, methods=["POST"]),
        Route("/api/admin/live", api_live, methods=["GET"]),
        Route("/api/agent/jobs", api_agent_jobs, methods=["POST"]),
        Route("/api/agent/uninstall", api_agent_uninstall, methods=["POST"]),
        Route("/api/agent/uninstall-other", api_agent_uninstall_other, methods=["POST"]),
        Route("/api/agent/other-updates", api_agent_other_updates, methods=["POST"]),
        Route("/api/agent/icons", api_agent_icons, methods=["POST"]),
        Route("/api/agent/jobs/{jid:int}/result", api_agent_job_result, methods=["POST"]),
        Route("/api/agent/jobs/{jid:int}/waiting", api_agent_job_waiting, methods=["POST"]),
        Route("/api/agent/admin-time", api_agent_admin_time, methods=["POST"]),
        Route("/api/agent/file", api_agent_file, methods=["POST"]),
        Route("/api/admin/store", api_store, methods=["GET"]),
        Route("/api/admin/store/apps", api_store_create, methods=["POST"]),
        Route("/api/admin/store/apps/{aid:int}", api_store_change, methods=["POST"]),
        Route("/api/admin/store/apps/{aid:int}/stage", api_store_stage, methods=["POST"]),
        Route("/api/admin/store/apps/{aid:int}/release", api_store_release, methods=["POST"]),
        Route("/api/admin/settings/updates", api_set_updates, methods=["POST"]),
        Route("/api/admin/updates/check-now", api_updates_check_now, methods=["POST"]),
        Route("/api/admin/other-updates", api_other_updates, methods=["GET"]),
        Route("/api/admin/other-updates/rule", api_other_updates_rule, methods=["POST"]),
        Route("/api/admin/other-updates/hold", api_other_updates_hold, methods=["POST"]),
        Route("/api/admin/other-updates/everywhere", api_other_updates_everywhere, methods=["POST"]),
        Route("/api/admin/other-updates/release", api_other_updates_release, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/other-updates", api_device_other_updates, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/tester", api_device_tester, methods=["POST"]),
        Route(UPLOAD_PATH, api_store_upload, methods=["POST"]),
        Route("/api/admin/store/icons", api_store_icon_upload, methods=["POST"]),
        Route("/api/admin/app-pictures", api_app_picture, methods=["POST"]),
        Route("/store-icons/{sha}", page_store_icon, methods=["GET"]),
        Route("/api/agent/icon", api_agent_icon, methods=["POST"]),
        Route("/api/admin/requests", api_requests, methods=["GET"]),
        Route("/api/admin/requests/{rid:int}/approve", api_request_approve, methods=["POST"]),
        Route("/api/admin/requests/{rid:int}/deny", api_request_deny, methods=["POST"]),
        Route("/api/admin/admin-time", api_admin_time, methods=["GET"]),
        Route("/api/admin/admin-time/{sid:int}/end", api_admin_time_end, methods=["POST"]),
        Route("/api/admin/admin-time/{sid:int}/change", api_admin_time_change, methods=["POST"]),
        Route("/api/admin/settings/admin-time", api_set_admin_rules, methods=["POST"]),
        Route("/api/admin/settings/self-approval", api_set_self_approval, methods=["POST"]),
        Route("/api/admin/settings/requests", api_set_request_rules, methods=["POST"]),
        Route("/api/admin/admin-time/targets", api_admin_time_targets, methods=["GET"]),
        Route("/api/admin/admin-time/give", api_admin_time_give, methods=["POST"]),
        Route("/api/admin/admin-time/end-all", api_admin_time_end_all, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/check", api_device_check, methods=["POST"]),
        Route("/api/admin/devices/{did:int}/uninstall", api_device_uninstall, methods=["POST"]),
        Route("/api/admin/store/known-names", api_store_known_names, methods=["GET"]),
        Route("/api/admin/store/check-laptops", api_store_check_laptops, methods=["GET"]),
        Route("/api/admin/store/check", api_store_check, methods=["POST"]),
        Route("/api/admin/store/apps/{aid:int}/history", api_store_history, methods=["GET"]),
        Route("/api/admin/jobs/{jid:int}", api_job, methods=["GET"]),
        Route("/api/admin/devices/{did:int}/uninstall-other", api_device_uninstall_other, methods=["POST"]),
        Route("/api/admin/settings/other-apps", api_set_other_apps, methods=["POST"]),
        Mount("/assets", app=StaticFiles(directory=str(ASSETS_DIR)), name="assets"),
    ]

    app = Starlette(
        routes=routes,
        lifespan=lifespan,
        exception_handlers={
            ApiError: on_api_error,
            BodyTooLarge: on_body_too_large,
            HTTPException: on_http_error,
            Exception: on_crash,
        },
    )
    app.state.db = db
    app.state.cfg = cfg
    panelnet.GATE.attach(db)
    return SecurityMiddleware(app, cfg)
