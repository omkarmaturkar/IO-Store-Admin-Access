"""Step 2 self-test: checks the running server and the core parts.

    python tests\\selftest_step2.py --base http://127.0.0.1:8600 --data C:\\IOStore\\dev\\data

It makes three temporary IT accounts (selftest-...), uses them, and removes them
at the end. Their sign-ins stay in the activity log, which is expected.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iostore_server import alerts, audit, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database, utc_in  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, bool(ok), detail))
    print(("OK    " if ok else "FAIL  ") + name + (f"  ({detail})" if detail else ""), flush=True)
    return ok


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    """A tiny browser: keeps the session cookie and the CSRF token."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.cookie: str | None = None
        self.csrf: str | None = None
        self.last_set_cookie = ""
        self.opener = urllib.request.build_opener(_NoRedirect)

    def call(self, method: str, path: str, body=None, *, csrf: bool = True, headers: dict | None = None,
             raw: bytes | None = None):
        h = {"Accept": "application/json"}
        data = None
        if raw is not None:
            data = raw
            h["Content-Type"] = "application/json"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/json"
        if self.cookie:
            h["Cookie"] = f"io_session={self.cookie}"
        if csrf and self.csrf:
            h["X-CSRF-Token"] = self.csrf
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            resp = self.opener.open(req, timeout=30)
            status, hdrs, text = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            status, hdrs, text = exc.code, exc.headers, exc.read()
        except (urllib.error.URLError, ConnectionError, OSError) as exc:
            print(f"      (no answer: {exc})")
            return 0, {}, None
        for value in hdrs.get_all("Set-Cookie") or []:
            if value.startswith("io_session="):
                self.last_set_cookie = value
                token = value.split(";", 1)[0].split("=", 1)[1].strip('"')
                self.cookie = token or None
        try:
            js = json.loads(text) if text else None
        except ValueError:
            js = None
        return status, hdrs, js

    def login(self, username: str, password: str):
        status, hdrs, js = self.call("POST", "/api/auth/login", {"username": username, "password": password})
        if status == 200 and js:
            self.csrf = js.get("csrf")
        return status, hdrs, js


class _Receiver(BaseHTTPRequestHandler):
    got: list = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _Receiver.got.append(json.loads(self.rfile.read(length)))
        self.send_response(202)
        self.end_headers()

    def log_message(self, *args):
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8600")
    ap.add_argument("--data", required=True)
    args = ap.parse_args()

    cfg = load(args.data)
    db = Database(cfg)
    tag = secrets.token_hex(3)
    users = {
        "owner": (f"selftest-owner-{tag}", "owner"),
        "viewer": (f"selftest-viewer-{tag}", "viewer"),
        "lock": (f"selftest-lock-{tag}", "approver"),
    }
    pw = {k: "St-" + secrets.token_urlsafe(18) for k in users}
    for k, (name, role) in users.items():
        security.create_user(db, name, f"Self Test {k}", role, pw[k])

    try:
        run_checks(args, cfg, db, users, pw)
    finally:
        with db.tx() as c:
            for name, _ in users.values():
                c.execute("DELETE FROM it_users WHERE username=?", (name,))
        check("Temporary accounts removed", True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"Step 2 self-test: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test",
                 details={"passed": passed, "failed": failed})
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def run_checks(args, cfg, db, users, pw):
    base = args.base.rstrip("/")
    owner_name = users["owner"][0]
    viewer_name = users["viewer"][0]
    lock_name = users["lock"][0]

    # ---------------------------------------------------------------- server answers
    c = Client(base)
    st, _, js = c.call("GET", "/api/health")
    check("Server answers /api/health", st == 200 and js and js.get("ok"), f"version {js.get('version') if js else '?'}")

    st, hdrs, _ = c.call("GET", "/signin")
    csp = hdrs.get("Content-Security-Policy", "")
    check("Sign-in page loads", st == 200)
    check("Safety headers are sent",
          "frame-ancestors 'none'" in csp and hdrs.get("X-Frame-Options") == "DENY"
          and hdrs.get("X-Content-Type-Options") == "nosniff" and hdrs.get("Cache-Control") == "no-store")

    st, hdrs, _ = c.call("GET", "/")
    check("Panel page sends signed-out people to sign-in", st == 303 and hdrs.get("Location", "").endswith("/signin"))

    st, _, _ = c.call("GET", "/assets/logo-white.png")
    check("Logo file is served", st == 200)

    # after an update the browser must load the new panel files, never an old copy it kept
    try:
        with urllib.request.urlopen(c.base + "/signin", timeout=30) as resp:
            st, hdrs, text = resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        st, hdrs, text = 0, {}, ""
    marked = re.findall(r'/assets/(app\.css|signin\.js)\?v=([0-9a-f]{12})"', text)
    st2, h2, _ = c.call("GET", "/assets/app.css")
    check("After an update the browser loads the new panel files (marked with a fingerprint, checked each time)",
          st == 200 and len(marked) == 2 and "no-store" in (hdrs.get("Cache-Control") or "")
          and st2 == 200 and h2.get("Cache-Control") == "no-cache" and bool(h2.get("ETag") or h2.get("etag")),
          f"{marked} / {h2.get('Cache-Control')}")

    st, _, _ = c.call("GET", "/api/auth/me")
    check("Signed-out request is refused (401)", st == 401)

    st, _, js = c.call("GET", "/api/nothing-here")
    check("Unknown address gives 404 as JSON", st == 404 and isinstance(js, dict))

    # ---------------------------------------------------------------- sign-in rules
    st, _, js = c.login(owner_name, "wrong-password-123")
    check("Wrong password is refused", st == 401 and js and js.get("error", "").startswith("Sign-in failed."))

    st, _, _ = c.call("POST", "/api/auth/login", None, raw=b"username=x", headers={"Content-Type": "text/plain"})
    check("Sign-in without JSON is refused (415)", st == 415)

    st, _, _ = c.call("POST", "/api/auth/login", {"username": owner_name, "password": pw["owner"]},
                      headers={"Origin": "https://evil.example.com"})
    check("Sign-in from another website is refused (403)", st == 403)

    st, _, _ = c.call("POST", "/api/auth/login", None, raw=b"{}",
                      headers={"Content-Length": str(2 * 1024 * 1024)})
    check("Very large request is refused (413)", st == 413)

    st, _, js = c.login(owner_name, pw["owner"])
    sc = c.last_set_cookie.lower()
    check("Right password signs in", st == 200 and c.cookie is not None and js.get("user", {}).get("role") == "owner")
    check("Session cookie is HttpOnly and SameSite=Strict", "httponly" in sc and "samesite=strict" in sc)

    st, _, js = c.call("GET", "/api/auth/me")
    check("Signed-in request works", st == 200 and js["user"]["username"] == owner_name)

    # ---------------------------------------------------------------- activity log
    st, _, js = c.call("GET", "/api/admin/events?limit=50")
    types = [e["type"] for e in (js or {}).get("events", [])]
    check("Activity log shows the sign-in", st == 200 and "IT_SIGNIN" in types and "IT_SIGNIN_FAILED" in types)

    st, _, js = c.call("GET", "/api/admin/events/verify")
    check("Activity log chain is whole", st == 200 and js and js.get("ok"), f"{(js or {}).get('checked')} events")

    raw_db = Database(cfg)
    try:
        with raw_db.tx() as raw:
            raw.execute("UPDATE events SET summary='changed' WHERE seq=1")
        changed = True
    except Exception as exc:  # noqa: BLE001 - the database's own refusal
        changed = "cannot be changed" not in str(exc)
    try:
        with raw_db.tx() as raw:
            raw.execute("DELETE FROM events WHERE seq=1")
        deleted = True
    except Exception as exc:  # noqa: BLE001
        deleted = "cannot be deleted" not in str(exc)
    check("Database refuses to change or delete log rows", not changed and not deleted)

    # ---------------------------------------------------------------- owner settings and backup
    st, _, js = c.call("GET", "/api/admin/settings")
    check("Owner can open settings", st == 200 and "teams" in (js or {}))

    st, _, js = c.call("POST", "/api/admin/settings/teams", {"url": "https://evil.example.com/hook"})
    check("A non-Teams link is refused", st == 400)

    st, _, _ = c.call("POST", "/api/admin/backup", {}, csrf=False)
    check("Change without the page token is refused (403)", st == 403)

    st, _, js = c.call("POST", "/api/admin/backup", {})
    made = Path(cfg.backup_dir) / (js or {}).get("file", "missing")
    check("Backup is made and checked", st == 200 and made.exists() and Path(str(made) + ".sha256").exists(),
          (js or {}).get("file", ""))

    # ---------------------------------------------------------------- roles
    v = Client(base)
    st, _, _ = v.login(viewer_name, pw["viewer"])
    check("Viewer can sign in", st == 200)
    st, _, _ = v.call("GET", "/api/admin/settings")
    check("Viewer cannot open owner settings (403)", st == 403)
    st, _, _ = v.call("GET", "/api/admin/events?limit=5")
    check("Viewer can read the activity log", st == 200)

    # ---------------------------------------------------------------- lock after wrong passwords
    lk = Client(base)
    statuses = [lk.login(lock_name, f"bad-password-{i}-xyz")[0] for i in range(int(cfg["login_max_failures"]))]
    st, _, js = lk.login(lock_name, pw["lock"])
    with db.conn() as conn:
        locked = conn.execute("SELECT locked_until FROM it_users WHERE username=?", (lock_name,)).fetchone()[0]
    check("Account locks after repeated wrong passwords (the page says only: Sign-in failed, also for the right password)",
          bool(locked) and statuses[-1] == 401 and st == 401 and (js or {}).get("error", "").startswith("Sign-in failed."),
          f"answers {statuses + [st]}, locked until {locked}")

    # ---------------------------------------------------------------- idle sign-out
    result = security.sign_in(db, cfg, security.AddressLimiter(), viewer_name, pw["viewer"], "selftest", "selftest")
    with db.tx() as conn:
        conn.execute("UPDATE sessions SET last_seen_utc=? WHERE token_hash=?",
                     (utc_in(minutes=-(int(cfg["session_idle_minutes"]) + 1)), security.token_hash(result.token)))
    check("Idle session is signed out", security.session_for(db, cfg, result.token) is None,
          f"after {cfg['session_idle_minutes']} minutes")

    # ---------------------------------------------------------------- sign-out
    st, _, _ = c.call("POST", "/api/auth/logout", {}, csrf=False)
    check("Sign-out without the page token is refused (403)", st == 403)
    st, _, _ = c.call("POST", "/api/auth/logout", {})
    check("Sign-out works", st == 200)
    st, _, _ = c.call("GET", "/api/auth/me")
    check("After sign-out the session no longer works", st == 401)

    # ---------------------------------------------------------------- passwords
    h = security.hash_password("Correct-Horse-42")
    check("Password hashing works", security.verify_password("Correct-Horse-42", h)
          and not security.verify_password("Correct-Horse-43", h) and h.startswith("scrypt$"))
    check("Short passwords are refused", security.password_problem("short") is not None)

    # ---------------------------------------------------------------- Teams message format
    check("Teams link check accepts Workflows links",
          alerts.webhook_problem("https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual") is None
          and alerts.webhook_problem("https://x.environment.api.powerplatform.com/powerautomate/abc") is None)
    check("Teams link check refuses other links",
          alerts.webhook_problem("https://evil.example.com/x") is not None
          and alerts.webhook_problem("http://prod-01.westus.logic.azure.com/x") is not None)

    _Receiver.got = []
    srv = HTTPServer(("127.0.0.1", 0), _Receiver)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    msg = alerts.build_message("Self-test alert", "Only a test.", [("Laptop", "IOTPL000PC000")], severity="alert")
    ok, info = alerts.post_json(f"http://127.0.0.1:{srv.server_address[1]}/hook", msg, timeout=10, local_ok=True)
    srv.server_close()
    got = _Receiver.got[0] if _Receiver.got else {}
    att = (got.get("attachments") or [{}])[0]
    check("Teams message is sent in the Workflows card format",
          ok and att.get("contentType") == "application/vnd.microsoft.card.adaptive"
          and att.get("content", {}).get("type") == "AdaptiveCard", info)


if __name__ == "__main__":
    sys.exit(main())
