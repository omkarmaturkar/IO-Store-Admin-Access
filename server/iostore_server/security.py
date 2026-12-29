"""Passwords, IT accounts, sign-in sessions and sign-in limits.

Passwords are stored only as scrypt hashes (built into Python). A browser
session is a random cookie; the database keeps only its SHA-256 hash, so a copy
of the database cannot be used to sign in.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import re
import secrets
import threading
import time

from .db import Database, now_utc, parse_utc, utc_in

ROLES = ("owner", "approver", "viewer")
ROLE_TEXT = {"owner": "IT owner", "approver": "IT approver", "viewer": "IT viewer"}

# scrypt cost: about 32 MB of memory per hash, which makes guessing slow.
_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
MIN_PASSWORD = 12


class AuthError(Exception):
    """A sign-in problem that can be shown to the person signing in. reason: what really happened, for the activity
    log only (IT sees it there; the page shows the message)."""

    def __init__(self, message: str, status: int = 401, code: str = "", reason: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code
        self.reason = reason or message


# rc.47: every refused password sign-in shows this one text, with the same answer code, whatever the reason (no
# such account, wrong password, the account locked, turned off or Microsoft only), so nobody learns from the page
# which usernames exist. The activity log keeps the real reason for IT.
SIGNIN_FAILED = ("Sign-in failed. The username or password may be wrong, the account may be locked for a few "
                 "minutes after many tries, or it may sign in with Microsoft only.")


# --------------------------------------------------------------------------- passwords
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
                            p=_SCRYPT_P, maxmem=_SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if kind != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        got = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p),
                             maxmem=_SCRYPT_MAXMEM, dklen=len(expected))
        return hmac.compare_digest(got, expected)
    except Exception:
        return False


# Stored in place of a password hash for accounts made at their first Microsoft sign-in: it never matches.
NO_PASSWORD = "!microsoft-only"

# A ready-made hash used when the username does not exist, so a wrong username
# takes as long as a wrong password (nobody can find usernames by timing).
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def password_problem(password: str, username: str = "") -> str | None:
    """Why a new password is not good enough, or None when it is fine."""
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    if len(password) > 256:
        return "Use at most 256 characters."
    if username and username.lower() in password.lower():
        return "Do not put the username in the password."
    if len(set(password)) < 5:
        return "Use more different characters."
    return None


# --------------------------------------------------------------------------- IT accounts
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,100}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def user_public(row) -> dict:
    keys = row.keys()
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "email": (row["email"] if "email" in keys else None) or "",
        "role": row["role"],
        "role_text": ROLE_TEXT.get(row["role"], row["role"]),
        "active": bool(row["active"]),
        "password_login": bool(row["password_login"]) if "password_login" in keys else True,
        "microsoft_linked": bool(row["entra_oid"]) if "entra_oid" in keys else False,
        "last_login_utc": row["last_login_utc"],
        "created_utc": row["created_utc"],
        "pw_changed_utc": row["pw_changed_utc"],
        "locked": bool(row["locked_until"] and row["locked_until"] > now_utc()),
    }


def _check_username(username: str) -> str:
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValueError("The username must be 1 to 64 letters, digits, dots, dashes or underscores, "
                         "with no spaces (for example it.admin).")
    return username


def _check_email(email: str | None) -> str:
    email = (email or "").strip().lower()
    if email and not EMAIL_RE.match(email):
        raise ValueError("The work email must look like name@infoorigin.com.")
    return email


def create_user(db: Database, username: str, display_name: str, role: str, password: str = "",
                email: str = "", password_login: bool = True) -> int:
    """Make an IT account. With password_login False the account signs in with Microsoft only."""
    username = username.strip()
    display_name = display_name.strip()[:100] or username
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    if not username or len(username) > 64 or any(ch.isspace() for ch in username):
        raise ValueError("username must be 1 to 64 characters, without spaces")
    email = _check_email(email)
    if password_login:
        problem = password_problem(password, username)
        if problem:
            raise ValueError(problem)
    elif not email:
        raise ValueError("An account that signs in with Microsoft only needs a work email.")
    pw = password if password_login else secrets.token_urlsafe(48)   # a password nobody knows
    with db.tx() as c:
        if c.execute("SELECT 1 FROM it_users WHERE username=?", (username,)).fetchone():
            raise ValueError(f"The username {username} already exists.")
        if email and c.execute("SELECT 1 FROM it_users WHERE lower(email)=?", (email,)).fetchone():
            raise ValueError(f"Another IT account already uses {email}.")
        now = now_utc()
        cur = c.execute(
            "INSERT INTO it_users(username, display_name, role, pw_hash, created_utc, pw_changed_utc, email, "
            "password_login, updated_utc) VALUES(?,?,?,?,?,?,?,?,?)",
            (username, display_name, role, hash_password(pw), now, now, email or None,
             1 if password_login else 0, now),
        )
        return int(cur.lastrowid)


def has_owner(db: Database) -> bool:
    with db.conn() as c:
        return c.execute("SELECT 1 FROM it_users WHERE role='owner' AND active=1").fetchone() is not None


def list_users(db: Database) -> list[dict]:
    with db.conn() as c:
        return [user_public(r) for r in c.execute("SELECT * FROM it_users ORDER BY active DESC, display_name")]


def update_user(db: Database, user_id: int, by_user_id: int, role: str | None = None,
                active: bool | None = None, display_name: str | None = None, username: str | None = None,
                email: str | None = None, password_login: bool | None = None) -> dict:
    """Change an IT account. Rules that keep the panel reachable:
    - you cannot turn off your own account or change your own role;
    - there is always at least one active IT owner;
    - at least one active IT owner can sign in with a password (the way in if Microsoft is down).
    A changed work email unlinks the Microsoft account, so the new one must sign in to link again.
    """
    if role is not None and role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    with db.tx() as c:
        row = c.execute("SELECT * FROM it_users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("This IT account does not exist.")
        if user_id == by_user_id and (active is False or (role is not None and role != row["role"])):
            raise ValueError("You cannot turn off or change the role of your own account.")
        new_role = role if role is not None else row["role"]
        new_active = (1 if active else 0) if active is not None else row["active"]
        new_pw_login = (1 if password_login else 0) if password_login is not None else row["password_login"]
        new_name = (display_name or "").strip()[:100] or row["display_name"]
        if row["entra_oid"] and new_name != row["display_name"]:
            raise ValueError("The full name of an account linked to Microsoft comes from Entra ID. Change it there; "
                             "the panel takes it at the next Microsoft sign-in.")
        new_username = _check_username(username) if username is not None else row["username"]
        new_email = _check_email(email) if email is not None else (row["email"] or "")
        if new_username.lower() != row["username"].lower() and c.execute(
                "SELECT 1 FROM it_users WHERE username=? AND id<>?", (new_username, user_id)).fetchone():
            raise ValueError(f"The username {new_username} is already used by another IT account.")
        if new_email and c.execute("SELECT 1 FROM it_users WHERE lower(email)=? AND id<>?",
                                   (new_email, user_id)).fetchone():
            raise ValueError(f"Another IT account already uses {new_email}.")
        if not new_pw_login and not new_email:
            raise ValueError("An account that signs in with Microsoft only needs a work email.")
        others = c.execute("SELECT role, active, password_login FROM it_users WHERE id<>?", (user_id,)).fetchall()
        owners = sum(1 for o in others if o["role"] == "owner" and o["active"])
        pw_owners = sum(1 for o in others if o["role"] == "owner" and o["active"] and o["password_login"])
        if new_role == "owner" and new_active:
            owners += 1
            if new_pw_login:
                pw_owners += 1
        if owners < 1:
            raise ValueError("There must always be at least one active IT owner.")
        if pw_owners < 1:
            raise ValueError("At least one active IT owner must be able to sign in with a password, "
                             "so the panel can be reached if Microsoft sign-in is not working.")
        oid = row["entra_oid"] if new_email == (row["email"] or "") else None
        c.execute("UPDATE it_users SET role=?, active=?, display_name=?, username=?, email=?, password_login=?, "
                  "entra_oid=?, updated_utc=? WHERE id=?",
                  (new_role, new_active, new_name, new_username, new_email or None, new_pw_login, oid, now_utc(),
                   user_id))
        if not new_active:
            c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        elif not new_pw_login:
            c.execute("DELETE FROM sessions WHERE user_id=? AND method='password'", (user_id,))
        changed = c.execute("SELECT * FROM it_users WHERE id=?", (user_id,)).fetchone()
    return user_public(changed)


def update_profile(db: Database, user_id: int, display_name: str, username: str, email: str,
                   current_password: str) -> dict:
    """Someone changes their own name, username or work email."""
    with db.conn() as c:
        row = c.execute("SELECT * FROM it_users WHERE id=?", (user_id,)).fetchone()
    if not row:
        raise AuthError("This IT account does not exist.", 404)
    sensitive = (username.strip().lower() != row["username"].lower()
                 or _check_email(email) != (row["email"] or "").lower())
    if sensitive and row["password_login"]:
        if not current_password or not verify_password(current_password, row["pw_hash"]):
            raise AuthError("Type your current password to change your username or work email.", 400)
    try:
        return update_user(db, user_id, user_id, display_name=display_name, username=username, email=email)
    except ValueError as exc:
        raise AuthError(str(exc), 400)


def admin_set_password(db: Database, user_id: int, new: str) -> str:
    """An owner sets a new password for another IT account. Returns the username."""
    with db.conn() as c:
        row = c.execute("SELECT * FROM it_users WHERE id=?", (user_id,)).fetchone()
    if not row:
        raise ValueError("This IT account does not exist.")
    problem = password_problem(new, row["username"])
    if problem:
        raise ValueError(problem)
    with db.tx() as c:
        c.execute("UPDATE it_users SET pw_hash=?, pw_changed_utc=?, failed_count=0, locked_until=NULL WHERE id=?",
                  (hash_password(new), now_utc(), user_id))
        c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return row["username"]


def change_password(db: Database, user_id: int, current: str, new: str) -> None:
    with db.conn() as c:
        row = c.execute("SELECT * FROM it_users WHERE id=?", (user_id,)).fetchone()
    if row and not row["password_login"]:
        raise AuthError("This account signs in with Microsoft only, so it has no password to change.", 400)
    if not row or not verify_password(current, row["pw_hash"]):
        raise AuthError("The current password is not right.", 400)
    problem = password_problem(new, row["username"])
    if problem:
        raise AuthError(problem, 400)
    if verify_password(new, row["pw_hash"]):
        raise AuthError("The new password must be different.", 400)
    with db.tx() as c:
        c.execute("UPDATE it_users SET pw_hash=?, pw_changed_utc=? WHERE id=?",
                  (hash_password(new), now_utc(), user_id))


# --------------------------------------------------------------------------- sign-in limits per address
class AddressLimiter:
    """At most `limit` failed sign-ins per address in `window` seconds."""

    def __init__(self, limit: int = 20, window: int = 600):
        self.limit = limit
        self.window = window
        self._fails: dict[str, collections.deque] = {}
        self._lock = threading.Lock()

    def blocked(self, address: str) -> bool:
        with self._lock:
            q = self._fails.get(address)
            if not q:
                return False
            cutoff = time.monotonic() - self.window
            while q and q[0] < cutoff:
                q.popleft()
            return len(q) >= self.limit

    def failed(self, address: str) -> None:
        with self._lock:
            self._fails.setdefault(address, collections.deque()).append(time.monotonic())

    def clear(self, address: str) -> None:
        with self._lock:
            self._fails.pop(address, None)


# --------------------------------------------------------------------------- sessions
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SignInResult:
    def __init__(self, user: dict, token: str, csrf: str):
        self.user = user
        self.token = token
        self.csrf = csrf


def sign_in(db: Database, cfg, limiter: AddressLimiter, username: str, password: str,
            address: str, user_agent: str) -> SignInResult:
    """Check a username and password. Raises AuthError with a message to show."""
    username = (username or "").strip()
    if limiter.blocked(address):
        raise AuthError("Too many failed sign-ins from this computer. Wait 10 minutes.", 429,
                        reason="too many failed sign-ins from this address")

    def refused(reason: str, code: str = "") -> AuthError:
        limiter.failed(address)          # every refusal counts the same, so the address limit tells nothing either
        return AuthError(SIGNIN_FAILED, 401, code, reason)

    if not username or not password or len(password) > 256:
        raise refused("username or password missing or too long")

    with db.conn() as c:
        row = c.execute("SELECT * FROM it_users WHERE username=?", (username,)).fetchone()

    if row is None:
        verify_password(password, _DUMMY_HASH)
        raise refused("no IT account has this username")

    locked_until = parse_utc(row["locked_until"])
    if locked_until and locked_until > parse_utc(now_utc()):
        verify_password(password, _DUMMY_HASH)
        raise refused("the account is locked for a few minutes after too many wrong passwords", "locked")

    if not verify_password(password, row["pw_hash"]):
        fails = int(row["failed_count"]) + 1
        lock = None
        if fails >= int(cfg["login_max_failures"]):
            lock = utc_in(minutes=int(cfg["login_lock_minutes"]))
            fails = 0
        with db.tx() as c:
            c.execute("UPDATE it_users SET failed_count=?, locked_until=COALESCE(?, locked_until) WHERE id=?",
                      (fails, lock, row["id"]))
        if lock:
            raise refused(f"wrong password; the account is now locked for {cfg['login_lock_minutes']} minutes",
                          "now_locked")
        raise refused("wrong password")

    if not row["active"]:
        raise refused("the account is turned off", "turned_off")
    if not row["password_login"]:
        raise refused("the account signs in with Microsoft only", "microsoft_only")

    limiter.clear(address)
    return _new_session(db, cfg, row, "password", address, user_agent)


def _new_session(db: Database, cfg, row, method: str, address: str, user_agent: str) -> SignInResult:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = now_utc()
    with db.tx() as c:
        c.execute("UPDATE it_users SET failed_count=0, locked_until=NULL, last_login_utc=? WHERE id=?",
                  (now, row["id"]))
        c.execute(
            "INSERT INTO sessions(token_hash, user_id, csrf, created_utc, last_seen_utc, expires_utc, ip, user_agent, "
            "method) VALUES(?,?,?,?,?,?,?,?,?)",
            (token_hash(token), row["id"], csrf, now, now,
             utc_in(hours=int(cfg["session_max_hours"])), address[:64], (user_agent or "")[:200], method),
        )
        fresh = c.execute("SELECT * FROM it_users WHERE id=?", (row["id"],)).fetchone()
    return SignInResult(user_public(fresh), token, csrf)


def _free_username(c, email: str, name: str) -> str:
    """A username for an account made at its first Microsoft sign-in: the part of the email before @."""
    base = re.sub(r"[^A-Za-z0-9._-]", "", email.split("@")[0]).strip("._-").lower()[:56]
    if not base:
        base = re.sub(r"[^A-Za-z0-9]", "", name).lower()[:56] or "it.user"
    candidate, n = base, 2
    while c.execute("SELECT 1 FROM it_users WHERE lower(username)=?", (candidate.lower(),)).fetchone():
        candidate, n = f"{base}{n}", n + 1
    return candidate


class MicrosoftSignIn(SignInResult):
    def __init__(self, result: SignInResult, created: bool, changes: dict):
        super().__init__(result.user, result.token, result.csrf)
        self.created = created
        self.changes = changes


def sign_in_microsoft(db: Database, cfg, oid: str, emails: list[str], name: str, address: str,
                      user_agent: str) -> MicrosoftSignIn:
    """Sign in with a Microsoft work account that msauth has checked (right tenant, in the access group).

    The IT account is found by its linked Microsoft account, then by work email. Someone in the access
    group who has no IT account yet gets one now, as IT viewer (an IT owner can give a higher role).
    For a linked account, Entra ID decides the full name and work email: they are updated here.
    """
    emails = [e.strip().lower() for e in emails if e and "@" in e and EMAIL_RE.match(e.strip())]
    name = (name or "").strip()[:100]
    created = False
    changes: dict = {}
    now = now_utc()
    with db.tx() as c:
        row = c.execute("SELECT * FROM it_users WHERE entra_oid=?", (oid,)).fetchone()
        if row is None:
            for e in emails:
                row = c.execute("SELECT * FROM it_users WHERE lower(email)=?", (e,)).fetchone()
                if row is not None:
                    break
        if row is not None and row["entra_oid"] and row["entra_oid"] != oid:
            raise AuthError("This Microsoft account is not the one linked to the IT account.", 403, "ms_mismatch")
        if row is None:
            if not emails:
                raise AuthError("Microsoft did not send a work email for this account.", 403, "ms_failed")
            username = _free_username(c, emails[0], name)
            uid = c.execute(
                "INSERT INTO it_users(username, display_name, role, pw_hash, active, created_utc, pw_changed_utc, email, "
                "entra_oid, password_login, updated_utc) VALUES(?,?,?,?,1,?,?,?,?,0,?)",
                (username, name or emails[0].split("@")[0], "viewer", NO_PASSWORD, now, now, emails[0], oid,
                 now)).lastrowid
            row = c.execute("SELECT * FROM it_users WHERE id=?", (uid,)).fetchone()
            created = True
        if not row["active"]:
            raise AuthError("This account is turned off. Ask the IT owner.", 403, "ms_turned_off")
        if not created:
            new_name = name or row["display_name"]
            new_email = row["email"] or ""
            if emails and emails[0] != new_email and not c.execute(
                    "SELECT 1 FROM it_users WHERE lower(email)=? AND id<>?", (emails[0], row["id"])).fetchone():
                new_email = emails[0]
            if not row["entra_oid"]:
                changes["linked"] = True
            if new_name != row["display_name"]:
                changes["display_name"] = [row["display_name"], new_name]
            if new_email != (row["email"] or ""):
                changes["email"] = [row["email"] or "", new_email]
            if changes:
                c.execute("UPDATE it_users SET entra_oid=?, display_name=?, email=?, updated_utc=? WHERE id=?",
                          (oid, new_name, new_email or None, now, row["id"]))
                row = c.execute("SELECT * FROM it_users WHERE id=?", (row["id"],)).fetchone()
    return MicrosoftSignIn(_new_session(db, cfg, row, "microsoft", address, user_agent), created, changes)


def end_sessions_of_gone_accounts(db: Database, users: list[dict]) -> list[dict]:
    """After Entra ID is read: end the panel sign-ins of linked IT accounts whose Microsoft account was
    turned off or deleted. Returns the accounts whose sign-ins were ended."""
    if not users:  # nothing was read: never act on an empty answer
        return []
    state = {str(u.get("id") or ""): u.get("accountEnabled") for u in users if u.get("id")}
    ended = []
    with db.tx() as c:
        for r in c.execute("SELECT id, username, display_name, entra_oid FROM it_users WHERE entra_oid IS NOT NULL "
                           "AND entra_oid <> ''").fetchall():
            if r["entra_oid"] in state and state[r["entra_oid"]] is not False:
                continue
            n = c.execute("DELETE FROM sessions WHERE user_id=?", (r["id"],)).rowcount
            if n:
                ended.append({"id": r["id"], "username": r["username"], "display_name": r["display_name"],
                              "sessions": n, "why": "turned off" if r["entra_oid"] in state else "deleted"})
    return ended


REF_LEN = 16          # a sign-in's reference: the start of its token's SHA-256 (the token itself is never shown)


def session_ref(th: str) -> str:
    return str(th or "")[:REF_LEN]


def list_sessions(db: Database, user_id: int, current_token: str | None) -> list[dict]:
    current = token_hash(current_token) if current_token else ""
    with db.conn() as c:
        rows = c.execute("SELECT * FROM sessions WHERE user_id=? ORDER BY last_seen_utc DESC", (user_id,)).fetchall()
    return [{"started_utc": r["created_utc"], "last_seen_utc": r["last_seen_utc"], "ip": r["ip"],
             "browser": _browser(r["user_agent"] or ""), "method": r["method"], "current": r["token_hash"] == current,
             "ref": session_ref(r["token_hash"])}
            for r in rows]


def end_session_by_ref(db: Database, ref: str, user_id: int | None = None) -> dict | None:
    """End one sign-in by its reference (rc.47: Sign out on one device). user_id: only that account's sign-ins (a
    person's own list); None: any account's (an IT owner, IT activity). Returns what was ended, or None."""
    ref = str(ref or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{%d}" % REF_LEN, ref):
        return None
    with db.tx() as c:
        sql = ("SELECT s.token_hash, s.ip, s.user_agent, s.user_id, u.username, u.display_name FROM sessions s "
               "JOIN it_users u ON u.id = s.user_id WHERE s.token_hash LIKE ?")
        args: list = [ref + "%"]
        if user_id is not None:
            sql += " AND s.user_id=?"
            args.append(user_id)
        rows = c.execute(sql, tuple(args)).fetchall()
        if len(rows) != 1:
            return None
        r = rows[0]
        c.execute("DELETE FROM sessions WHERE token_hash=?", (r["token_hash"],))
    return {"user_id": r["user_id"], "username": r["username"], "name": r["display_name"], "address": r["ip"] or "",
            "browser": _browser(r["user_agent"] or "")}


def _browser(ua: str) -> str:
    name = "Edge" if "Edg/" in ua else "Chrome" if "Chrome/" in ua else "Firefox" if "Firefox/" in ua \
        else "Safari" if "Safari/" in ua else "Other browser"
    system = "Windows" if "Windows" in ua else "Mac" if "Mac OS" in ua else "Linux" if "Linux" in ua else ""
    return f"{name} on {system}" if system else name


def session_for(db: Database, cfg, token: str | None, touch: bool = True) -> dict | None:
    """The signed-in person for a session cookie, or None when it is missing, ended or idle too long."""
    if not token or len(token) > 200:
        return None
    th = token_hash(token)
    with db.conn() as c:
        row = c.execute(
            "SELECT s.token_hash, s.csrf, s.created_utc AS s_created, s.last_seen_utc, s.expires_utc, s.method, u.* "
            "FROM sessions s JOIN it_users u ON u.id = s.user_id WHERE s.token_hash=?",
            (th,),
        ).fetchone()
    if row is None:
        return None
    now = parse_utc(now_utc())
    idle_limit = int(cfg["session_idle_minutes"]) * 60
    last_seen = parse_utc(row["last_seen_utc"])
    if (not row["active"] or parse_utc(row["expires_utc"]) <= now
            or (now - last_seen).total_seconds() > idle_limit):
        end_session(db, token)
        return None
    if touch and (now - last_seen).total_seconds() >= 30:
        with db.tx() as c:
            c.execute("UPDATE sessions SET last_seen_utc=? WHERE token_hash=?", (now_utc(), th))
    info = user_public(row)
    info["csrf"] = row["csrf"]
    info["session_started_utc"] = row["s_created"]
    info["method"] = row["method"]
    return info


def end_session(db: Database, token: str | None) -> None:
    if not token:
        return
    with db.tx() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))


def end_other_sessions(db: Database, user_id: int, keep_token: str | None) -> None:
    """End every session of this account except the one in use (after a password change)."""
    keep = token_hash(keep_token) if keep_token else ""
    with db.tx() as c:
        c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, keep))


def end_user_sessions(db: Database, user_id: int) -> None:
    with db.tx() as c:
        c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def remove_old_sessions(db: Database, cfg) -> int:
    idle_cutoff = utc_in(minutes=-int(cfg["session_idle_minutes"]))
    with db.tx() as c:
        cur = c.execute("DELETE FROM sessions WHERE expires_utc <= ? OR last_seen_utc <= ?",
                        (now_utc(), idle_cutoff))
        return cur.rowcount


def csrf_ok(session: dict, header_value: str | None) -> bool:
    return bool(header_value) and hmac.compare_digest(session["csrf"], header_value)
