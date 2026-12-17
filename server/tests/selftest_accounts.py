"""Self-test: organization settings, IT accounts that belong to the organization, and
Microsoft sign-in (with a pretend Microsoft on this computer).

    python tests\\selftest_accounts.py --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data

Runs against the DEMO server only. Starts a pretend Microsoft sign-in on port 8696.
Everything it changes is put back at the end.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import re
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, security  # noqa: E402
from iostore_server.msauth import ACCESS_ROLE  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client, check  # noqa: E402

PORT = 8696
GRAPH_STATE = ("graph_last_sync_utc", "graph_last_result", "graph_last_error", "graph_last_error_utc",
               "graph_last_error_net", "graph_error_since_utc")
TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CLIENT_ID = "12121212-3434-5656-7878-909090909090"
SECRET = "Ms~" + secrets.token_urlsafe(30)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Fake:
    claims: dict = {}
    challenge = ""
    code = "pretend-code"
    users: list = []  # what the pretend Entra ID answers for /v1.0/users


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        get = lambda k: form.get(k, [""])[0]  # noqa: E731
        if self.path != f"/{TENANT}/oauth2/v2.0/token" or get("client_secret") != SECRET:
            return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret."})
        if get("grant_type") == "client_credentials":
            return self._send(200, {"access_token": "pretend-app-token", "token_type": "Bearer", "expires_in": 3600})
        if get("grant_type") != "authorization_code" or get("code") != Fake.code:
            return self._send(400, {"error": "invalid_grant", "error_description": "AADSTS70008: The code has expired."})
        if b64url(hashlib.sha256(get("code_verifier").encode()).digest()) != Fake.challenge:
            return self._send(400, {"error": "invalid_grant", "error_description": "AADSTS501481: PKCE check failed."})
        token = ".".join([b64url(b'{"alg":"RS256","typ":"JWT"}'), b64url(json.dumps(Fake.claims).encode()), "c2ln"])
        return self._send(200, {"id_token": token, "access_token": "x", "token_type": "Bearer", "expires_in": 3600})

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer pretend-app-token":
            return self._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
        if self.path.startswith("/v1.0/deviceManagement/managedDevices"):
            return self._send(200, {"value": []})
        if self.path.startswith("/v1.0/users"):
            return self._send(200, {"value": Fake.users})
        return self._send(404, {"error": {"code": "NotFound"}})


def raw_get(host: str, port: int, path: str, cookie: str = "") -> tuple[int, dict, str]:
    """GET as a browser at http://<host>:<port> would. Always connects to 127.0.0.1 (the server listens there)
    and sends the host name in the Host header, so 'localhost' needs no name lookup."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Host": f"{host}:{port}"}
    if cookie:
        headers["Cookie"] = cookie
    conn.request("GET", path, headers=headers)
    r = conn.getresponse()
    headers = {k.lower(): v for k, v in r.getheaders()}
    cookies = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    headers["set-cookie-all"] = cookies
    body = r.read().decode("utf-8", "replace")
    conn.close()
    return r.status, headers, body


def cookie_value(headers: dict, name: str) -> str:
    for c in headers.get("set-cookie-all", []):
        m = re.match(rf"{name}=([^;]*)", c)
        if m and m.group(1) not in ("", '""'):
            return m.group(1)
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8601")
    ap.add_argument("--data", required=True)
    args = ap.parse_args()
    cfg = load(args.data)
    db = Database(cfg)
    with db.conn() as c:
        row = c.execute("SELECT value FROM meta WHERE key='demo'").fetchone()
    if not (row and row["value"] == "1"):
        print("This self-test only runs against the demo data.")
        return 2
    if db.get_setting("graph_tenant_id"):
        print("Microsoft Graph is set up on the demo server. Remove it there (Settings), then run again.")
        return 2
    base = args.base.rstrip("/")
    port = urllib.parse.urlsplit(base).port

    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    db.set_setting("graph_login_base", f"http://127.0.0.1:{PORT}", "self-test")
    db.set_setting("graph_api_base", f"http://127.0.0.1:{PORT}", "self-test")

    tag = secrets.token_hex(3)
    made = []
    saved_intune = None
    saved_graph_state: dict = {}

    def user(name, role, **kw):
        pw = kw.pop("password", "St-" + secrets.token_urlsafe(18))
        uid = security.create_user(db, name, kw.pop("display", name), role, pw, **kw)
        made.append(uid)
        return uid, pw

    owner_id, owner_pw = user(f"selftest-owner-{tag}", "owner")
    owner = Client(base)
    owner.login(f"selftest-owner-{tag}", owner_pw)
    saved_org = {k: cfg[k] for k in ("org_name", "support_email", "support_phone", "support_url")}
    saved_backup = {"time": cfg["backup_time"], "keep": cfg["backup_keep"]}
    with db.conn() as c:
        others = [dict(r) for r in c.execute("SELECT id, password_login FROM it_users WHERE id<>? AND role='owner'",
                                             (owner_id,))]

    try:
        # ------------------------------------------------------------ organization and backups
        st, _, js = owner.call("POST", "/api/admin/settings/org", {"org_name": "Info Origin", "support_email": "not-an-email",
                                                                   "support_phone": "", "support_url": ""})
        check("A wrong IT support email is refused", st == 400)
        st, _, js = owner.call("POST", "/api/admin/settings/org", {"org_name": "Info Origin Test", "support_email":
                                                                   "it.support@example.com", "support_phone": "+91 20 1234 5678",
                                                                   "support_url": "https://example.com/help"})
        st2, _, me = owner.call("GET", "/api/auth/me")
        st3, _, s = owner.call("GET", "/api/admin/settings")
        check("Organization details are saved and used at once", st == 200 and me["org_name"] == "Info Origin Test"
              and s["org"]["support_email"] == "it.support@example.com")
        st, _, _ = owner.call("POST", "/api/admin/settings/backup", {"time": "25:00", "keep": 14})
        st2, _, _ = owner.call("POST", "/api/admin/settings/backup", {"time": "01:15", "keep": 2})
        st3, _, _ = owner.call("POST", "/api/admin/settings/backup", {"time": "01:15", "keep": 30})
        _, _, s = owner.call("GET", "/api/admin/settings")
        check("Backup schedule can be changed in the panel (and wrong values are refused)",
              st == 400 and st2 == 400 and st3 == 200 and s["backup"]["time"] == "01:15" and s["backup"]["keep"] == 30)

        # ------------------------------------------------------------ IT accounts belong to the organization
        st, _, js = owner.call("POST", "/api/admin/it-users", {"username": f"selftest-ms-{tag}", "display_name": "MS only",
                                                               "role": "viewer", "password_login": False, "email": ""})
        check("A Microsoft-only account needs a work email", st == 400)
        st, _, js = owner.call("POST", "/api/admin/it-users", {"username": f"selftest-ms-{tag}", "display_name": "MS Only",
                                                               "role": "viewer", "password_login": False,
                                                               "email": f"ms.only.{tag}@example.com"})
        ms_id = js.get("id")
        if ms_id:
            made.append(ms_id)
        check("A Microsoft-only account can be added without a password", st == 200 and ms_id)

        pw_id, pw_pw = user(f"selftest-pw-{tag}", "approver", display="Old Name")
        st, _, js = owner.call("POST", f"/api/admin/it-users/{pw_id}", {"display_name": "New Name",
                                                                         "username": f"selftest-renamed-{tag}",
                                                                         "email": f"renamed.{tag}@example.com"})
        st2 = Client(base).login(f"selftest-renamed-{tag}", pw_pw)[0]
        st3 = Client(base).login(f"selftest-pw-{tag}", pw_pw)[0]
        check("An owner can rename an account; the new username signs in, the old one not",
              st == 200 and js["user"]["display_name"] == "New Name" and st2 == 200 and st3 == 401)
        st, _, _ = owner.call("POST", f"/api/admin/it-users/{pw_id}", {"username": f"selftest-owner-{tag}"})
        st2, _, _ = owner.call("POST", f"/api/admin/it-users/{pw_id}", {"email": f"ms.only.{tag}@example.com"})
        st3, _, _ = owner.call("POST", f"/api/admin/it-users/{pw_id}", {"username": "has space"})
        check("Usernames and work emails stay unique and valid", st == 400 and st2 == 400 and st3 == 400)
        st, _, _ = owner.call("POST", f"/api/admin/it-users/{pw_id}", {"password_login": False})
        st2, _, js = Client(base).call("POST", "/api/auth/login", {"username": f"selftest-renamed-{tag}", "password": pw_pw},
                                       csrf=False)
        check("When password sign-in is turned off, the password stops working",
              st == 200 and st2 == 403 and "Microsoft only" in js.get("error", ""))

        # For this one check the other owners are made Microsoft-only for a moment, then put back exactly.
        try:
            with db.tx() as c:
                c.execute("UPDATE it_users SET password_login=0 WHERE id<>? AND role='owner'", (owner_id,))
            st, _, js = owner.call("POST", f"/api/admin/it-users/{owner_id}",
                                   {"email": f"owner.{tag}@example.com", "password_login": False})
            check("At least one IT owner always keeps password sign-in (the way in if Microsoft is down)",
                  st == 400 and "password" in (js or {}).get("error", ""), (js or {}).get("error", ""))
        finally:
            with db.tx() as c:
                for o in others:
                    c.execute("UPDATE it_users SET password_login=? WHERE id=?", (o["password_login"], o["id"]))

        # ------------------------------------------------------------ my own account
        st, _, js = owner.call("POST", "/api/auth/profile", {"display_name": "IT Admin", "username": f"selftest-owner-{tag}",
                                                             "email": "", "current_password": ""})
        check("You can change your own name", st == 200 and js["user"]["display_name"] == "IT Admin")
        st, _, js = owner.call("POST", "/api/auth/profile", {"display_name": "IT Admin", "username": f"selftest-itadmin-{tag}",
                                                             "email": "", "current_password": ""})
        check("Changing your own username needs your current password", st == 400)
        st, _, js = owner.call("POST", "/api/auth/profile", {"display_name": "IT Admin", "username": f"selftest-itadmin-{tag}",
                                                             "email": "", "current_password": owner_pw})
        check("With the current password the username changes", st == 200
              and Client(base).login(f"selftest-itadmin-{tag}", owner_pw)[0] == 200)
        second = Client(base)
        second.login(f"selftest-itadmin-{tag}", owner_pw)
        st, _, js = owner.call("GET", "/api/auth/sessions")
        check("You can see where you are signed in", st == 200 and len(js["sessions"]) >= 2
              and sum(1 for x in js["sessions"] if x["current"]) == 1)
        st, _, _ = owner.call("POST", "/api/auth/sessions/end-others")
        st2, _, _ = second.call("GET", "/api/auth/me")
        st3, _, _ = owner.call("GET", "/api/auth/me")
        check("'Sign out everywhere else' ends the other sign-ins only", st == 200 and st2 == 401 and st3 == 200)

        # ------------------------------------------------------------ Microsoft sign-in
        st, _, js = owner.call("POST", "/api/admin/settings/microsoft-signin", {"on": True})
        check("Microsoft sign-in needs the Microsoft Graph connection first", st == 400)
        owner.call("POST", "/api/admin/settings/graph", {"tenant_id": TENANT, "client_id": CLIENT_ID, "client_secret": SECRET})
        st, _, _ = owner.call("POST", "/api/admin/settings/microsoft-signin", {"on": True})
        _, _, opts = Client(base).call("GET", "/api/auth/options")
        _, _, s = owner.call("GET", "/api/admin/settings")
        check("Microsoft sign-in can be turned on; the sign-in page offers it", st == 200 and opts.get("microsoft") is True
              and s["microsoft_signin"]["redirect_uri"] == f"http://localhost:{port}/auth/microsoft/callback",
              s["microsoft_signin"]["redirect_uri"])
        check("The client secret is never sent back to the browser", SECRET not in json.dumps(s)
              and SECRET[4:20] not in json.dumps(s))

        st, hd, _ = raw_get("127.0.0.1", port, "/auth/microsoft/start")
        check("A sign-in started on 127.0.0.1 moves to localhost (the address Microsoft returns to)",
              st == 303 and hd.get("location") == f"http://localhost:{port}/auth/microsoft/start")

        def begin():
            st, hd, _ = raw_get("localhost", port, "/auth/microsoft/start")
            loc = urllib.parse.urlsplit(hd.get("location", ""))
            q = {k: v[0] for k, v in urllib.parse.parse_qs(loc.query).items()}
            Fake.challenge = q.get("code_challenge", "")
            return st, loc, q, cookie_value(hd, "io_oidc")

        def claims(q, **over):
            now = int(time.time())
            c = {"aud": CLIENT_ID, "tid": TENANT, "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                 "nonce": q.get("nonce"), "oid": f"oid-{tag}", "preferred_username": f"ms.only.{tag}@example.com",
                 "name": "MS Only", "iat": now, "exp": now + 3600, "roles": [ACCESS_ROLE]}
            c.update(over)
            return c

        def finish(q, state_cookie, state=None, code=None):
            st, hd, body = raw_get("localhost", port, "/auth/microsoft/callback?" + urllib.parse.urlencode(
                {"code": code or Fake.code, "state": state if state is not None else q.get("state", "")}),
                cookie=f"io_oidc={state_cookie}")
            m = re.search(r'url=([^"]+)"', body)
            return st, (m.group(1).replace("&amp;", "&") if m else ""), cookie_value(hd, "io_session")

        st, loc, q, sc = begin()
        check("Sign-in goes to Microsoft with state, nonce and PKCE",
              st == 303 and loc.path == f"/{TENANT}/oauth2/v2.0/authorize" and q.get("code_challenge_method") == "S256"
              and q.get("state") == sc and q.get("nonce") and q.get("redirect_uri", "").endswith("/auth/microsoft/callback"))
        Fake.claims = claims(q)
        st, nxt, session = finish(q, sc)
        me_st, _, me = 0, None, {}
        c2 = Client(base)
        if session:
            c2 = Client(base)
            c2.cookie = session
            me_st, _, me = c2.call("GET", "/api/auth/me")
        check("Microsoft sign-in works for an IT account with that work email",
              st == 200 and nxt == "/" and me_st == 200 and me["user"]["username"] == f"selftest-ms-{tag}"
              and me["user"]["method"] == "microsoft" and me["user"]["microsoft_linked"] is True, f"next {nxt}")
        st, nxt, session = finish(q, sc)
        check("The same sign-in answer cannot be used twice", nxt == "/signin?error=ms_state" and not session)

        st, loc, q, sc = begin()
        Fake.claims = claims(q)
        st, nxt, session = finish(q, "another-browser")
        check("A sign-in answer from another browser is refused", nxt == "/signin?error=ms_state" and not session)

        for label, over, code in (
                ("Someone not in the access group is refused (no app role)",
                 {"preferred_username": f"stranger.{tag}@example.com", "oid": f"stranger-{tag}", "roles": []},
                 "ms_no_access"),
                ("An answer with another app role only is refused", {"roles": ["Something.Else"]}, "ms_no_access"),
                ("A Microsoft account from another organization is refused", {"tid": "99999999-9999-9999-9999-999999999999"},
                 "ms_tenant"),
                ("An answer for another sign-in (nonce) is refused", {"nonce": "not-the-nonce"}, "ms_failed"),
                ("An answer for another app is refused", {"aud": "some-other-app"}, "ms_failed"),
                ("An expired answer is refused", {"exp": int(time.time()) - 3600}, "ms_failed"),
                ("Another Microsoft account with the same email is refused", {"oid": f"other-oid-{tag}"}, "ms_mismatch")):
            st, loc, q, sc = begin()
            Fake.claims = claims(q, **over)
            st, nxt, session = finish(q, sc)
            check(label, nxt == f"/signin?error={code}" and not session, nxt)

        # someone in the access group without an IT account gets one, as IT viewer
        jit = {"oid": f"jit-{tag}", "preferred_username": f"New.Person.{tag}@example.com", "name": f"New Person {tag}"}
        st, loc, q, sc = begin()
        Fake.claims = claims(q, **jit)
        st, nxt, session = finish(q, sc)
        with db.conn() as c:
            row = c.execute("SELECT * FROM it_users WHERE entra_oid=?", (jit["oid"],)).fetchone()
            logged = c.execute("SELECT COUNT(*) FROM events WHERE type='IT_USER_CREATED' AND summary LIKE ?",
                               (f"%new.person.{tag}%",)).fetchone()[0]
        if row:
            made.append(row["id"])
        check("Someone in the access group gets an IT account at the first sign-in, as IT viewer",
              nxt == "/" and session and row is not None and row["role"] == "viewer" and not row["password_login"]
              and row["username"] == f"new.person.{tag}" and row["email"] == f"new.person.{tag}@example.com"
              and row["display_name"] == f"New Person {tag}" and logged == 1,
              f"{row['username']} ({row['role']})" if row else nxt)
        c3 = Client(base)
        c3.cookie = session
        st = Client(base).login(f"new.person.{tag}", "Any-Password-123")[0]
        check("An account made at a Microsoft sign-in has no password", st == 401)
        st, loc, q, sc = begin()
        Fake.claims = claims(q, **dict(jit, name=f"New Person-Kulkarni {tag}"))
        st, nxt, session2 = finish(q, sc)
        with db.conn() as c:
            row = c.execute("SELECT * FROM it_users WHERE entra_oid=?", (jit["oid"],)).fetchone()
            count = c.execute("SELECT COUNT(*) FROM it_users WHERE entra_oid=?", (jit["oid"],)).fetchone()[0]
        check("The next sign-in uses the same account and takes the new name from Entra ID",
              nxt == "/" and count == 1 and row["display_name"] == f"New Person-Kulkarni {tag}")
        st, _, js = owner.call("POST", f"/api/admin/it-users/{row['id']}", {"display_name": "Changed In Panel"})
        st2, _, js2 = owner.call("POST", f"/api/admin/it-users/{row['id']}", {"role": "approver"})
        check("The name of a linked account is not changed in the panel; its role is",
              st == 400 and st2 == 200 and js2["user"]["role"] == "approver")

        # every 30 minutes Entra ID is read: a turned-off Microsoft account loses its open sign-ins.
        # The pretend Intune has no laptops, so what the demo knows from Intune is kept and put back afterwards.
        with db.conn() as c:
            saved_intune = [(r["gone_utc"], r["id"]) for r in c.execute("SELECT id, gone_utc FROM intune_devices")]
        saved_graph_state = {k: db.get_setting(k) for k in GRAPH_STATE}
        Fake.users = [{"id": f"oid-{tag}", "accountEnabled": True, "displayName": "MS Only",
                       "userPrincipalName": f"ms.only.{tag}@example.com"},
                      {"id": jit["oid"], "accountEnabled": False, "displayName": f"New Person-Kulkarni {tag}",
                       "userPrincipalName": jit["preferred_username"].lower()}]
        st, _, js = owner.call("POST", "/api/admin/settings/graph/sync")
        st3 = c3.call("GET", "/api/auth/me")[0]
        st2 = c2.call("GET", "/api/auth/me")[0]
        with db.conn() as c:
            logged = c.execute("SELECT COUNT(*) FROM events WHERE type='IT_SIGNOUT' AND summary LIKE ?",
                               (f"%New Person-Kulkarni {tag}%turned off in Entra ID%",)).fetchone()[0]
        check("A Microsoft account turned off in Entra ID loses its open panel sign-ins at the next read",
              st == 200 and st3 == 401 and st2 == 200 and logged == 1, f"sync {st}, signed-in answers {st3}/{st2}")
        Fake.users = [{"id": "someone-else", "accountEnabled": True, "userPrincipalName": "x@example.com"}]
        c4 = Client(base)
        st, loc, q, sc = begin()
        Fake.claims = claims(q)
        st, nxt, c4.cookie = finish(q, sc)
        owner.call("POST", "/api/admin/settings/graph/sync")
        check("A Microsoft account deleted from Entra ID loses its open panel sign-ins",
              c4.call("GET", "/api/auth/me")[0] == 401)
        Fake.users = []
        c5 = Client(base)
        st, loc, q, sc = begin()
        Fake.claims = claims(q)
        st, nxt, c5.cookie = finish(q, sc)
        owner.call("POST", "/api/admin/settings/graph/sync")
        check("An empty answer from Entra ID ends no sign-ins", c5.call("GET", "/api/auth/me")[0] == 200)

        owner.call("POST", f"/api/admin/it-users/{ms_id}", {"active": False})
        st, loc, q, sc = begin()
        Fake.claims = claims(q)
        st, nxt, session = finish(q, sc)
        check("A turned-off IT account cannot sign in with Microsoft", nxt == "/signin?error=ms_turned_off" and not session)

        st, hd, body = raw_get("localhost", port, "/auth/microsoft/callback?error=access_denied&state=x")
        check("A sign-in cancelled at Microsoft is explained", "/signin?error=ms_refused" in body)
        with db.conn() as c:
            ok_rows = c.execute("SELECT COUNT(*) FROM events WHERE type='IT_SIGNIN' AND summary LIKE '%with Microsoft%'"
                                ).fetchone()[0]
            bad_rows = c.execute("SELECT COUNT(*) FROM events WHERE type='IT_SIGNIN_FAILED' AND summary LIKE "
                                 "'Microsoft sign-in%'").fetchone()[0]
        check("Microsoft sign-ins and refusals are in the activity log", ok_rows >= 1 and bad_rows >= 8)

        owner.call("POST", "/api/admin/settings/microsoft-signin", {"on": False})
        _, _, opts = Client(base).call("GET", "/api/auth/options")
        st, hd, body = raw_get("localhost", port, "/auth/microsoft/start")
        check("When Microsoft sign-in is off, the button goes away and the start is refused",
              opts.get("microsoft") is False and "/signin?error=ms_off" in body)
        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")
    finally:
        server.shutdown()
        if saved_intune is not None:
            with db.tx() as c:
                c.executemany("UPDATE intune_devices SET gone_utc=? WHERE id=?", saved_intune)
            for k, v in saved_graph_state.items():
                if v is None:
                    with db.tx() as c:
                        c.execute("DELETE FROM settings WHERE key=?", (k,))
                else:
                    db.set_setting(k, v, "self-test")
        owner.call("POST", "/api/admin/settings/org", {**saved_org})
        owner.call("POST", "/api/admin/settings/backup", saved_backup)
        owner.call("POST", "/api/admin/settings/microsoft-signin", {"on": False})
        owner.call("POST", "/api/admin/settings/graph/remove")
        db.set_setting("graph_login_base", "", "self-test")
        db.set_setting("graph_api_base", "", "self-test")
        with db.tx() as c:
            for uid in made:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"Accounts self-test: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test")
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
