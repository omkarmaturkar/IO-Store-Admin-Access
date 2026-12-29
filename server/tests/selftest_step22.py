"""Self-test for Step 10.0 (5.0.0-rc.47): security and reliability, and the download size of every app.

    python tests/selftest_step22.py fake --base <demo server> --data <demo data> --agent-src <agent>
    (on the VM: --server-only)

 - One sign-in message: no such account, wrong password, a locked account, a Microsoft-only or a turned-off one all
   get the same answer (401, "Sign-in failed. ..."); the activity log keeps the real reason.
 - Sign out one device: your own sign-ins (My account) one by one; an IT owner any IT sign-in (IT activity). The
   sign-in in use is refused (Sign out at the top is for that).
 - The panel's gate: the panel opens only from the allowed networks (the private ones as standard); the laptops'
   part is never gated; a list that leaves out the saver's own address is refused; --standard is the way back.
 - Safe web requests (netsafe): only https on the internet; a name that points inside, or a redirect there, is
   refused before anything is sent.
 - The activity log's seal: the newest row and the start of its hash; it is in the weekly summary and the copy off
   the VM, and a seal from there is checked (a changed row would not match).
 - Download sizes of winget apps: rc.47 laptops are asked (one laptop per app), their sizes are kept and go into
   the store list (file_size) for the IO Store app; older agents are not asked.
 - The go-live list has the VM's firewall.
 - Laptop side (agent): the size is asked without downloading (HEAD, else the first byte), only on the internet;
   winget show's installer link is read; the waits after the server was away are spread out (random).
The server part works on the demo data only and puts everything back.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import appsizes, audit, golive, netsafe, panelnet, security, store, summary  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"
T7 = ROOT.parent.parent / "tools" / "step7"


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _put(db, key, value) -> None:
    with db.tx() as c:
        c.execute("DELETE FROM settings WHERE key=?", (key,))
        if value is not None:
            c.execute("INSERT INTO settings(key, value, updated_utc, updated_by) VALUES(?,?,?,?)",
                      (key, value, _utc(), "self-test"))


# --------------------------------------------------------------------------- small local servers for the tests
class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass


def _serve(handler) -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


class _Cfg:
    """Just what SecurityMiddleware reads."""
    origin = "https://ioadminaccess.infoorigin.com"
    https = True

    def __getitem__(self, k):
        return {"max_request_kb": 1024, "max_upload_mb": 10, "behind_proxy": True}[k]


def _asgi(path: str, real_ip: str) -> int:
    """The status the server's middleware gives a request from real_ip (through nginx on 127.0.0.1)."""
    import asyncio
    from iostore_server.app import SecurityMiddleware
    got = {}

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(m):
        if m["type"] == "http.response.start":
            got["status"] = m["status"]

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {"type": "http", "path": path, "method": "GET", "client": ("127.0.0.1", 50000),
             "headers": [(b"x-real-ip", real_ip.encode())]}
    asyncio.run(SecurityMiddleware(inner, _Cfg())(scope, receive, send))
    return got.get("status", 0)


# --------------------------------------------------------------------------- the server part
def server_part(args, tag: str) -> None:
    db = Database(load(args.data))
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        check("The server part runs against the demo data only", False, args.data)
        return
    base = args.base.rstrip("/")
    keep = {k: db.get_setting(k) for k in (panelnet.KEY, appsizes.KEY, appsizes.ASKED)}
    made, apps, devs = [], [], []
    try:
        # ------------------------------------------------------------ one sign-in message
        pw = {n: "St-" + secrets.token_urlsafe(18) for n in ("owner", "appr", "lock", "ms", "off")}
        names = {n: f"st22-{n}-{tag.lower()}" for n in pw}
        made.append(security.create_user(db, names["owner"], "Self Test 22 owner", "owner", pw["owner"]))
        made.append(security.create_user(db, names["appr"], "Self Test 22 approver", "approver", pw["appr"]))
        for n in ("lock", "ms", "off"):
            made.append(security.create_user(db, names[n], f"Self Test 22 {n}", "viewer", pw[n]))
        with db.tx() as c:
            c.execute("UPDATE it_users SET locked_until=? WHERE username=?", (_utc(15), names["lock"]))
            c.execute("UPDATE it_users SET password_login=0 WHERE username=?", (names["ms"],))
            c.execute("UPDATE it_users SET active=0 WHERE username=?", (names["off"],))
        answers = []
        # two through the panel (the test server's limit of refused sign-ins per address is shared with other tests),
        # the rest through the same sign-in code with a limit of its own
        for user, password in ((f"nobody-{tag.lower()}", "Wrong-password-123"), (names["lock"], pw["lock"])):
            st, _, js = PanelClient(base).login(user, password)
            answers.append((st, (js or {}).get("error", "")))
        own = security.AddressLimiter()
        for user, password in ((names["appr"], "Wrong-password-123"), (names["ms"], pw["ms"]), (names["off"], pw["off"])):
            try:
                security.sign_in(db, load(args.data), own, user, password, "self-test 22", "self-test")
                answers.append((200, "signed in"))
            except security.AuthError as exc:
                answers.append((exc.status, str(exc)))
                audit.record(db, "IT_SIGNIN_FAILED", f"Sign-in refused for '{user}': {exc.reason}", actor="self-test 22")
        texts = {a[1] for a in answers}
        check("Every refused sign-in gets the same answer, whatever the reason (no account, wrong password, locked, "
              "Microsoft only, turned off): nobody learns which usernames exist",
              all(a[0] == 401 for a in answers) and texts == {security.SIGNIN_FAILED}, json.dumps(answers)[:400])
        with db.conn() as c:
            logged = [r["summary"] for r in c.execute(
                "SELECT summary FROM events WHERE type IN ('IT_SIGNIN_FAILED','IT_LOCKED') AND summary LIKE ? "
                "ORDER BY seq DESC LIMIT 10", (f"%{tag.lower()}%",))]
        check("... the activity log keeps the real reason for IT",
              any("locked" in s for s in logged) and any("Microsoft only" in s for s in logged)
              and any("turned off" in s for s in logged) and any("wrong password" in s for s in logged), "; ".join(logged)[:400])

        # ------------------------------------------------------------ sign out one device
        owner = PanelClient(base)
        owner.login(names["owner"], pw["owner"])
        laptop2 = PanelClient(base)
        laptop2.login(names["owner"], pw["owner"])
        st, _, js = owner.call("GET", "/api/auth/sessions")
        rows = (js or {}).get("sessions", [])
        mine = next((r for r in rows if r.get("current")), {})
        other = next((r for r in rows if not r.get("current")), {})
        st2, _, _ = owner.call("POST", "/api/auth/sessions/end", {"ref": mine.get("ref", "")})
        st3, _, _ = owner.call("POST", "/api/auth/sessions/end", {"ref": other.get("ref", "")})
        st4, _, _ = laptop2.call("GET", "/api/auth/me")
        st5, _, _ = owner.call("GET", "/api/auth/me")
        check("My account: each sign-in has a Sign out; the other one ends (that browser is signed out), the one in use "
              "is refused (use Sign out at the top)",
              st == 200 and len(rows) >= 2 and len(other.get("ref", "")) == 16 and st2 == 400 and st3 == 200
              and st4 == 401 and st5 == 200, json.dumps([st, len(rows), st2, st3, st4, st5]))
        appr = PanelClient(base)
        appr.login(names["appr"], pw["appr"])
        st, _, it = owner.call("GET", "/api/admin/it-activity?limit=5")
        row = next((x for x in (it or {}).get("signed_in", []) if x.get("username") == names["appr"]), {})
        me_row = next((x for x in (it or {}).get("signed_in", []) if x.get("current")), {})
        st2, _, _ = appr.call("POST", "/api/admin/it-activity/sign-out", {"ref": me_row.get("ref", "")})
        st3, _, _ = owner.call("POST", "/api/admin/it-activity/sign-out", {"ref": me_row.get("ref", "")})
        st4, _, _ = owner.call("POST", "/api/admin/it-activity/sign-out", {"ref": row.get("ref", "")})
        st5, _, _ = appr.call("GET", "/api/auth/me")
        with db.conn() as c:
            ev = c.execute("SELECT severity, summary FROM events WHERE type='IT_SIGNOUT' AND summary LIKE ? "
                           "ORDER BY seq DESC LIMIT 1", (f"%{names['appr']}%",)).fetchone()
        check("IT activity: an IT owner signs out another IT person's sign-in (logged as a warning); an approver may "
              "not; the owner's own sign-in in use is refused",
              st == 200 and row.get("ref") and me_row.get("ref") and st2 == 403 and st3 == 400 and st4 == 200
              and st5 == 401 and ev is not None and ev["severity"] == "warn",
              json.dumps([st, bool(row), bool(me_row), st2, st3, st4, st5, dict(ev) if ev else None]))

        # ------------------------------------------------------------ the panel's gate
        st, _, s = owner.call("GET", "/api/admin/settings")
        pn = (s or {}).get("panel_networks") or {}
        check("Settings, Security shows who can open the panel: the private networks as standard, and your address",
              st == 200 and pn.get("standard") is True and pn.get("networks") == list(panelnet.STANDARD)
              and pn.get("your_address") == "127.0.0.1" and pn.get("your_address_allowed") is True, json.dumps(pn))
        st, _, js = owner.call("POST", "/api/admin/settings/panel-networks", {"networks": "10.49.18.0/24\n172.30.30.1"})
        st2, _, _ = owner.call("POST", "/api/admin/settings/panel-networks", {"networks": "0.0.0.0/0"})
        st3, _, _ = owner.call("POST", "/api/admin/settings/panel-networks", {"networks": "not-a-network"})
        st4, _, _ = appr.call("POST", "/api/admin/settings/panel-networks", {"networks": "10.0.0.0/8"})
        check("An IT owner saves the panel's networks (the whole internet and nonsense are refused; an approver may not)",
              st == 200 and js.get("networks") == ["10.49.18.0/24", "172.30.30.1/32"] and st2 == 400 and st3 == 400
              and st4 in (401, 403), json.dumps([st, js.get("networks"), st2, st3, st4]))
        panelnet.GATE.attach(db)
        panelnet.GATE.forget()
        codes = {p: _asgi(p, ip) for p, ip in (("/api/admin/settings", "10.49.18.43"), ("/", "172.30.30.1"),
                                                ("/api/admin/settings", "10.50.2.3"), ("/signin", "203.0.113.9"),
                                                ("/api/agent/heartbeat", "203.0.113.9"), ("/api/health", "10.50.2.3"))}
        allowed = [_asgi("/api/admin/settings", "10.49.18.43"), _asgi("/", "172.30.30.1")]
        refused = [_asgi("/api/admin/settings", "10.50.2.3"), _asgi("/signin", "203.0.113.9")]
        agent = [_asgi("/api/agent/heartbeat", "203.0.113.9"), _asgi("/api/health", "10.50.2.3")]
        check("The gate: the panel opens from the listed networks only (403 for any other address, pages and API); the "
              "laptops' part and the health check are never gated",
              allowed == [200, 200] and refused == [403, 403] and agent == [200, 200], json.dumps(codes))
        try:
            panelnet.save(db, "10.49.18.0/24", "172.30.31.5", "self-test")
            locked_out = False
        except panelnet.GateError:
            locked_out = True
        r = subprocess.run([sys.executable, "-m", "iostore_server", "panel-networks", "--data", args.data, "--standard"],
                           cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        check("A list that leaves out the saver's own address is refused; sudo iostore panel-networks --standard puts "
              "the standard back (the way back if IT is ever shut out)",
              locked_out and r.returncode == 0 and "standard networks again" in r.stdout and panelnet.stored(db) is None,
              (r.stdout + r.stderr)[-300:])

        # ------------------------------------------------------------ the activity log's seal
        sl = audit.seal(db)
        good = audit.check_seal(db, sl["text"] if sl else "")
        bad_hash = audit.check_seal(db, f"row {sl['seq']} {'0' * 16}" if sl else "")
        junk = audit.check_seal(db, "hello")
        st, _, js = owner.call("POST", "/api/admin/events/check-seal", {"seal": "row " + str(sl["seq"]) + " " + sl["hash"]})
        st2, _, ver = owner.call("GET", "/api/admin/events/verify")
        title, facts = summary.facts(db, load(args.data))
        check("The activity log's seal (the newest row and the start of its hash) checks out; a different hash for that "
              "row would not match; the panel checks a pasted seal, shows the seal now, and the weekly summary carries it",
              sl and len(sl["hash"]) == 16 and good.get("ok") is True and bad_hash.get("ok") is False
              and junk.get("ok") is False and st == 200 and js.get("ok") is True and st2 == 200
              and (ver.get("seal") or {}).get("seq", 0) >= sl["seq"]
              and any(k == "Activity log seal" and v.startswith("row ") for k, v in facts),
              json.dumps([sl, good, bad_hash.get("problem"), st, js, st2])[:500])

        # ------------------------------------------------------------ download sizes of winget apps
        st, _, js = owner.call("POST", "/api/admin/store/apps", {
            "name": f"ST22 Sized {tag}", "publisher": "ST22", "category": "Other", "source": "winget",
            "winget_id": f"ST22.Sized{tag}", "needs_approval": False})
        aid = ((js or {}).get("app") or {}).get("id")
        if isinstance(aid, int):
            apps.append(aid)
        _put(db, appsizes.KEY, None)
        _put(db, appsizes.ASKED, None)
        with db.tx() as c:
            c.execute("UPDATE store_apps SET stage='live' WHERE id=?", (aid,))      # seen by every laptop
        wid = f"ST22.Sized{tag}"
        old = appsizes.to_measure(db, {"id": 990001, "name": "OLD", "agent_version": "5.0.0-rc.46"})
        first, second, asked = [], [], []
        for n in range(40):                       # at most 5 apps per laptop: laptops in turn until ours is asked
            got = appsizes.to_measure(db, {"id": 990100 + n, "name": f"NEW{n}", "agent_version": "5.0.0-rc.47"})
            asked.extend(got)
            if wid in got:
                first = got
                second = appsizes.to_measure(db, {"id": 990200, "name": "LATER", "agent_version": "5.0.0-rc.47"})
                break
            if not got:
                break
        saved = appsizes.save(db, {"id": 990002, "name": "NEW1"}, {"sizes": [
            {"winget_id": wid, "size": 734003200, "version": "22.13.0", "why": ""},
            {"winget_id": "Not.In.The.Store", "size": 5, "version": "1"}]})
        cat = {a["name"]: a for a in store.catalog_for_agent(db, None)}
        listed = {a["id"]: a for a in store.list_apps(db)}
        check("Download sizes: an rc.47 laptop is asked to measure the store's winget apps (another laptop is not asked "
              "the same at the same time; an older agent never); its sizes are kept and go to the IO Store app (and "
              "the panel) as the app's download size; IDs not in the store are ignored",
              old == [] and wid in first and wid not in second and len(asked) == len(set(asked)) and saved.get("saved") == 1
              and cat.get(f"ST22 Sized {tag}", {}).get("file_size") == 734003200
              and listed.get(aid, {}).get("file_size") == 734003200,
              json.dumps([old, first[:6], second[:6], saved, (cat.get(f"ST22 Sized {tag}") or {}).get("file_size")]))
        failed = appsizes.save(db, {"id": 990003, "name": "NEW2"}, {"sizes": [{"winget_id": wid, "size": None,
                                                                              "why": "the web server answered 503"}]})
        cat2 = {a["name"]: a for a in store.catalog_for_agent(db, None)}
        check("... a failed try later keeps the size measured before (a busy web server for a moment)",
              failed.get("saved") == 1 and cat2.get(f"ST22 Sized {tag}", {}).get("file_size") == 734003200, json.dumps(failed))

        # ------------------------------------------------------------ the go-live list: the VM's firewall
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "firewall.json"
            f.write_text(json.dumps({"state": "confirmed", "networks": ["10.0.0.0/8"], "egress": True}), encoding="utf-8")
            g1 = {i["key"]: i for i in golive.checks(db, load(args.data), {"firewall": golive.firewall_state(str(f))})["items"]}
            g2 = {i["key"]: i for i in golive.checks(db, load(args.data), {"firewall": {}})["items"]}
        check("The go-live list has the VM's firewall: done once confirmed, to do before",
              g1.get("firewall", {}).get("state") == "done" and g2.get("firewall", {}).get("state") == "todo",
              json.dumps([g1.get("firewall"), g2.get("firewall")])[:300])
    finally:
        for k, v in keep.items():
            _put(db, k, v)
        panelnet.GATE.forget()
        with db.tx() as c:
            for aid in apps:
                c.execute("UPDATE store_apps SET active=0 WHERE id=?", (aid,))
            for uid in made:
                c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


# --------------------------------------------------------------------------- safe web requests (no data needed)
def netsafe_part() -> None:
    refused = []
    for u in ("http://graph.microsoft.com/", "https://10.1.2.3/", "https://169.254.169.254/latest", "https://[::1]/",
              "https://user:pw@graph.microsoft.com/", "file:///etc/passwd"):
        try:
            netsafe.check_url(u)
        except netsafe.Refused:
            refused.append(u)
    netsafe.check_url("https://graph.microsoft.com/v1.0/me")
    check("Safe web requests: only https on the internet (plain http, private, link-local, loopback, a user name in "
          "the address and files are refused before anything is sent)", len(refused) == 6, json.dumps(refused))
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    try:
        netsafe.urlopen(f"https://localhost:{s.getsockname()[1]}/x", timeout=5)
        inside = "not refused"
    except urllib.error.URLError as exc:
        inside = str(exc.reason)
    finally:
        s.close()

    class Hop(_Quiet):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "https://10.0.0.5/secret")
            self.end_headers()
    srv, port = _serve(Hop)
    try:
        netsafe.urlopen(f"http://127.0.0.1:{port}/go", timeout=5, local_ok=True)
        hop = "not refused"
    except urllib.error.URLError as exc:
        hop = str(exc.reason)
    finally:
        srv.shutdown()
    try:
        netsafe.urlopen("https://evil.example.com/hook", timeout=5, hosts=(".logic.azure.com",))
        teams = "not refused"
    except urllib.error.URLError as exc:
        teams = str(exc.reason)
    check("... a name that points inside the network is refused on the connection itself (before TLS); a redirect "
          "to an inside address is refused; a Teams link must be on its own Microsoft names",
          "not an internet address" in inside and "not an internet address" in hop and "not one of the addresses" in teams,
          json.dumps([inside, hop, teams])[:400])


# --------------------------------------------------------------------------- the laptop side (agent, pure Python)
def agent_part(args) -> None:
    sys.path.insert(0, args.agent_src)
    try:
        from iostore_agent import sizes, wingettext
    except ImportError as exc:
        check("The agent's files are there for the laptop part", False, str(exc))
        return
    SIZE = 1234567

    class Files(_Quiet):
        def do_HEAD(self):
            if self.path.startswith("/nohead"):
                self.send_response(405)
                self.end_headers()
                return
            if self.path.startswith("/inside"):
                self.send_response(302)
                self.send_header("Location", "https://192.168.1.10/setup.exe")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(SIZE))
            self.end_headers()

        def do_GET(self):
            if self.headers.get("Range") == "bytes=0-0":
                self.send_response(206)
                self.send_header("Content-Range", f"bytes 0-0/{SIZE + 1}")
                self.send_header("Content-Length", "1")
                self.end_headers()
                self.wfile.write(b"x")
                return
            self.send_response(200)
            self.send_header("Content-Length", str(SIZE))
            self.end_headers()
    srv, port = _serve(Files)
    try:
        a = sizes.remote_size(f"http://127.0.0.1:{port}/setup.exe", local_ok=True)
        b = sizes.remote_size(f"http://127.0.0.1:{port}/nohead/setup.exe", local_ok=True)
        c = sizes.remote_size(f"http://127.0.0.1:{port}/inside/setup.exe", local_ok=True)
    finally:
        srv.shutdown()
    d = sizes.remote_size("http://download.example.com/setup.exe")
    e = sizes.remote_size("https://10.20.30.40/setup.exe")
    check("Laptop: the size is asked without downloading (HEAD; a web server without HEAD: the first byte, whose "
          "answer names the whole size); a redirect inside, plain http and private addresses are refused",
          a == (SIZE, "") and b == (SIZE + 1, "") and c[0] is None and "not an internet address" in c[1]
          and d[0] is None and e[0] is None, json.dumps([a, b, c, d, e]))

    class FakeActions:
        def installer_info(self, wid):
            if wid == "Good.App":
                return {"found": True, "version": "2.0", "installer_url": "https://192.168.5.5/x.msi"}
            return {"found": False, "why": "not found by winget"}
    got = sizes.measure(["Good.App", "Missing.App", 5], FakeActions())
    out = wingettext.parse_show("Found SQL Server Management Studio [Microsoft.SQLServerManagementStudio]\n"
                                "Version: 22.13.0\nPublisher: Microsoft Corporation\nInstaller:\n"
                                "  Installer Type: exe\n  Installer Url: https://download.microsoft.com/ssms/setup.exe\n"
                                "  Installer SHA256: ab12\n")
    check("Laptop: winget show's installer link and version are read; each app is measured on its own (one that "
          "winget does not know, or an inside link, gives a reason, not a size)",
          out.get("installer_url") == "https://download.microsoft.com/ssms/setup.exe" and out.get("version") == "22.13.0"
          and len(got) == 2 and got[0]["version"] == "2.0" and got[0]["size"] is None and got[1]["why"],
          json.dumps([out.get("installer_url"), got])[:400])
    ag = read(Path(args.agent_src) / "iostore_agent" / "agent.py")
    check("Laptop: after the server was away, the waits are spread out at random (laptops don't all come back in the "
          "same second); the heartbeat's measure list starts the size check in its own thread",
          "AWAY_JITTER_SECONDS = 60" in ag and "random.uniform(0, AWAY_JITTER_SECONDS)" in ag
          and "pause * random.uniform(0.5, 1.5)" in ag and 'answer.get("measure")' in ag and "self.measurer.start(" in ag)


def files_part() -> None:
    app = read(ROOT / "iostore_server" / "app.py")
    sec = read(ROOT / "iostore_server" / "security.py")
    check("The server: one sign-in message; ending one sign-in; the gate in the middleware; the seal check",
          "SIGNIN_FAILED = (" in sec and "def end_session_by_ref(" in sec and "panelnet.GATE.allows(address)" in app
          and '"/api/admin/events/check-seal"' in app and '"/api/agent/sizes"' in app)
    calls = [read(ROOT / "iostore_server" / f) for f in ("alerts.py", "graph.py", "msauth.py", "mailer.py", "offsite.py",
                                                         "storelogo.py")]
    check("Every call to the internet goes through netsafe (no urllib.request.urlopen left)",
          all("urllib.request.urlopen(" not in t for t in calls) and all("netsafe" in t or "g.open(" in t for t in calls))
    tmpl, setup = read(T7 / "nginx-site.conf.tmpl"), read(T7 / "setup.sh")
    if tmpl and setup:
        check("The VM: nginx limits floods per address (strict on sign-in, generous for laptops); setup.sh --firewall "
              "lets in only the office and VPN networks, limits what the server sends out, and goes back by itself "
              "after 3 minutes unless --firewall-ok confirms it",
              all(x in tmpl for x in ("zone=io_signin:2m rate=10r/m", "zone=io_agent:10m rate=100r/s",
                                      "location = /api/auth/login", "client_header_timeout 15s"))
              and all(x in setup for x in ("--firewall-ok)", "FW_CONFIRM_SECONDS=180", "systemd-run --unit=",
                                          "table inet iostore_egress", 'meta skuid "$APP_USER" jump server_out',
                                          "172.40.2.0/24", "ufw --force delete allow")))
    sett, sm, ita = read(PANEL / "pages" / "Settings.tsx"), read(PANEL / "pages" / "SettingsMore.tsx"), read(PANEL / "pages" / "ItActivity.tsx")
    if sett:
        check("The panel: who can open the panel, the seal check, Sign out per sign-in (My account and IT activity)",
              "Who can open the admin panel" in sett and "/api/admin/events/check-seal" in sett
              and "/api/auth/sessions/end" in sm and "/api/admin/it-activity/sign-out" in ita)
    texts = [app, sec, read(ROOT / "iostore_server" / "panelnet.py"), read(ROOT / "iostore_server" / "netsafe.py"),
             read(ROOT / "iostore_server" / "appsizes.py"), sett, sm, ita]
    check("The changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in texts))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    tag = secrets.token_hex(3).upper()
    if args.base and args.data:
        server_part(args, tag)
    netsafe_part()
    if Path(args.agent_src, "iostore_agent", "sizes.py").exists():
        agent_part(args)
    files_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
