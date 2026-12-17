"""Self-test: reading Intune and Entra ID through Microsoft Graph (with a pretend Microsoft).

    python tests\\selftest_graph.py --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data

Runs against the DEMO server only. It starts a pretend Microsoft sign-in and
Graph on this computer (port 8697), points the demo server at it, and checks
saving the connection, wrong secrets, missing permissions, reading laptops in
pages, matching them to agent laptops, people's details, and laptops that leave
Intune. Nothing is sent to Microsoft. Run it last: it replaces the demo's Intune list.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, graph, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client, check  # noqa: E402

PORT = 8697
GOOD_SECRET = "Gr8~" + secrets.token_urlsafe(30)
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"


class Fake:
    devices: list = []
    users: list = []
    deny_users = False
    token_calls = 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    def _send(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        Fake.token_calls += 1
        if self.path != f"/{TENANT}/oauth2/v2.0/token":
            return self._send(400, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
        if form.get("client_secret", [""])[0] != GOOD_SECRET:
            return self._send(401, {"error": "invalid_client",
                                    "error_description": "AADSTS7000215: Invalid client secret provided."})
        return self._send(200, {"access_token": "pretend-token", "expires_in": 3600, "token_type": "Bearer"})

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer pretend-token":
            return self._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query)
        if url.path == "/v1.0/deviceManagement/managedDevices":
            if "$top" in q:
                return self._send(200, {"value": Fake.devices[:1]})
            if q.get("$skiptoken") == ["2"]:
                return self._send(200, {"value": Fake.devices[2:]})
            return self._send(200, {"value": Fake.devices[:2],
                                    "@odata.nextLink": f"http://127.0.0.1:{PORT}/v1.0/deviceManagement/managedDevices"
                                                       "?$skiptoken=2"})
        if url.path == "/v1.0/users":
            if Fake.deny_users:
                return self._send(403, {"error": {"code": "Authorization_RequestDenied"}})
            return self._send(200, {"value": Fake.users})
        return self._send(404, {"error": {"code": "NotFound"}})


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

    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    db.set_setting("graph_login_base", f"http://127.0.0.1:{PORT}", "self-test")
    db.set_setting("graph_api_base", f"http://127.0.0.1:{PORT}", "self-test")

    tag = secrets.token_hex(3)
    owner_name, owner_pw = f"selftest-owner-{tag}", "St-" + secrets.token_urlsafe(18)
    viewer_name, viewer_pw = f"selftest-viewer-{tag}", "St-" + secrets.token_urlsafe(18)
    security.create_user(db, owner_name, "Self Test owner", "owner", owner_pw)
    security.create_user(db, viewer_name, "Self Test viewer", "viewer", viewer_pw)
    base = args.base.rstrip("/")
    owner, viewer = Client(base), Client(base)
    owner.login(owner_name, owner_pw)
    viewer.login(viewer_name, viewer_pw)

    with db.conn() as c:
        rohan = dict(c.execute("SELECT d.id, d.name, d.serial, p.upn FROM devices d JOIN people p ON p.id=d.person_id "
                               "WHERE d.name='IOTPL341PC341'").fetchone())
        neha = dict(c.execute("SELECT d.id, d.name, p.upn FROM devices d JOIN people p ON p.id=d.person_id "
                              "WHERE d.name='IOTPL388PC388'").fetchone())
    new_upn = f"selftest.graph.{tag}@example.invalid"
    Fake.devices = [
        {"id": "st-1", "deviceName": rohan["name"].lower(), "serialNumber": rohan["serial"], "operatingSystem": "Windows",
         "osVersion": "10.0.26100.2605", "userPrincipalName": rohan["upn"], "userDisplayName": "Rohan Mehta",
         "complianceState": "compliant", "manufacturer": "Dell Inc.", "model": "Latitude 5450",
         "lastSyncDateTime": "2026-12-10T08:15:30.1234567Z", "enrolledDateTime": "2026-01-05T10:00:00Z",
         "isEncrypted": True, "totalStorageSpaceInBytes": 511101108224, "freeStorageSpaceInBytes": 201101108224,
         "managedDeviceOwnerType": "company", "azureADDeviceId": "aaaa-1"},
        {"id": "st-2", "deviceName": neha["name"], "serialNumber": "To be filled by O.E.M.", "operatingSystem": "Windows",
         "osVersion": "10.0.22631.4602", "userPrincipalName": neha["upn"], "complianceState": "noncompliant",
         "lastSyncDateTime": "0001-01-01T00:00:00Z"},
        {"id": "st-3", "deviceName": f"SELFTEST-INT-{tag.upper()}", "serialNumber": f"ST{tag.upper()}",
         "operatingSystem": "Windows", "osVersion": "10.0.26100.1", "userPrincipalName": new_upn,
         "userDisplayName": "Graph Test", "complianceState": "inGracePeriod"},
        {"id": "st-4", "deviceName": "Someone's iPhone", "operatingSystem": "iOS", "userPrincipalName": rohan["upn"]},
    ]
    Fake.users = [
        {"id": "u-1", "userPrincipalName": rohan["upn"], "displayName": "Rohan Mehta", "department": "Engineering Platform",
         "jobTitle": "Senior Engineer", "officeLocation": "Pune", "accountEnabled": True},
        {"id": "u-2", "userPrincipalName": new_upn, "displayName": "Graph Test Person", "department": "QA",
         "jobTitle": "Tester", "officeLocation": "Pune", "accountEnabled": False},
    ]

    try:
        st, _, js = owner.call("POST", "/api/admin/settings/graph",
                               {"tenant_id": "not-a-guid", "client_id": CLIENT, "client_secret": GOOD_SECRET})
        check("A wrong tenant ID is refused", st == 400 and "tenant" in js.get("error", "").lower())
        st, _, js = owner.call("POST", "/api/admin/settings/graph",
                               {"tenant_id": TENANT, "client_id": CLIENT, "client_secret": CLIENT})
        check("A Secret ID pasted in place of the secret Value is refused", st == 400 and "Value" in js.get("error", ""))
        st, _, _ = viewer.call("POST", "/api/admin/settings/graph",
                               {"tenant_id": TENANT, "client_id": CLIENT, "client_secret": GOOD_SECRET})
        check("A viewer cannot set the connection (403)", st == 403)

        st, _, js = owner.call("POST", "/api/admin/settings/graph",
                               {"tenant_id": TENANT, "client_id": CLIENT, "client_secret": "wrong-" + GOOD_SECRET})
        st2, _, t = owner.call("POST", "/api/admin/settings/graph/test")
        check("A wrong client secret is explained", st == 200 and st2 == 200 and t["ok"] is False
              and "secret is wrong" in t["message"], t.get("message", ""))

        st, _, js = owner.call("POST", "/api/admin/settings/graph", {"tenant_id": TENANT, "client_id": CLIENT,
                                                                       "client_secret": GOOD_SECRET})
        st2, _, t = owner.call("POST", "/api/admin/settings/graph/test")
        check("The connection test works with the right secret", st == 200 and t.get("ok") is True, t.get("message", ""))
        st, _, js = owner.call("POST", "/api/admin/settings/graph", {"tenant_id": TENANT, "client_id": CLIENT})
        check("Saving again without the secret keeps the saved secret", st == 200 and js["graph"]["secret_set"])

        st, _, sj = owner.call("GET", "/api/admin/settings")
        text = json.dumps(sj)
        with db.conn() as c:
            logged = json.dumps([dict(r) for r in c.execute("SELECT * FROM events WHERE type='IT_GRAPH_SETTINGS'")])
        check("The secret is never shown or logged", st == 200 and GOOD_SECRET not in text and GOOD_SECRET not in logged
              and sj["graph"]["secret_set"] is True)

        Fake.deny_users = True
        st, _, r = owner.call("POST", "/api/admin/settings/graph/sync")
        Fake.deny_users = False
        check("A missing permission is explained", st == 200 and r["ok"] is False and "User.Read.All" in r["message"],
              r.get("message", ""))
        st, _, s2 = owner.call("GET", "/api/admin/settings")
        check("The last problem is shown in Settings", "User.Read.All" in (s2["graph"]["last_error"] or ""))

        st, _, r = owner.call("POST", "/api/admin/settings/graph/sync")
        res = r.get("result", {})
        check("Intune is read across pages; phones are left out", st == 200 and r["ok"] and res.get("laptops") == 3,
              json.dumps(res))
        check("Intune laptops are matched to agent laptops (by serial, then by name)",
              res.get("with_agent") == 2 and res.get("without_agent") == 1)
        st, _, d = owner.call("GET", f"/api/admin/devices/{rohan['id']}")
        i = (d or {}).get("intune") or {}
        check("A laptop page shows its Intune details", st == 200 and i.get("compliance") == "compliant"
              and i.get("last_sync_utc") == "2026-12-10T08:15:30Z" and i.get("encrypted") is True
              and i.get("storage_total_gb") == 476, json.dumps(i)[:200])
        st, _, d = owner.call("GET", f"/api/admin/devices/{neha['id']}")
        check("A never-synced date and a placeholder serial are handled",
              st == 200 and d["intune"]["last_sync_utc"] is None and d["intune"]["serial"] == "")
        st, _, d = owner.call("GET", "/api/admin/devices?filter=no_agent")
        names = [x["name"] for x in d["rows"]]
        check("The Intune-only laptop is listed as 'Agent not installed'", f"SELFTEST-INT-{tag.upper()}" in names
              and "IOTPL405PC405" not in names, ", ".join(names))
        st, _, u = owner.call("GET", "/api/admin/people?q=" + urllib.parse.quote(new_upn))
        row = (u or {}).get("rows", [{}])[0] if u and u.get("rows") else {}
        check("A person from Intune is added with Entra ID details",
              row.get("name") == "Graph Test Person" and row.get("department") == "QA" and row.get("job_title") == "Tester"
              and row.get("offline_text") == "Agent not installed")
        st, _, p = owner.call("GET", f"/api/admin/people/{row.get('id', 0)}")
        check("A turned-off Entra ID account is shown", st == 200 and p.get("account_enabled") is False)
        with db.conn() as c:
            dept = c.execute("SELECT department, job_title FROM people WHERE upn=?", (rohan["upn"],)).fetchone()
        check("People's department and job title come from Entra ID",
              dept["department"] == "Engineering Platform" and dept["job_title"] == "Senior Engineer")

        Fake.devices = Fake.devices[:2]
        st, _, r = owner.call("POST", "/api/admin/settings/graph/sync")
        st2, _, d = owner.call("GET", "/api/admin/devices?filter=no_agent")
        check("A laptop that left Intune leaves the list", r.get("ok") and r["result"]["gone"] >= 1
              and not any(x["name"].startswith("SELFTEST-INT-") for x in d["rows"]))

        with tempfile.TemporaryDirectory() as tmp:
            other = Database(Path(tmp) / "x.db")
            other.migrate()
            other.set_setting("graph_login_base", "http://127.0.0.1:1", "test")
            other.set_setting("graph_api_base", "http://127.0.0.1:1", "test")
            bases = graph._bases(other)
        check("Only the demo can point to a pretend Microsoft", bases == (graph.LOGIN, graph.API))

        st, _, _ = owner.call("POST", "/api/admin/settings/graph/remove")
        st2, _, s3 = owner.call("GET", "/api/admin/settings")
        check("The connection can be removed", st == 200 and s3["graph"]["configured"] is False
              and not cfg.secret("graph_client_secret"))
        st, _, js = owner.call("GET", "/api/admin/events/verify")
        check("Activity log chain is whole", st == 200 and js.get("ok"), f"{(js or {}).get('checked')} events")
    finally:
        server.shutdown()
        db.set_setting("graph_login_base", "", "self-test")
        db.set_setting("graph_api_base", "", "self-test")
        with db.tx() as c:
            for name in (owner_name, viewer_name):
                c.execute("DELETE FROM it_users WHERE username=?", (name,))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    audit.record(db, "SELFTEST", f"Intune self-test: {passed} passed, {failed} failed",
                 severity="info" if failed == 0 else "warn", actor="self-test")
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
