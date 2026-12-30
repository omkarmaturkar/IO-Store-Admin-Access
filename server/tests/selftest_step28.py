"""Self-test for Step 10.6 (5.0.0-rc.53): what the screen-by-screen check of the panel and the IO Store app found.

    python tests/selftest_step28.py fake      (on the VM too: --server-only; no server needed)

 - A window (Install an app, Change time, the shortcut list) closes when the page changes (a link, the browser's Back).
 - The counts in the menu and the top bar load on every page, also when it is opened from a Teams link or reloaded.
 - The person's quick view: Give admin time also for someone who never had it; Decide for a waiting request; the
   admin time line says the laptop and until when.
 - Change time no longer looks turned off (small buttons kept grey text); the admin buttons stay side by side.
 - Phones: admin time, Users and waiting requests stack, so End now, Change time, Approve and Say no are on screen.
 - IO Store page: a search and filters (Testing, IT approves, New version going out, Taken out); Back to testing is in
   Change; History is a button next to Change.
 - "IO Store not reporting" alerts have a short title; what to check is under it.
 - The IO Store app: admin time is asked on one screen (how long, why, Ask IT), not in three steps.
A throw-away database is used; nothing else is changed.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, people  # noqa: E402
from iostore_server.db import ISO, Database  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


def _pub() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def server_part(tmp: Path) -> None:
    db = Database(tmp / "t.db")
    db.migrate()
    now = _utc()
    with db.tx() as c:
        pid = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                            ("st28@example.com", "Self Test 28", now, now)).lastrowid)
        never = int(c.execute("INSERT INTO people(upn, display_name, created_utc, updated_utc) VALUES(?,?,?,?)",
                              ("st28b@example.com", "Self Test 28 B", now, now)).lastrowid)
        f = {"name": "ST28-A", "serial": "SN28A", "model": "Test", "os_version": "10.0.26100", "agent_version": "5.0.0-rc.52",
             "public_key": _pub()}
        a, _, _, _ = agentapi.put_device(c, f, "127.0.0.1", now)
        c.execute("UPDATE devices SET person_id=?, last_seen_utc=? WHERE id=?", (pid, now, a))
        c.execute("INSERT INTO admin_sessions(device_id, person_id, started_utc, ends_utc) VALUES(?,?,?,?)",
                  (a, pid, _utc(-5), _utc(25)))
    per = people.person_detail(db, pid)
    adm = per.get("admin") or {}
    check("The person's quick view gets what its admin time line needs: the laptop and until when",
          adm.get("state") == "active" and adm.get("device_name") == "ST28-A" and bool(adm.get("ends_utc"))
          and adm.get("session_id"), json.dumps(adm))
    other = people.person_detail(db, never).get("admin") or {}
    check("Someone who never had admin time has a state too (the quick view offers Give admin time for everyone)",
          other.get("state") in ("none", "off") and "session_id" not in other, json.dumps(other))


def source_part() -> None:
    views = read(ROOT / "iostore_server" / "views.py")
    i = views.find('audit.record(db, "LAPTOP_NOT_REPORTING"')
    part = views[i:i + 900]
    check('"IO Store not reporting": a short title (Intune saw the laptop in the last day); what to check is under it',
          i > 0 and "(Intune saw the laptop in the last day)" in part and '"what_to_check":' in part
          and "may be stopped, removed or broken" not in part.split('"what_to_check":')[0])

    panel = ROOT / "panel-src"
    if panel.exists():
        app = read(panel / "shell" / "App.tsx")
        drawer = read(panel / "shell" / "Drawer.tsx")
        store = read(panel / "pages" / "Store.tsx")
        form = read(panel / "pages" / "StoreForm.tsx")
        appr = read(panel / "pages" / "Approvals.tsx")
        users = read(panel / "pages" / "Users.tsx")
        events = read(panel / "lib" / "events.tsx")
        css = read(ROOT / "iostore_server" / "web" / "assets" / "app.css")
        check("A window and the shortcut list close when the page changes (a link, the browser's Back)",
              "const onHash = () => { setModal(null); setKeysOpen(false); rerender(); };" in app)
        check("The counts in the menu and the top bar load on every page, also opened from a link or reloaded",
              'if (firstName !== "users" && firstName !== "people" && firstName !== "overview") refreshSummary(true)' in app)
        check("Person quick view: Give admin time for everyone without running admin time; Decide for a waiting request; "
              "the admin time line says the laptop and until when",
              '(!p.admin || p.admin.state !== "active") && me.role === "owner"' in drawer
              and '"#/approvals?r=" + p.admin.request_id' in drawer and '", until " + hm(new Date(p.admin.ends_utc))' in drawer)
        check("IO Store page: a search and filters; Back to testing moved into Change; History next to Change",
              '<SearchBox id="sq"' in store and '"New version going out"' in store and "function inView(" in store
              and 'label="Back to testing"' not in store and 'label="Back to testing"' in form
              and store.count('onClick={() => openDrawer("apphistory", a.id)}>History</button>') == 2)
        check("Phones: the admin time, Users and waiting request tables stack; picking a request goes to it",
              appr.count("stackphone") == 2 and 'className="t stackphone"' in users and ".t.stackphone thead{display:none}" in css
              and 'pane.scrollIntoView({ block: "start"' in appr)
        check("Small buttons keep their button colour (Change time looked turned off); admin buttons side by side",
              ".btn.small{color:var(--ink)}" in css and ".admacts .btn{white-space:nowrap}" in css
              and ".io .countrow.admrow{flex-wrap:wrap" in css and "what_to_check" in events)

    app_ui = ROOT.parent / "app" / "iostore_app" / "ui"
    js = read(app_ui / "app.js")
    if js:
        i = js.find("  function adminForm() {")
        form_js = js[i:js.find("  function closesAtEnd() {")]
        check("IO Store app: admin time is asked on one screen (how long, why, Ask IT), not three steps",
              i > 0 and "next1" not in form_js and "Check and send" not in form_js and "stepper" not in js
              and '"Ask IT"' in form_js and 'call("request_admin", chosen, text, extra || {})' in form_js
              and "text.length < 5" in form_js and "fields.read()" in form_js)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default="")
    p.add_argument("--server-only", action="store_true")
    p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        server_part(Path(tmp))
    source_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
