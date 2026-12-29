"""Self-test for Step 10.1 (5.0.0-rc.48): what IT and people see, made easier.

    python tests/selftest_step23.py fake --base <demo server> --data <demo data>   (on the VM: --server-only)

 - IO Store page, Other apps with a newer version: the laptop count opens the list of those laptops (name, person,
   the version each has), each linked to its laptop page, with Update here.
 - The IO Store app's warnings only when they help: the service not answering: quiet retries, the app starts the
   repair itself after a minute, the red warning after 5 minutes; not on the office network: one thin line after
   3 minutes, Hide for today, at once when the person does something that needs IT.
 - The VM's setup finds the SSH address also under sudo (which drops SSH_CLIENT) for --firewall.
The server part works on the demo data only and puts everything back.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402
from iostore_server import security  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"
UI = ROOT.parent / "app" / "iostore_app" / "ui"
T7 = ROOT.parent.parent / "tools" / "step7"


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def server_part(args, tag: str) -> None:
    db = Database(load(args.data))
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        check("The server part runs against the demo data only", False, args.data)
        return
    wid = f"ST23.Older{tag}"
    made = []
    try:
        pw = "St-" + secrets.token_urlsafe(18)
        made.append(security.create_user(db, f"st23-owner-{tag.lower()}", "Self Test 23 owner", "owner", pw))
        owner = PanelClient(args.base.rstrip("/"))
        owner.login(f"st23-owner-{tag.lower()}", pw)
        with db.conn() as c:
            devs = [dict(r) for r in c.execute(
                "SELECT d.id, d.name, p.display_name AS person FROM devices d LEFT JOIN people p ON p.id=d.person_id "
                "WHERE d.status='active' ORDER BY d.id LIMIT 3")]
        with db.tx() as c:
            for i, d in enumerate(devs):
                c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                          "available_version, found_utc) VALUES(?,?,?,?,?,?,?,?)",
                          (d["id"], wid.lower(), wid, "", f"ST23 Older {tag}", f"1.{i}.0", "2.0.0", _utc()))
        st, _, js = owner.call("GET", "/api/admin/other-updates")
        row = next((a for a in (js or {}).get("apps", []) if a.get("winget_id") == wid), {})
        listed = row.get("devices") or []
        want = sorted(devs, key=lambda d: (d["name"] or "").lower())
        check("Other apps with a newer version: each app lists its laptops (name, person, the version each has), "
              "so IT sees which laptops without opening each one",
              st == 200 and row.get("laptops") == len(devs) and len(listed) == len(devs)
              and [x["id"] for x in listed] == [d["id"] for d in want]
              and all(x["name"] == d["name"] and x["person"] == (d["person"] or "") for x, d in zip(listed, want))
              and {x["installed"] for x in listed} == {f"1.{i}.0" for i in range(len(devs))},
              json.dumps([st, row.get("laptops"), listed])[:500])
    finally:
        with db.tx() as c:
            c.execute("DELETE FROM jobs WHERE kind='other_update' AND payload LIKE ?", (f"%{wid}%",))
            c.execute("DELETE FROM other_updates WHERE winget_id=?", (wid,))
            c.execute("DELETE FROM other_update_versions WHERE wkey=?", (wid.lower(),))
            for uid in made:
                c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


def files_part() -> None:
    store = read(PANEL / "pages" / "Store.tsx")
    if store:
        check("The panel: the laptop count opens the list (aria-expanded), each laptop links to its page, Update here",
              "aria-expanded={open}" in store and 'href={"#/device/" + d.id}' in store and 'label="Update here"' in store
              and '"/api/admin/devices/" + d.id + "/other-updates"' in store)


def app_part() -> None:
    js, html, css = read(UI / "app.js"), read(UI / "index.html"), read(UI / "app.css")
    if not js:
        return
    refresh = js[js.find("function refreshStatus()"):js.find("function refreshStore(")]
    chrome = js[js.find("function paintChrome()"):js.find("function drawRestartBar()")]
    check("The app: the service warning waits (quiet retries), the app starts the repair itself after 1 minute, "
          "the red warning only after 5 minutes",
          "SVC_REPAIR_MS = 60000" in js and "SVC_WARN_MS = 300000" in js and 'call("repair")' in refresh
          and "S.svcSelfRepair = true" in refresh and "down >= SVC_WARN_MS" in chrome
          and "Connecting to the IO Store service" in chrome)
    check("The app: not on the office network is one thin line after 3 minutes (Hide for today), at once after "
          "something that needs IT; the offline list note waits too",
          "NET_QUIET_MS = 180000" in js and 'r.code === "offline" || r.code === "server"' in js
          and 'S.netHiddenDay !== today()' in chrome and '(slim ? " slim" : "")' in chrome
          and "S.appsOffline && !net" in chrome and 'id="bannerHide"' in html and ".banner.slim{" in css
          and "Hide for today" in html)
    check("The app's changed files are plain ASCII", all(all(ord(ch) < 128 for ch in t) for t in (js, html, css)))


def setup_part() -> None:
    setup = read(T7 / "setup.sh")
    if setup:
        check("The VM's setup: --firewall finds this SSH connection's address also under sudo (who -m)",
              "fw_ssh_from() {" in setup and "who -m" in setup and 'me="$(fw_ssh_from)"' in setup
              and 'me="${SSH_CLIENT%% *}"' not in setup)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default="")
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    tag = secrets.token_hex(3).upper()
    if args.base and args.data:
        server_part(args, tag)
    files_part()
    app_part()
    setup_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
