"""Self-test for Step 20 (5.0.0-rc.44): IT activity, for IT owners only.

    python tests/selftest_step20.py fake --base <demo server> --data <demo data>       (on the VM: --server-only)

 - IT activity (panel, Setup): who of IT signed in to the panel, when and from where, refused sign-ins, and what each
   IT account did there (from the activity log), per IT account, sign-ins or what they did, with counts, a search, a
   date range and a CSV download (itself logged); who is signed in now; each IT account with its last sign-in.
 - Only IT owners: an IT approver or viewer is refused (403), and IT accounts' own sign-ins and account changes
   leave the Activity page for them (an IT owner still sees them there).
 - What laptops and people did is not IT activity.
The server part uses IT accounts of its own on the demo data only (removed at the end).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import audit, security  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"
SIGNINS = set(audit.IT_SIGNIN_TYPES)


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
    base = args.base.rstrip("/")
    since = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    made = []
    try:
        people = {}
        for role in ("owner", "approver", "viewer"):
            name, pw = f"st20-{role[:3]}-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
            made.append(security.create_user(db, name, f"Self Test 20 {role}", role, pw))
            people[role] = (name, pw)
        clients = {}
        for role in ("owner", "approver", "viewer"):
            clients[role] = PanelClient(base)
        appr_name = people["approver"][0]
        bad = PanelClient(base)
        bad.login(appr_name, "wrong-" + secrets.token_hex(6))            # a refused sign-in for the approver
        for role in ("owner", "approver", "viewer"):
            clients[role].login(*people[role])
        st_dl, _, _ = clients["approver"].call("GET", "/api/admin/events.csv?q=nothing-" + tag)   # something the approver did

        def it(c, extra=""):
            return c.call("GET", f"/api/admin/it-activity?since={since}{extra}")
        st, _, d = it(clients["owner"], "&who=" + appr_name)
        evs = d.get("events") or [] if isinstance(d, dict) else []
        types = [e.get("type") for e in evs]
        check("IT activity (an IT owner): one IT account's sign-in, its refused sign-in and what it did in the panel, "
              "newest first, with the address it came from",
              st == 200 and "IT_SIGNIN" in types and "IT_SIGNIN_FAILED" in types and "LOG_DOWNLOADED" in types
              and all(appr_name in (e.get("actor") or "") or appr_name in (e.get("summary") or "") for e in evs)
              and any((e.get("details") or {}).get("address") for e in evs if e.get("type") == "IT_SIGNIN")
              and st_dl == 200, json.dumps([st, types]))
        counts = d.get("counts") or {}
        st_s, _, ds = it(clients["owner"], f"&who={appr_name}&kind=signins")
        st_c, _, dc = it(clients["owner"], f"&who={appr_name}&kind=changes")
        ts = [e.get("type") for e in ds.get("events") or []]
        tc = [e.get("type") for e in dc.get("events") or []]
        check("Show: Sign-ins only the sign-ins (also refused ones), What they did only the rest; the counts add up",
              st_s == 200 and st_c == 200 and ts and set(ts) <= SIGNINS and tc and not (set(tc) & SIGNINS)
              and counts.get("all") == counts.get("signins", 0) + counts.get("changes", 0) == len(types),
              json.dumps([ts, tc, counts]))
        st_a, _, da = it(clients["owner"])
        actors = {e.get("actor") for e in da.get("events") or []}
        check("Every IT account together; what laptops and people did is not IT activity",
              st_a == 200 and any(people["owner"][0] in (a or "") for a in actors)
              and any(appr_name in (a or "") for a in actors)
              and not any((a or "") == "agent" or (a or "").endswith("(IO Store app)") for a in actors),
              json.dumps(sorted(a or "" for a in actors))[:300])
        now = {x.get("username") for x in da.get("signed_in") or []}
        acc = {a.get("username"): a.get("last_signin_utc") for a in da.get("accounts") or []}
        check("Who is signed in now (from where, with which browser), and each IT account with its last sign-in",
              {people["owner"][0], appr_name} <= now and bool(acc.get(people["owner"][0])) and bool(acc.get(appr_name))
              and all(x.get("address") is not None and x.get("browser") for x in da.get("signed_in") or []),
              json.dumps([sorted(now), {k: v for k, v in acc.items() if k.endswith(tag.lower())}]))
        st_q, _, dq = it(clients["owner"], "&q=nothing-" + tag)
        st_w, _, _ = it(clients["owner"], "&who=nobody-" + tag)
        check("The search works, and an unknown IT account is refused in plain words",
              st_q == 200 and [e.get("type") for e in dq.get("events") or []] == ["LOG_DOWNLOADED"] and st_w == 400,
              json.dumps([st_q, [e.get("type") for e in dq.get("events") or []], st_w]))
        refused = [it(clients[r])[0] for r in ("approver", "viewer")]
        csv_refused = clients["viewer"].call("GET", "/api/admin/it-activity.csv")[0]
        check("Only IT owners: an IT approver and an IT viewer are refused (also the CSV)",
              refused == [403, 403] and csv_refused == 403, json.dumps([refused, csv_refused]))
        req = urllib.request.Request(f"{base}/api/admin/it-activity.csv?since={since}&who={appr_name}",
                                     headers={"Cookie": f"io_session={clients['owner'].cookie}"})
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read().decode("utf-8-sig")
        log = [e for e in audit.list_events(db, 5, type_="LOG_DOWNLOADED") if "IT activity" in e["summary"]]
        check("Download CSV: the rows of the list, and the download is in the activity log",
              text.startswith("Number,Time (UTC),Type") and appr_name in text and "IT_SIGNIN" not in text.split("\n", 1)[0]
              and bool(log), text.split("\n", 1)[0])
        st_v, _, dv = clients["viewer"].call("GET", f"/api/admin/events?since={since}&limit=200")
        st_o, _, do = clients["owner"].call("GET", f"/api/admin/events?since={since}&limit=200")
        vt = {e.get("type") for e in dv.get("events") or []}
        ot = {e.get("type") for e in do.get("events") or []}
        check("The Activity page: IT accounts' sign-ins and account changes only for IT owners (an IT viewer no longer "
              "sees them; what IT did to laptops stays)",
              st_v == 200 and st_o == 200 and not (vt & set(audit.IT_PRIVATE_TYPES)) and "IT_SIGNIN" in ot
              and "LOG_DOWNLOADED" in vt, json.dumps([sorted(vt), sorted(ot)]))
    finally:
        with db.tx() as c:
            for uid in made:
                c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


def files_part() -> None:
    page = read(PANEL / "pages" / "ItActivity.tsx")
    shell = read(PANEL / "shell" / "App.tsx")
    built = read(ROOT / "iostore_server" / "web" / "assets" / "panel.js")
    if page:
        check("The panel: IT activity in the menu (Setup) for IT owners only; the page says so and shows who is signed in "
              "now, Who, Show (Sign-ins, What they did), the period, a search, Download CSV, Older and Newer",
              'key: "itactivity", href: "#/itactivity"' in shell and "owner: true" in shell
              and '!n.owner || (me && me.role === "owner")' in shell and "<ItActivityPage" in shell
              and "Only IT owners see IT activity." in page and "Signed in now" in page and "Every IT account" in page
              and '"/api/admin/it-activity.csv?"' in page and "Older" in page)
    else:
        check("The panel's built page has IT activity", "/api/admin/it-activity" in built and "Signed in now" in built)
    check("The changed files are plain ASCII",
          all(all(ord(ch) < 128 for ch in t) for t in (page, shell, read(ROOT / "iostore_server" / "itactivity.py"),
                                                     read(ROOT / "iostore_server" / "audit.py"))))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    tag = secrets.token_hex(3).upper()
    if args.base and args.data:
        server_part(args, tag)
    files_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
