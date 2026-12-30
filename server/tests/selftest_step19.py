"""Self-test for Step 19 (5.0.0-rc.43): the Devices list shows each laptop's IO Store version.

    python tests/selftest_step19.py fake --base <demo server> --data <demo data> --agent-src <agent>
    (on the VM: --server-only)

 - Devices has an IO Store column: the version each laptop's agent reports; one older than the newest version on a
   laptop in use is marked (and said for screen readers); an Intune-only laptop shows a dash.
 - Show: Older IO Store lists those laptops, with its count; the search finds laptops by version (rc.36).
 - The Overview's agent versions are newest first, each a link to the laptops with it, the older ones marked.
The server part uses made-up laptops on the demo data only (removed again at the end).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, enroll, security, views  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import RESULTS, Client as PanelClient, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel-src"
NEW, OLD, ODD = "90.0.0", "90.0.0-rc.5", "test"


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def order_part() -> None:
    ks = [views.version_key(v) for v in ("5.0.0-rc.36", "5.0.0-rc.41", "5.0.0", "5.0.1-rc.1")]
    check("Versions are compared by their numbers: 5.0.0-rc.36 < 5.0.0-rc.41 < 5.0.0 < 5.0.1-rc.1; a test agent's "
          "'test' is no version",
          all(k is not None for k in ks) and ks == sorted(ks) and len(set(ks)) == 4
          and views.version_key("test") is None and views.version_key("") is None
          and views.version_key("5.0.0-rc.9") < views.version_key("5.0.0-rc.10"), json.dumps([str(k) for k in ks]))


def server_part(args, tag: str) -> None:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent.local import AgentFiles

    db = Database(load(args.data))
    if db.get_setting("demo") != "1" and "demo" not in Path(args.data).name.lower():
        check("The server part runs against the demo data only", False, args.data)
        return
    base = args.base.rstrip("/")
    made_users, devs = [], []
    try:
        name, pw = f"selftest19-owner-{tag.lower()}", "St-" + secrets.token_urlsafe(18)
        made_users.append(security.create_user(db, name, "Self Test 19 owner", "owner", pw))
        owner = PanelClient(base)
        owner.login(name, pw)
        for suffix, ver in (("N", NEW), ("O", OLD), ("T", ODD)):
            reg = agentapi.register(db, {
                "code": enroll.create(db, "self-test 19", 1, 1, None, "self-test")["code"],
                "name": f"ST19{suffix}-{tag}", "serial": f"ST19{suffix}{tag}", "model": "Self Test",
                "os_version": "Windows 11 Pro 24H2", "agent_version": ver,
                "public_key": AgentFiles.public_key_b64(Ed25519PrivateKey.generate())}, "127.0.0.1")
            devs.append(int(reg["device_id"]))
        st, _, d = owner.call("GET", "/api/admin/devices?filter=all&q=ST19&limit=500")
        mine = {r["name"]: (r.get("agent_version"), r.get("older")) for r in d.get("rows") or []
                if r["name"].endswith(tag)}
        check("Devices: each laptop has its IO Store version; one older than the newest on a laptop in use is marked "
              "older; the newest and a version that is not one ('test') are not",
              st == 200 and d.get("newest_version") == NEW and mine.get(f"ST19N-{tag}") == (NEW, False)
              and mine.get(f"ST19O-{tag}") == (OLD, True) and mine.get(f"ST19T-{tag}") == (ODD, False),
              json.dumps([st, d.get("newest_version"), mine]))
        st2, _, o = owner.call("GET", f"/api/admin/devices?filter=older&q={tag.lower()}")
        names = [r["name"] for r in o.get("rows") or []]
        check("Show: Older IO Store lists only the laptops with an older version, and counts them",
              st2 == 200 and names == [f"ST19O-{tag}"] and (o.get("counts") or {}).get("older", 0) >= 1,
              json.dumps([st2, names, (o.get("counts") or {}).get("older")]))
        st3, _, s = owner.call("GET", f"/api/admin/devices?filter=all&q={OLD}")
        check("The search finds laptops by their version", st3 == 200
              and [r["name"] for r in s.get("rows") or []] == [f"ST19O-{tag}"],
              json.dumps([st3, [r["name"] for r in s.get("rows") or []]]))
        st4, _, ov = owner.call("GET", "/api/admin/overview")
        av = ov.get("agent_versions") or []
        vs = [v.get("version") for v in av]
        check("Overview: the agent versions newest first, the older ones marked",
              st4 == 200 and vs[:1] == [NEW] and any(v.get("version") == OLD and v.get("older") for v in av)
              and not any(v.get("version") == NEW and v.get("older") for v in av), json.dumps([st4, av[:4]]))
    finally:
        with db.tx() as c:
            for d_ in devs:
                c.execute("UPDATE devices SET status='retired' WHERE id=?", (d_,))
            for uid in made_users:
                c.execute("UPDATE enroll_codes SET created_by=NULL WHERE created_by=?", (uid,))
                c.execute("DELETE FROM it_users WHERE id=?", (uid,))


def files_part() -> None:
    dev = read(PANEL / "pages" / "Devices.tsx")
    ov = read(PANEL / "pages" / "Overview.tsx")
    built = read(ROOT / "iostore_server" / "web" / "assets" / "panel.js")
    css = read(ROOT / "iostore_server" / "web" / "assets" / "app.css")
    if dev:
        check("The panel: Devices has an IO Store column (older ones marked, also for screen readers) and Show: Older IO "
              "Store; the search says it finds versions",
              ('<th scope="col">IO Store</th>' in dev or '<SortTh k="version" label="IO Store"' in dev)
              and "function VersionCell(" in dev
              and '<span className="sr">, older than {newest}</span>' in dev and 'key: "older", label: "Older IO Store"' in dev
              and "serial or version" in dev)
        check("The panel: the Overview's agent versions are links to the laptops with each version",
              '"#/devices?q=" + encodeURIComponent(v.version)' in ov and ".warnlink{" in css)
    else:
        check("The panel's built page has the IO Store column and Older IO Store",
              "Older IO Store" in built and "#/devices?q=" in built)
    check("The changed files are plain ASCII",
          all(all(ord(ch) < 128 for ch in t) for t in (dev, ov, css, read(ROOT / "iostore_server" / "views.py"))))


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
    order_part()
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
