"""Step 6q self-test: the Overview page and Intune reads that survive a network problem.

    python tests\\selftest_step6q.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only. Everything runs in a throw-away database and on this PC (127.0.0.1); nothing is sent to Microsoft
and the demo data is not changed (one line "Step 6q self-test" is added to its activity log).
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import graph, views  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

ISO = "%Y-%m-%dT%H:%M:%SZ"
WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"


class FakeCfg:
    """What graph.settings needs from the server's settings: the client secret and the address."""

    def __init__(self):
        self.secrets = {"graph_client_secret": "x" * 40}

    def secret(self, name):
        return self.secrets.get(name, "")

    def __getitem__(self, key):
        return {"base_url": "https://127.0.0.1:8600", "org_name": "Self-test"}[key]


def resetting_server():
    """A server on this PC that cuts every connection (what Windows reports as WinError 10054)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    hits = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            hits.append(1)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            try:
                c.recv(64)
            except OSError:
                pass
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv, hits


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def events(db, kind):
    with db.conn() as c:
        return c.execute("SELECT COUNT(*) FROM events WHERE type=?", (kind,)).fetchone()[0]


def fake(args) -> int:
    demo = Database(load(args.data))

    # ---------------------------------------------------------------- 1. Intune: network problems
    graph.NET_WAITS = (0.2, 0.2)       # the real waits are 2 and 5 seconds
    srv, hits = resetting_server()
    port = srv.getsockname()[1]
    g = graph.Graph("t", "c", "s", login=f"http://127.0.0.1:{port}", api=f"http://127.0.0.1:{port}", timeout=5)
    err = None
    try:
        g.token()
    except graph.GraphError as exc:
        err = exc
    check("Intune: a connection the network cuts is tried 3 times before it counts as failed",
          err is not None and len(hits) == 3, f"{len(hits)} tries")
    text = str(err or "")
    check("Intune: the message says it in plain words, with the Windows code for IT",
          err is not None and err.network and text.startswith("This server could not reach login.microsoftonline.com: "
                                                             "the network cut the connection")
          and "A firewall or proxy can do this." in text and "forcibly" not in text, text)
    hits.clear()
    g._token, g._expires = "x", time.time() + 3600
    try:
        g._get(f"http://127.0.0.1:{port}/v1.0/deviceManagement/managedDevices", "devices")
        err = None
    except graph.GraphError as exc:
        err = exc
    check("Intune: reading the laptops is tried 3 times too",
          err is not None and err.network and len(hits) == 3 and "graph.microsoft.com" in str(err), f"{len(hits)} tries")
    srv.close()
    g2 = graph.Graph("t", "c", "s", login=f"http://127.0.0.1:{free_port()}", timeout=5)
    try:
        g2.token()
        err = None
    except graph.GraphError as exc:
        err = exc
    check("Intune: a refused connection is explained too", err is not None and err.network
          and "the connection was refused" in str(err), str(err))
    slow = socket.socket()
    slow.bind(("127.0.0.1", 0))
    slow.listen(4)
    g3 = graph.Graph("t", "c", "s", login=f"http://127.0.0.1:{slow.getsockname()[1]}", timeout=1)
    try:
        g3.token()
        err = None
    except graph.GraphError as exc:
        err = exc
    slow.close()
    check("Intune: no answer in time is explained", err is not None and "it did not answer in time" in str(err), str(err))
    check("Intune: a wrong secret is not a network problem (no quick retry)",
          not graph.GraphError("The client secret is wrong.").network)

    # ---------------------------------------------------------------- 2. Intune: what is kept and when it tries again
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "t.db")
        db.migrate()
        cfg = FakeCfg()
        db.set_setting("graph_tenant_id", "12345678-abcd-1234-abcd-1234567890ab", "test")
        db.set_setting("graph_client_id", "12345678-abcd-1234-abcd-1234567890ac", "test")
        db.set_setting("graph_last_sync_utc", (datetime.now(timezone.utc) - timedelta(minutes=20)).strftime(ISO), "test")
        msg = "This server could not reach login.microsoftonline.com: the network cut the connection (WinError 10054)."
        before = events(db, "IT_GRAPH_FAILED")
        graph.record_failure(db, cfg, msg, "system (Intune sync)", network=True)
        s1 = graph.settings(db, cfg)
        nxt = datetime.strptime(s1["next_try_utc"], ISO).replace(tzinfo=timezone.utc)
        mins = (nxt - datetime.now(timezone.utc)).total_seconds() / 60
        check("Intune: after a network problem the next read comes 5 minutes later (not 30)", 4 <= mins <= 5.1,
              f"{mins:.1f} minutes")
        since = s1["error_since_utc"]
        time.sleep(1.1)
        graph.record_failure(db, cfg, msg, "system (Intune sync)", network=True)
        graph.record_failure(db, cfg, msg, "system (Intune sync)", network=True)
        s2 = graph.settings(db, cfg)
        check("Intune: the same failure again is logged once (no line every 5 minutes)",
              events(db, "IT_GRAPH_FAILED") - before == 1, f"{events(db, 'IT_GRAPH_FAILED') - before} lines")
        check("Intune: 'failing since' keeps the time of the first failure",
              since and s2["error_since_utc"] == since and s2["last_error_utc"] != since, f"{since} / {s2['last_error_utc']}")
        check("Intune: the settings answer can be sent as JSON (times are text)",
              isinstance(json.dumps(s2), str) and isinstance(s2["next_try_utc"], str) and s2["error_network"] is True)
        graph.record_failure(db, cfg, "The client secret has expired. Make a new secret in the app registration.",
                             "system (Intune sync)", network=False)
        s3 = graph.settings(db, cfg)
        mins = (datetime.strptime(s3["next_try_utc"], ISO).replace(tzinfo=timezone.utc)
                - datetime.now(timezone.utc)).total_seconds() / 60
        check("Intune: a setting problem waits the normal 30 minutes, and a new problem is logged",
              29 <= mins <= 30.1 and events(db, "IT_GRAPH_FAILED") - before == 2 and not s3["error_network"], f"{mins:.1f} minutes")
        sched = graph.GraphScheduler(db, cfg)
        check("Intune: the timer waits until the next read is due", sched.due() is False)
        db.set_setting("graph_last_sync_utc", (datetime.now(timezone.utc) - timedelta(minutes=50)).strftime(ISO), "test")
        db.set_setting("graph_last_error_utc", (datetime.now(timezone.utc) - timedelta(minutes=31)).strftime(ISO), "test")
        check("Intune: the timer reads again once it is due", sched.due() is True)
        # a good read clears the problem
        for k in ("graph_last_error", "graph_last_error_net", "graph_error_since_utc"):
            db.set_setting(k, "", "test")
        s4 = graph.settings(db, cfg)
        check("Intune: after a good read no problem and no 'failing since' are shown",
              s4["last_error"] is None and s4["error_since_utc"] is None and not s4["error_network"])

        # ---------------------------------------------------------------- 3. Overview counts every laptop
        now = datetime.now(timezone.utc).strftime(ISO)
        with db.tx() as c:
            for n in range(520):
                c.execute("INSERT INTO devices(name, public_key, registered_utc, agent_version, status) VALUES (?,?,?,?,?)",
                          (f"SELFTEST-OV-{n:03d}", f"key-{n}", now, "5.0.0-rc.12" if n < 300 else "5.0.0-rc.11", "active"))
            for n in range(12):
                c.execute("INSERT INTO intune_devices(intune_id, name, seen_utc) VALUES (?,?,?)",
                          (f"selftest-int-{n}", f"SELFTEST-INT-{n:02d}", now))
        o = views.overview(db, graph.settings(db, cfg))
        total = sum(v["count"] for v in o["agent_versions"])
        check("Overview: agent versions count every laptop (more than 500)",
              total == 520 and {v["version"]: v["count"] for v in o["agent_versions"]} == {"5.0.0-rc.12": 300, "5.0.0-rc.11": 220},
              ", ".join(f"{v['version']} on {v['count']}" for v in o["agent_versions"]))
        check("Overview: the laptop counts include laptops known only from Intune",
              o["device_counts"]["all"] == 532 and o["device_counts"]["no_agent"] == 12, json.dumps(o["device_counts"]))
        check("Overview: the Intune part has the times the page shows", all(k in o["intune"] for k in (
            "last_error", "last_error_utc", "error_since_utc", "next_try_utc", "sync_minutes")) and json.dumps(o))
        check("Overview: up to 30 events are sent, so the page can fill its left column",
              views.OVERVIEW_RECENT == 30 and len(o["recent"]) <= 30)

    o = views.overview(demo, None)
    check("Overview: the demo data gives an answer that can be sent as JSON", isinstance(json.dumps(o), str),
          f"{sum(v['count'] for v in o['agent_versions'])} laptops with the agent, {len(o['recent'])} events")

    # ---------------------------------------------------------------- 4. the page itself
    pj = panelsrc.source()           # the panel's React source (src/server/panel-src)
    css = (WEB / "assets" / "app.css").read_text(encoding="utf-8")
    dot = next((line for line in css.splitlines() if line.startswith(".dot{")), "")
    check("Panel: a status line wraps inside its card (it never runs past the edge)",
          "nowrap" not in dot and "overflow-wrap:anywhere" in dot and "max-width:100%" in dot, dot[:90])
    check("Panel: the alert tile and the Intune message stay inside their cards",
          ".stat .v.txt{display:-webkit-box;-webkit-line-clamp:3" in css and ".clamp3{" in css
          and '<p className="small clamp3" title={i.last_error}>{i.last_error}</p>' in pj)
    check("Panel: Overview is two columns that end on the same line",
          ".ovgrid{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:16px;align-items:stretch}" in css
          and ".ovcol .grow,.ovcol .ovfeed{flex:1 1 auto}" in css and "<div ref={leftCol} className=\"ovcol\">" in pj and "<div ref={rightCol} className=\"ovcol\">" in pj)
    check("Panel: the newest events fill the left column down to where the right one ends",
          "l = leftCol.current" in pj and "l.offsetHeight > r.offsetHeight" in pj
          and "window.addEventListener(\"resize\", onResize);" in pj and "const FEED_SENT = 30;" in pj)
    check("Panel: in a narrow window it is one column with the events last",
          "@media (max-width:1100px){.ovgrid{display:flex;flex-direction:column}.ovcol{display:contents}.ovfeed{order:2}}" in css)
    check("Panel: the Intune part says when it failed, what is shown and when it tries again",
          '"Last read failed "' in pj and '"The lists show what was read "' in pj and '"Next try "' in pj
          and '"Failing since "' in pj)
    check("Panel: the old Overview layout is gone", "needgrid" not in pj and "stackcol" not in pj and ".needgrid" not in css)
    return finish(demo, "Step 6q self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", default="")
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", default="")
    a.add_argument("--app-src", default="")
    args = p.parse_args()
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
