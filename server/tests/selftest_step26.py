"""Self-test for Step 10.4 (5.0.0-rc.51): the twelve weak points, fixed.

    python tests/selftest_step26.py fake --agent-src <agent>      (on the VM too: --server-only; no server needed)

 1. Old health is not shown as now: what a laptop said more than an hour ago is "at the last report" (grey), not a
    health problem; the counts take only fresh reports.
 2. IO Store not reporting: silent for 2 days while Intune saw the laptop in the last day; one alert per silence,
    closed by itself when the laptop reports again.
 3. Bring back undoes "Remove this laptop"; a removed laptop whose IO Store still reports (signed) is listed.
 4. Alerts about one moment (a program stopped, a password sign-in, other) close by themselves after 7 quiet days.
 5. Intune's check accepts this version or newer (Intune never puts an older IO Store back).
 6. Teams messages and emails open the exact request, the laptop's alerts or the laptop.
 7, 8. IT owners see on every page what still leaves the panel or the data unsafe (Microsoft sign-in, passwords,
    the copy off the VM).
 9. The quick view has the laptop's main actions.
 10. Devices and Users: sort by any column, tick many laptops for one action, download the list (CSV).
 11. Keyboard shortcuts (? shows them).
 12. IO Store updates itself from the server: signed on the build PC, checked by the server and by each laptop
    against the key of the IO Store installed there; never older; a ring (test laptops first); at most 25 at a time.
A throw-away database is used; nothing else is changed.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import secrets
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi, alertq, alerts, audit, golive, mailer, offsite, people, selfupdate, views  # noqa: E402
from iostore_server.db import ISO, Database  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent.parent


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _utc(minutes: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(ISO)


class FakeCfg:
    def __init__(self, folder: Path):
        self.data_dir = folder
        self.store_dir = folder / "store"
        self.store_dir.mkdir(parents=True, exist_ok=True)

    def secret(self, name):
        return ""

    def __getitem__(self, key):
        return {"base_url": "https://ioadminaccess.example.test", "org_name": "Self-test", "max_upload_mb": 200}[key]


def _key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    return k, pub


def _laptop(db: Database, name: str, *, seen_minutes: float = 0, version: str = "5.0.0-rc.51", health=None,
            intune_sync_minutes: float | None = None, tester: bool = False):
    k, pub = _key()
    now = _utc()
    with db.tx() as c:
        did, _, _, _ = agentapi.put_device(c, {"name": name, "serial": "SN-" + name, "model": "Test",
                                               "os_version": "10.0.26100", "agent_version": version,
                                               "public_key": pub}, "127.0.0.1", now)
        c.execute("UPDATE devices SET last_seen_utc=?, health_json=?, store_tester=? WHERE id=?",
                  (_utc(-seen_minutes), json.dumps(health or {}), 1 if tester else 0, did))
        if intune_sync_minutes is not None:
            c.execute("INSERT INTO intune_devices(intune_id, name, serial, device_id, seen_utc, last_sync_utc) "
                      "VALUES(?,?,?,?,?,?)", ("int-" + name, name, "SN-" + name, did, now, _utc(-intune_sync_minutes)))
    return did, k


def _headers(key, did: int, path: str, body: bytes) -> dict:
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    sig = key.sign(agentapi.signing_text("POST", path, ts, nonce, body))
    return {"x-io-device": str(did), "x-io-time": ts, "x-io-nonce": nonce, "x-io-signature": base64.b64encode(sig).decode()}


def server_part(tmp: Path) -> None:
    db = Database(tmp / "t.db")
    db.migrate()
    cfg = FakeCfg(tmp / "data")
    with db.conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(devices)")}
    check("The database keeps a removed laptop's last try and each laptop's IO Store update (version 23)",
          {"knock_utc", "update_json"} <= cols and db.schema_version() >= 23, f"version {db.schema_version()}")

    # ---------------------------------------------------------------- 1. old health
    off = {"defender": {"on": False}, "extra_admins": ["Someone"]}
    fresh, _ = _laptop(db, "ST26-FRESH", seen_minutes=2, health=off)
    old, _ = _laptop(db, "ST26-OLD", seen_minutes=8 * 60, health=off)
    rows = {r["name"]: r for r in views.devices_list(db, "all", q="ST26-")["rows"]}
    prob = {r["name"] for r in views.devices_list(db, "problems", q="ST26-")["rows"]}
    adm = {r["name"] for r in views.devices_list(db, "admins", q="ST26-")["rows"]}
    check("1. Old health is not shown as now: 8 hours ago it is 'at the last report' (grey), not a problem; the "
          "Health problems and Extra admins lists take only fresh reports",
          rows["ST26-FRESH"]["problems"] == ["Defender off", "extra admin"] and rows["ST26-OLD"]["problems"] == []
          and rows["ST26-OLD"]["old_problems"] == ["Defender off", "extra admin"] and rows["ST26-OLD"]["fresh"] is False
          and prob == {"ST26-FRESH"} and adm == {"ST26-FRESH"},
          json.dumps([rows["ST26-OLD"]["problems"], rows["ST26-OLD"]["old_problems"], sorted(prob), sorted(adm)]))

    # ---------------------------------------------------------------- 2. IO Store not reporting
    silent, _ = _laptop(db, "ST26-SILENT", seen_minutes=3 * 1440, intune_sync_minutes=60)
    _laptop(db, "ST26-AWAY", seen_minutes=3 * 1440, intune_sync_minutes=5 * 1440)        # Intune does not see it either
    nr = {r["name"] for r in views.devices_list(db, "not_reporting", q="ST26-")["rows"]}
    made1 = views.check_not_reporting(db)
    made2 = views.check_not_reporting(db)
    with db.conn() as c:
        a1 = c.execute("SELECT status FROM alerts WHERE akey='agent:silent' AND device_id=?", (silent,)).fetchone()
    audit.record(db, "LAPTOP_ONLINE", "ST26-SILENT online", device_id=silent)
    with db.conn() as c:
        a2 = c.execute("SELECT status, note FROM alerts WHERE akey='agent:silent' AND device_id=?", (silent,)).fetchone()
    detail = views.device_detail(db, silent)
    check("2. IO Store not reporting: silent 3 days while Intune saw the laptop an hour ago (not when Intune does not "
          "see it either); one alert per silence, closed by itself when the laptop reports again",
          nr == {"ST26-SILENT"} and made1 == 1 and made2 == 0 and a1 is not None and a1["status"] == "open"
          and a2["status"] == "resolved" and (detail.get("not_reporting") or {}).get("days") == 3,
          json.dumps([sorted(nr), made1, made2, dict(a2) if a2 else None]))

    # ---------------------------------------------------------------- 3. Bring back, still trying
    rid, rkey = _laptop(db, "ST26-REMOVED")
    agentapi.remove_device(db, rid, "self-test 26")
    auth = agentapi.AgentAuth(db)
    body = b"{}"
    try:
        auth.verify("POST", "/api/agent/heartbeat", _headers(rkey, rid, "/api/agent/heartbeat", body), body, "127.0.0.1")
        refused = "accepted"
    except agentapi.AgentError as exc:
        refused = exc.code
    trying = [r["name"] for r in views.devices_list(db, "still_trying", q="ST26-")["rows"]]
    back = agentapi.bring_back(db, rid, "self-test 26")
    dev = auth.verify("POST", "/api/agent/heartbeat", _headers(rkey, rid, "/api/agent/heartbeat", body), body, "127.0.0.1")
    sid, _ = _laptop(db, "ST26-SCRIPT")
    with db.tx() as c:
        agentapi.retire(c, sid, "script", _utc())
    check("3. A removed laptop whose IO Store still reports is listed (Removed, still trying); Bring back undoes "
          "Remove this laptop and its agent is accepted again; a laptop the removal script cleared cannot be brought back",
          refused == "removed" and trying == ["ST26-REMOVED"] and back is True and dev["status"] == "active"
          and agentapi.bring_back(db, sid, "self-test 26") is False, json.dumps([refused, trying, back]))

    # ---------------------------------------------------------------- 4. quiet alerts
    with db.tx() as c:
        for key, kind in (("other:st26", "other"), ("blocked:st26.exe", "blocked"), ("health:defender", "health")):
            c.execute("INSERT INTO alerts(akey, kind, device_id, title, status, first_seq, last_seq, first_utc, last_utc) "
                      "VALUES(?,?,?,?, 'open', 1, 1, ?, ?)", (key, kind, fresh, "st26 " + key, _utc(-9 * 1440), _utc(-8 * 1440)))
    closed = alertq.close_quiet(db)
    with db.conn() as c:
        st = {r["akey"]: (r["status"], r["resolved_how"], (r["note"] or "")[:16]) for r in c.execute(
            "SELECT akey, status, resolved_how, note FROM alerts WHERE title LIKE 'st26 %'")}
    check("4. Alerts about one moment (Other, Program stopped) close by themselves after 7 quiet days; a problem that "
          "lasts (Defender off) stays open until it is fixed",
          closed == 2 and st["other:st26"] == ("resolved", "auto", "Closed by itself")
          and st["blocked:st26.exe"] == ("resolved", "auto", "Closed by itself")
          and st["health:defender"][0] == "open", json.dumps(st))

    # ---------------------------------------------------------------- 6. links
    alerts.set_base_url("https://ioadminaccess.example.test/")
    card = alerts.build_message("t", link=audit.page_for("REQUEST_SENT", "info", 3, {"request_id": 12}, "request"))
    url = card["attachments"][0]["content"]["actions"][0]["url"]
    mail = mailer._link({"link": "#/alerts?device=4", "kind": "alert"}, "https://ioadminaccess.example.test")
    check("6. A Teams message opens the exact request; an email the laptop's alerts; a laptop event the laptop's page",
          url == "https://ioadminaccess.example.test/#/approvals?r=12"
          and mail == "https://ioadminaccess.example.test/#/alerts?device=4"
          and audit.page_for("X", "warn", 9, {}, "alert") == "#/device/9"
          and audit.page_for("X", "alert", 9, {}, "alert") == "#/alerts?device=9", json.dumps([url, mail]))

    # ---------------------------------------------------------------- 7, 8. unsafe go-live items
    todo = golive.urgent(db, cfg, offsite.view(db, cfg))
    keys = {t["key"] for t in todo}
    check("7, 8. IT owners see what still leaves the panel or the data unsafe: Microsoft sign-in (MFA), the copy off "
          "the VM, the nightly backup", {"ms_signin", "offsite", "backup"} <= keys, json.dumps(sorted(keys)))

    # ---------------------------------------------------------------- 10. sort and download
    names = [r["name"] for r in views.devices_list(db, "all", q="ST26-", sort="name", desc=True)["rows"]]
    csv_text = views.devices_csv(db, "all", "ST26-", "name", False)
    lines = csv_text.strip().splitlines()
    with db.tx() as c:
        c.execute("UPDATE people SET display_name='=HYPERLINK(1)' WHERE upn='st26@example.com'")
    pcsv = people.people_csv(db, "all", "", "name", False)
    check("10. The Devices list sorts by any column (here the name, Z to A); its download has every laptop of the list "
          "with health now and at the last report; the Users download too (a cell cannot become an Excel formula)",
          names == sorted(names, reverse=True) and len(names) == 5 and lines[0].startswith("Laptop,Model,")
          and len(lines) == len(names) + 1 and "Health at the last report" in lines[0]
          and pcsv.startswith("User,Email,") and "=HYPERLINK" not in pcsv.replace("'=HYPERLINK", ""),
          json.dumps(names[:4]))

    # ---------------------------------------------------------------- 12. IO Store updates itself (server)
    self_update_server(db, cfg, tmp, fresh)


def _update_zip(folder: Path, version: str, pub: str, key=None) -> tuple[Path, str]:
    """An update file like the build PC's: install.ps1 and IOStore-<v>.zip (with package.json) inside."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("package.json", json.dumps({"version": version, "update_key": pub}))
        z.writestr("agent/iostore_agent/__init__.py", f'VERSION = "{version}"\n')
    path = folder / f"IOStore-{version}-update.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("install.ps1", "# test\n")
        z.writestr(f"IOStore-{version}.zip", inner.getvalue())
    return path, inner.getvalue().hex()[:8]


def _upload(cfg, db, path: Path) -> dict:
    up = selfupdate.UpdateUpload(cfg, path.name)
    up.write(path.read_bytes())
    return up.finish(db, "self-test 26")


def _sig(key, version: str, sha: str, size: int) -> str:
    return json.dumps({"version": version, "sha256": sha, "size": size,
                       "signature": base64.b64encode(key.sign(selfupdate.signed_text(version, sha, size))).decode()})


def self_update_server(db, cfg, tmp: Path, a_laptop: int) -> None:
    k, pub = _key()
    up = tmp / "up"
    up.mkdir()
    path, _ = _update_zip(up, "5.0.0-rc.52", pub)
    f = _upload(cfg, db, path)
    errs = []
    for bad in (_sig(_key()[0], "5.0.0-rc.52", f["sha256"], f["size"]),            # another key signed it
                _sig(k, "5.0.0-rc.53", f["sha256"], f["size"])):                    # another version
        try:
            selfupdate.release(db, cfg, f["sha256"], bad, "self-test 26")
            errs.append("released")
        except selfupdate.SelfUpdateError as exc:
            errs.append(exc.message[:40])
    view = selfupdate.release(db, cfg, f["sha256"], _sig(k, "5.0.0-rc.52", f["sha256"], f["size"]), "self-test 26")
    try:
        bad_name = selfupdate.UpdateUpload(cfg, "setup.exe")
        bad_name.abort()
        name_ok = False
    except Exception:  # noqa: BLE001
        name_ok = True
    check("12. The server takes an IO Store update only when it is signed with the key inside the package and is the "
          "version it says; a test laptop ring first",
          errs[0].startswith("The signature does not match") and errs[1].startswith("The update file's name")
          and view["release"]["version"] == "5.0.0-rc.52" and view["release"]["ring"] == "testers" and name_ok,
          json.dumps(errs))

    k2, pub2 = _key()
    path2, _ = _update_zip(up, "5.0.0-rc.53", pub2)
    f2 = _upload(cfg, db, path2)
    try:
        selfupdate.release(db, cfg, f2["sha256"], _sig(k2, "5.0.0-rc.53", f2["sha256"], f2["size"]), "self-test 26")
        newkey = "released"
    except selfupdate.SelfUpdateError as exc:
        newkey = exc.status
    check("12. An update signed with a NEW key is refused (the laptops would refuse it: a new key comes only from "
          "Intune), unless IT says so", newkey == 409, str(newkey))

    tester, _ = _laptop(db, "ST26-TESTER", tester=True)
    plain, _ = _laptop(db, "ST26-PLAIN")
    oldie, _ = _laptop(db, "ST26-RC50", version="5.0.0-rc.50", tester=True)
    newer, _ = _laptop(db, "ST26-RC52", version="5.0.0-rc.52", tester=True)
    o1 = selfupdate.offer(db, tester)
    o2 = selfupdate.offer(db, plain)
    o3 = selfupdate.offer(db, oldie)
    o4 = selfupdate.offer(db, newer)
    with db.tx() as c:
        c.execute("INSERT INTO admin_sessions(device_id, started_utc, ends_utc) VALUES(?,?,?)", (tester, _utc(-5), _utc(25)))
    o5 = selfupdate.offer(db, tester)
    with db.tx() as c:
        c.execute("UPDATE admin_sessions SET ended_utc=? WHERE device_id=?", (_utc(), tester))
    selfupdate.set_ring(db, "everyone", "self-test 26")
    o6 = selfupdate.offer(db, plain)
    allowed = selfupdate.file_allowed(db, plain, view["release"]["sha256"])
    check("12. Offered to a test laptop with rc.51 (signed offer); not to another laptop while it is for test laptops, "
          "never to one before rc.51 or with the same or a newer version, never during admin time; Every laptop: "
          "the others too, and only then may they download the file",
          o1 and o1["version"] == "5.0.0-rc.52" and o1["signature"] and o2 is None and o3 is None and o4 is None
          and o5 is None and o6 and allowed, json.dumps([bool(o1), o2, o3, o4, o5, bool(o6), allowed]))

    dev = {"id": plain}
    for _ in range(selfupdate.MAX_TRIES):
        selfupdate.report(db, dev, {"state": "failed", "version": "5.0.0-rc.52", "message": "test"}, "127.0.0.1")
    o7 = selfupdate.offer(db, plain)
    with db.conn() as c:
        al = c.execute("SELECT status FROM alerts WHERE akey='agent:update' AND device_id=?", (plain,)).fetchone()
    selfupdate.retry(db, plain, "self-test 26")
    o8 = selfupdate.offer(db, plain)
    selfupdate.report(db, {"id": tester}, {"state": "installing", "version": "5.0.0-rc.52"}, "127.0.0.1")
    with db.tx() as c:
        c.execute("UPDATE devices SET agent_version='5.0.0-rc.52' WHERE id=?", (tester,))
    selfupdate.after_heartbeat(db, tester, "5.0.0-rc.51", "5.0.0-rc.52")
    with db.conn() as c:
        done = c.execute("SELECT COUNT(*) FROM events WHERE type='SELF_UPDATE_DONE' AND device_id=?", (tester,)).fetchone()[0]
    v = selfupdate.view(db)
    check("12. After 3 failed tries a laptop waits for IT (a red alert, the panel lists it; Try again); a laptop that "
          "reports the new version is done (logged); the panel counts every laptop",
          o7 is None and al is not None and al["status"] == "open" and o8 and done == 1
          and v["counts"]["done"] >= 2 and v["counts"]["too_old"] >= 1, json.dumps([o7, dict(al) if al else None, bool(o8), done, v["counts"]]))


def agent_part(args, tmp: Path) -> None:
    sys.path.insert(0, args.agent_src)
    try:
        from iostore_agent import selfupdate as su
    except ImportError as exc:
        check("The agent's selfupdate.py is there", False, str(exc))
        return
    k, pub = _key()
    offer = {"version": "5.0.0-rc.52", "sha256": "a" * 64, "size": 10}
    offer["signature"] = base64.b64encode(k.sign(su.signed_text("5.0.0-rc.52", "a" * 64, 10))).decode()
    older = dict(offer, version="5.0.0-rc.50")
    older["signature"] = base64.b64encode(k.sign(su.signed_text("5.0.0-rc.50", "a" * 64, 10))).decode()
    r = [su.check_offer(offer, "5.0.0-rc.51", pub), su.check_offer(older, "5.0.0-rc.51", pub),
         su.check_offer(offer, "5.0.0-rc.51", _key()[1]), su.check_offer(offer, "5.0.0-rc.51", ""),
         su.check_offer(dict(offer, size=11), "5.0.0-rc.51", pub)]
    check("12. The laptop takes an update only when it is newer and signed with the update key of the IO Store on it "
          "(another key, another size: refused and told; older: ignored; the source folder: never)",
          r[0] == (True, "") and r[1] == (False, "") and r[2][0] is False and "not signed" in r[2][1]
          and r[3] == (False, "") and r[4][0] is False, json.dumps(r))

    evil = tmp / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../outside.txt", "x")
    try:
        su.safe_extract(evil, tmp / "x")
        escaped = "unpacked"
    except ValueError:
        escaped = "refused"

    # a whole run with a pretend server and a pretend Windows task
    up = tmp / "agent-up"
    up.mkdir()
    path, _ = _update_zip(up, "5.0.0-rc.52", pub)
    data = path.read_bytes()
    import hashlib
    sha = hashlib.sha256(data).hexdigest()
    good = {"version": "5.0.0-rc.52", "sha256": sha, "size": len(data)}
    good["signature"] = base64.b64encode(k.sign(su.signed_text("5.0.0-rc.52", sha, len(data)))).decode()

    class FakeClient:
        def download(self, p, body, dest, sha256, max_bytes, timeout=600):
            assert body == {"sha256": sha256} and hashlib.sha256(data).hexdigest() == sha256
            Path(dest).write_bytes(data)
            return len(data)

    class Files:
        def __init__(self, d):
            self.dir = d
    agent_dir = tmp / "ProgramData" / "IOStore" / "Agent"
    agent_dir.mkdir(parents=True)
    posted, tasks = [], []
    upd = su.SelfUpdater(Files(agent_dir), lambda p, d: posted.append((p, dict(d))) or {"ok": True},
                         lambda: FakeClient(), update_key=pub, version="5.0.0-rc.51",
                         run_task=lambda xml: tasks.append(xml) or (True, ""))
    upd.run_now(good)
    state = json.loads((agent_dir / "selfupdate.json").read_text())
    states = [d["state"] for _, d in posted]
    xml = tasks[0] if tasks else ""
    check("12. The laptop downloads the update (its SHA-256 checked), unpacks it safely (a name leaving its folder is "
          "refused), checks the package's version and key, says downloading then installing, and starts install.ps1 "
          "as SYSTEM through a one-time Windows task",
          escaped == "refused" and states == ["downloading", "installing"] and state["version"] == "5.0.0-rc.52"
          and "S-1-5-18" in xml and "install.ps1" in xml and "-ExecutionPolicy Bypass" in xml
          and (agent_dir.parent / "Update" / "5.0.0-rc.52" / "install.ps1").is_file(),
          json.dumps([escaped, states, state.get("version")]))

    done = su.SelfUpdater(Files(agent_dir), lambda p, d: posted.append((p, dict(d))), lambda: None, update_key=pub,
                          version="5.0.0-rc.52", run_task=lambda xml: (True, ""))
    r1 = done.check_after_start()
    gone = not (agent_dir / "selfupdate.json").exists() and not (agent_dir.parent / "Update").exists()
    (agent_dir / "selfupdate.json").write_text(json.dumps({"version": "5.0.0-rc.52", "started_utc": _utc(-45)}))
    posted.clear()
    failed = su.SelfUpdater(Files(agent_dir), lambda p, d: posted.append((p, dict(d))), lambda: None, update_key=pub,
                            version="5.0.0-rc.51", run_task=lambda xml: (True, ""))
    r2 = failed.check_after_start()
    check("12. The new agent sees the update worked and tidies up; an agent still old 40 minutes later tells the server "
          "the install did not finish",
          r1 == "done" and gone and r2 == "failed" and bool(posted) and posted[0][1]["state"] == "failed",
          json.dumps([r1, gone, r2, posted[:1]]))

    ag = read(Path(args.agent_src) / "iostore_agent" / "agent.py")
    check("12. The agent looks at the offer in every heartbeat answer", "self.updater.consider(answer[\"self_update\"])" in ag
          and "self.updater.check_after_start()" in ag)


def builder_part(tmp: Path) -> None:
    bp = REPO / "src" / "package" / "build_package.py"
    if not bp.exists():
        return
    sys.path.insert(0, str(bp.parent))
    import build_package
    key, pub, made = build_package.update_key(tmp / "keys" / "update-signing-key.pem")
    key2, pub2, made2 = build_package.update_key(tmp / "keys" / "update-signing-key.pem")
    out = tmp / "build" / "IOStore-5.0.0-rc.52"
    out.mkdir(parents=True)
    (out / "install.ps1").write_text("# test\n")
    (out / "IOStore-5.0.0-rc.52.zip").write_bytes(b"PK\x05\x06" + b"\0" * 18)
    upd, sig = build_package.make_update(out, "5.0.0-rc.52", key)
    s = json.loads(sig.read_text())
    names = zipfile.ZipFile(upd).namelist()
    check("12. The build PC makes its update key once (the same key the next time), signs the update file next to the "
          "package folder (not in it: Intune's file is made from the folder), and the server checks that signature",
          made and not made2 and pub == pub2 and upd.parent == out.parent and sorted(names) == ["IOStore-5.0.0-rc.52.zip", "install.ps1"]
          and selfupdate.verify(pub, s["version"], s["sha256"], s["size"], s["signature"]), json.dumps(names))
    text = read(bp)
    check("12. package.json carries the update key's public half; the build has --update-key",
          '"update_key": upub' in text and "--update-key" in text)


def source_part() -> None:
    det = read(REPO / "src" / "package" / "detect.ps1")
    if det:
        check("5. Intune's check accepts this version or newer (Intune never puts an older IO Store back)",
              "function Test-AtLeast" in det and "if (-not (Test-AtLeast $version $want)" in det
              and "$version -ne $want" not in det)
    app = read(ROOT / "iostore_server" / "app.py")
    check("The server has the routes: bulk actions, list downloads, Bring back, the IO Store update (panel and laptops)",
          all(x in app for x in ('"/api/admin/devices/bulk"', '"/api/admin/devices.csv"', '"/api/admin/people.csv"',
                                 '/bring-back"', '"/api/admin/self-update/release"', '"/api/agent/self-update"',
                                 "selfupdate.file_allowed", "alerts.set_base_url(cfg[\"base_url\"])", '"safety_todo"')))
    panel = ROOT / "panel-src"
    if not panel.exists():
        return
    dv, us = read(panel / "pages" / "Devices.tsx"), read(panel / "pages" / "Users.tsx")
    dr, sh = read(panel / "shell" / "Drawer.tsx"), read(panel / "shell" / "App.tsx")
    su, ap = read(panel / "pages" / "SelfUpdate.tsx"), read(panel / "pages" / "Approvals.tsx")
    css = read(ROOT / "iostore_server" / "web" / "assets" / "app.css")
    check("9. The quick view has the laptop's main actions (check, update apps, give admin time, log, remove, bring back)",
          "function DeviceActions(" in dr and all(x in dr for x in ('"/check"', '"/other-updates"', "give({ deviceId",
                                                                    '"/remove"', '"/bring-back"', "events.csv?device=")))
    check("10. Devices and Users sort by a click on a column title, download their list; Devices ticks many laptops "
          "for one action",
          "<SortTh" in dv and "<SortTh" in us and "/api/admin/devices.csv?" in dv and "/api/admin/people.csv?" in us
          and "function BulkBar(" in dv and '"/api/admin/devices/bulk"' in dv)
    check("11. Keyboard shortcuts: G then a letter, / to search, R to refresh, ? for the list; J/K/A/N in Approvals",
          "const GO_KEYS" in sh and "function ShortcutHelp(" in sh and 'k === "?"' in sh and "function WaitKeys(" in ap)
    check("7, 8. The safety banner for IT owners; the phone menu", "function SafetyBanner(" in sh and "menubtn" in sh
          and ".menubtn{display:none}" in css and ".nav.open" in css)
    check("12. Settings, IO Store updates: upload, release to test laptops, every laptop, pause, try again",
          all(x in su for x in ('"/api/admin/self-update/upload"', '"/api/admin/self-update/release"',
                                '"/api/admin/self-update/ring"', "/api/admin/self-update/retry/")))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        server_part(tmp)
        if Path(args.agent_src, "iostore_agent", "selfupdate.py").exists():
            agent_part(args, tmp)
        else:
            check("The agent's selfupdate.py is there", False, args.agent_src)
        builder_part(tmp)
    source_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
