"""Demo data: made-up people and laptops, so the panel screens can be seen before
the agent exists. It only works in a data folder whose name contains "demo", and
it starts that folder from empty every time. Real data is never touched.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import alertq, audit
from .config import Config
from . import pg
from .db import ISO, Database, forget_pool

PEOPLE = [
    # name, department, laptops, minutes since last report (None = online now)
    ("Rohan Mehta", "Engineering", ["IOTPL341PC341"], None),
    ("Priya Sharma", "Engineering", ["IOTPL366PC366"], None),
    ("Ishita Rao", "Design", ["IOTPL380PC380"], None),
    ("Aditya Joshi", "Engineering", ["IOTPL371PC371"], None),
    ("Neha Patil", "Engineering", ["IOTPL388PC388"], None),
    ("Sneha Kulkarni", "QA", ["IOTPL372PC372"], None),
    ("Vikram Nair", "Network", ["IOTPL392PC392", "IOTPL401PC401"], None),
    ("Karan Deshmukh", "Sales", ["IOTPL359PC359"], 2 * 24 * 60 + 40),
    ("Meera Iyer", "Design", ["IOTPL377PC377"], None),
    ("Arjun Singh", "Support", ["IOTPL363PC363"], 95),
    ("Divya Menon", "HR", ["IOTPL384PC384"], None),
    ("Rahul Kapoor", "Finance", ["IOTPL395PC395"], 6 * 24 * 60),
]

APPS = [
    # name, publisher, version, source
    ("Microsoft 365 Apps", "Microsoft", "16.0.18129", "intune"),
    ("Microsoft Edge", "Microsoft", "131.0.2903", "preinstalled"),
    ("Microsoft Teams", "Microsoft", "24295.605", "intune"),
    ("Google Chrome", "Google LLC", "131.0.6778", "preinstalled"),
    ("7-Zip 24.08", "Igor Pavlov", "24.08", "store"),
    ("Zoom Workplace", "Zoom Video Communications", "6.3.1", "store"),
    ("Notepad++", "Notepad++ Team", "8.7.1", "store"),
    ("Visual Studio Code", "Microsoft", "1.96.0", "store"),
    ("Git", "The Git Development Community", "2.47.1", "store"),
    ("Docker Desktop", "Docker Inc.", "4.36.0", "store_approved"),
    ("Python 3.14.2", "Python Software Foundation", "3.14.2", "store_approved"),
    ("Adobe Acrobat Reader", "Adobe", "24.005", "intune"),
]


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO)


def make(data_dir: str | Path, copy_users_from: str | Path | None = None) -> dict:
    folder = Path(data_dir).resolve()
    if "demo" not in folder.name.lower():
        raise SystemExit("Demo data is only made in a folder whose name contains 'demo'.")
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("iostore.db", "iostore.db-wal", "iostore.db-shm"):
        (folder / name).unlink(missing_ok=True)
    cfg_path = folder / "config.json"
    if not cfg_path.exists():
        cfg_path.write_text(json.dumps({"port": 8601, "base_url": "http://127.0.0.1:8601", "backup_time": "23:59"},
                                       indent=2) + "\n", encoding="utf-8")
    cfg = Config(folder).ensure()
    target = cfg.db_target()
    if isinstance(target, pg.PgTarget):               # PostgreSQL: the demo database is made new
        forget_pool(target)
        pg.drop_database(target)
        pg.create_database(target)
    db = Database(cfg)
    db.migrate()
    alertq.fill(db)
    with db.tx() as c:
        c.execute("INSERT INTO meta(key, value) VALUES('demo', '1') ON CONFLICT(key) DO UPDATE SET value='1'")

    copied = 0
    if copy_users_from:
        src_dir = Path(copy_users_from).resolve()
        src_cfg = Config(src_dir)
        if (src_dir / "config.json").exists():
            src_cfg.ensure()
        if src_cfg.uses_postgres or (src_dir / "iostore.db").exists():
            with Database(src_cfg).conn() as s:
                users = s.execute("SELECT * FROM it_users WHERE active=1 AND username NOT LIKE 'selftest-%'").fetchall()
            with db.tx() as c:
                for u in users:
                    c.execute("INSERT INTO it_users(username, display_name, role, pw_hash, active, created_utc, "
                              "pw_changed_utc) VALUES(?,?,?,?,1,?,?)",
                              (u["username"], u["display_name"], u["role"], u["pw_hash"], u["created_utc"],
                               u["pw_changed_utc"]))
                    copied += 1

    rnd = random.Random(1954)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    events: list[tuple] = []  # (time, type, summary, severity, actor, device, person, details)

    def ev(when, type_, summary, sev="info", actor="agent", dev=None, per=None, details=None):
        events.append((when, type_, summary, sev, actor, dev, per, details or {}))

    person_ids: dict[str, int] = {}
    device_ids: dict[str, int] = {}
    with db.tx() as c:
        for name, dept, laptops, minutes_ago in PEOPLE:
            upn = name.lower().replace(" ", ".") + "@infoorigin.com"
            created = _ts(now - timedelta(days=30))
            pid = c.execute("INSERT INTO people(upn, display_name, department, created_utc, updated_utc) "
                            "VALUES(?,?,?,?,?)", (upn, name, dept, created, created)).lastrowid
            person_ids[name] = pid
            for i, lap in enumerate(laptops):
                seen = now - timedelta(minutes=minutes_ago if minutes_ago is not None else rnd.randint(0, 1),
                                       seconds=rnd.randint(5, 50))
                disk_total = rnd.choice([237, 476, 512])
                health = {
                    "windows": "11 Business 24H2", "build": "26100.2605",
                    "model": rnd.choice(["Dell Latitude 5440", "Dell Latitude 5450", "Lenovo ThinkPad T14 Gen 5"]),
                    "defender": {"on": True, "updated": "today"}, "bitlocker": {"on": True},
                    "firewall": {"on": True}, "disk_free_gb": rnd.randint(40, disk_total - 60),
                    "disk_total_gb": disk_total, "last_boot_utc": _ts(now - timedelta(days=rnd.randint(0, 4), hours=3)),
                    "extra_admins": [],
                    "admins": [{"sid": "S-1-5-21-1004-2004-3004-500", "name": f"{lap}\\Administrator"},
                               {"sid": "S-1-12-1-657610482-1077572932-4076070300-829298144",
                                "name": "S-1-12-1-657610482-1077572932-4076070300-829298144"},
                               {"sid": "S-1-12-1-2788227502-1213091092-4088687781-1662365751",
                                "name": "S-1-12-1-2788227502-1213091092-4088687781-1662365751"}],
                    "local_accounts": [{"name": "Administrator", "enabled": False},
                                       {"name": "DefaultAccount", "enabled": False},
                                       {"name": "Guest", "enabled": False},
                                       {"name": "WDAGUtilityAccount", "enabled": False}],
                    "local_accounts_new": [],
                    "signed_in": {"upn": upn, "display_name": name,
                                  "account": "AzureAD\\" + name.replace(" ", ""),
                                  "sid": f"S-1-12-1-{1000000 + sum(map(ord, name)) * 7919}-{2000000 + i}-{3000000 + len(name)}-1"},
                    "problems": [],
                }
                baseline = {"admins": [m["sid"] for m in health["admins"]], "admins_utc": created,
                            "accounts": ["administrator", "defaultaccount", "guest", "wdagutilityaccount"],
                            "accounts_utc": created, "apps_done": True}
                if name == "Aditya Joshi":
                    health["local_accounts"].append({"name": "support1", "enabled": True})
                    health["local_accounts_new"] = ["support1"]
                did = c.execute(
                    "INSERT INTO devices(name, serial, model, os_version, agent_version, public_key, person_id, "
                    "registered_utc, last_seen_utc, last_ip, health_json, baseline_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (lap, f"DEMO{rnd.randint(100000, 999999)}", health["model"], "Windows 11 Business 24H2",
                     "5.0.0", "demo-key", pid, created, _ts(seen), f"10.20.{rnd.randint(1, 9)}.{rnd.randint(10, 250)}",
                     json.dumps(health), json.dumps(baseline)),
                ).lastrowid
                device_ids[lap] = did
                picks = APPS[:4] + rnd.sample(APPS[4:], rnd.randint(3, 6))
                for app_name, pub, ver, source in picks:
                    first = now - timedelta(days=rnd.randint(3, 90))
                    c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, install_date, scope, "
                              "source, first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?)",
                              (did, app_name.lower().replace(" ", "-"), app_name, ver, pub,
                               first.strftime("%Y-%m-%d"), "machine", source, _ts(first), _ts(now)))

        P, D = person_ids, device_ids

        # what Intune knows: every agent laptop, plus two laptops where the agent is not installed yet
        pooja = c.execute("INSERT INTO people(upn, display_name, department, job_title, created_utc, updated_utc) "
                          "VALUES(?,?,?,?,?,?)", ("pooja.menon@infoorigin.com", "Pooja Menon", "HR", "HR Executive",
                                                  _ts(now - timedelta(days=3)), _ts(now - timedelta(days=3)))).lastrowid
        rows = c.execute("SELECT d.id, d.name, d.serial, d.model, p.upn, p.display_name, d.person_id FROM devices d "
                         "JOIN people p ON p.id=d.person_id").fetchall()
        extra = [(None, "IOTPL405PC405", "PF4XK2LM", "Lenovo ThinkPad T14 Gen 5", "divya.menon@infoorigin.com",
                  "Divya Menon", P["Divya Menon"]),
                 (None, "IOTPL409PC409", "PF4XK9QA", "Lenovo ThinkBook 14 G7 ARP", "pooja.menon@infoorigin.com",
                  "Pooja Menon", pooja)]
        for n_, (did_, dname, serial, model, upn, uname, pid_) in enumerate(list(rows) + extra):
            maker, _, mod = (model or "").partition(" ")
            c.execute("INSERT INTO intune_devices(intune_id, entra_device_id, name, serial, manufacturer, model, os_version, "
                      "upn, user_name, compliance, ownership, enrolled_utc, last_sync_utc, encrypted, storage_total_gb, "
                      "storage_free_gb, device_id, person_id, seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (f"demo-intune-{n_:04d}", f"demo-entra-{n_:04d}", dname, serial, maker, mod, "10.0.26100.2605",
                       upn, uname, "noncompliant" if dname == "IOTPL371PC371" else "compliant", "company",
                       _ts(now - timedelta(days=60 + n_)), _ts(now - timedelta(hours=rnd.randint(1, 20))), 1, 476,
                       rnd.randint(60, 300), did_, pid_, _ts(now)))

        # the IO Store catalog
        store_ids = {}
        for name, pub, cat, wid, needs, desc in (
            ("7-Zip", "Igor Pavlov", "Utilities", "7zip.7zip", False, "Open and make .zip and .7z files."),
            ("Google Chrome", "Google", "Browsers", "Google.Chrome", False, "Web browser."),
            ("Notepad++", "Don Ho", "Utilities", "Notepad++.Notepad++", False, "Text and code editor."),
            ("Zoom Workplace", "Zoom", "Communication", "Zoom.Zoom", False, "Video meetings with clients."),
            ("Adobe Acrobat Reader", "Adobe", "Office and documents", "Adobe.Acrobat.Reader.64-bit", False,
             "Open and sign PDF files."),
            ("Visual Studio Code", "Microsoft", "Developer tools", "Microsoft.VisualStudioCode", False, "Code editor."),
            ("Git", "Git", "Developer tools", "Git.Git", True, "Version control for code."),
            ("Postman", "Postman", "Developer tools", "Postman.Postman", True, "Test web APIs."),
            ("Wireshark", "Wireshark Foundation", "Developer tools", "WiresharkFoundation.Wireshark", True,
             "Look at network traffic. Installs a network driver."),
            ("SQL Server Management Studio", "Microsoft", "Developer tools", "Microsoft.SQLServerManagementStudio", True,
             "Work with SQL Server databases."),
            ("Python 3.13", "Python Software Foundation", "Developer tools", "Python.Python.3.13", True,
             "The Python language."),
            ("Power BI Desktop", "Microsoft", "Office and documents", "Microsoft.PowerBI", True, "Reports and dashboards."),
            ("FortiClient VPN", "Fortinet", "Security", "Fortinet.FortiClientVPN", False,
             "The company VPN. Everyone keeps it, so only IT can uninstall it."),
        ):
            store_ids[name] = c.execute(
                "INSERT INTO store_apps(name, publisher, description, category, source, winget_id, needs_approval, "
                "active, created_utc, created_by, updated_utc, updated_by) VALUES(?,?,?,?, 'winget', ?,?,1,?,?,?,?)",
                (name, pub, desc, cat, wid, 1 if needs else 0, _ts(now - timedelta(days=20)), "Omkar Maturkar (omkar)",
                 _ts(now - timedelta(days=20)), "Omkar Maturkar (omkar)")).lastrowid

        c.execute("UPDATE store_apps SET user_can_uninstall=0 WHERE id=?", (store_ids["FortiClient VPN"],))
        # testing first: Python 3.13 was just added, so only the test laptop (IT's own) sees it until IT publishes it
        c.execute("UPDATE store_apps SET stage='testing', stage_note='', stage_utc=?, stage_by=?, install_changed_utc=?, "
                  "created_utc=?, updated_utc=? WHERE id=?",
                  (_ts(now - timedelta(hours=2)), "Omkar Maturkar (omkar)", _ts(now - timedelta(hours=2)),
                   _ts(now - timedelta(hours=2)), _ts(now - timedelta(hours=2)), store_ids["Python 3.13"]))
        c.execute("UPDATE store_apps SET install_changed_utc=created_utc WHERE install_changed_utc IS NULL")
        c.execute("UPDATE store_apps SET cleanup_commands=? WHERE id=?",
                  ("net stop npcap\nsc delete npcap", store_ids["Wireshark"]))
        # which IO Store apps each laptop's agent reported as installed
        for n_, (lap, did_) in enumerate(sorted(D.items())):
            items = [{"app_id": store_ids[a], "present": True, "utc": _ts(now - timedelta(days=10 + n_))}
                     for a in ("7-Zip", "Google Chrome", "FortiClient VPN")]
            if n_ % 2 == 0:
                items.append({"app_id": store_ids["Notepad++"], "present": True, "utc": _ts(now - timedelta(days=4))})
            if n_ % 3 == 1:
                items.append({"app_id": store_ids["Zoom Workplace"], "present": False, "utc": _ts(now - timedelta(days=30))})
            c.execute("UPDATE devices SET store_installed_json=?, store_installed_utc=? WHERE id=?",
                      (json.dumps(items), _ts(now - timedelta(minutes=2)), did_))
        dz = sorted(D.items())[0][1]
        c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
                  "finished_utc, result) VALUES(?, 'uninstall', ?, 'failed', ?, ?, ?, ?, ?, ?)",
                  (dz, json.dumps({"app_id": store_ids["Notepad++"], "name": "Notepad++", "asked_by": "demo"}),
                   _ts(now - timedelta(hours=2)), "demo", _ts(now + timedelta(hours=20)), _ts(now - timedelta(hours=2)),
                   _ts(now - timedelta(hours=2)), "Notepad++: The app is open on the laptop. Close it and try again."))
        # IT's test laptop tried Python 3.13 (being tested) an hour ago, and it installed fine
        tester = c.execute("SELECT id FROM devices WHERE name='IOTPL392PC392'").fetchone()
        if tester:
            c.execute("UPDATE devices SET store_tester=1 WHERE id=?", (tester[0],))
            c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
                      "finished_utc, result) VALUES(?, 'install', ?, 'done', ?, ?, ?, ?, ?, ?)",
                      (tester[0], json.dumps({"app_id": store_ids["Python 3.13"], "name": "Python 3.13", "source": "winget",
                                              "winget_id": "Python.Python.3.13"}),
                       _ts(now - timedelta(minutes=70)), "IO Store", _ts(now + timedelta(hours=20)),
                       _ts(now - timedelta(minutes=70)), _ts(now - timedelta(minutes=66)), "Python 3.13: Installed"))

        # app updates (Step 6n): what each laptop's daily check found. 7-Zip updates by itself (the test laptop
        # already has 24.09, the others get it in 2 days); people update Notepad++ themselves; Chrome and Zoom update
        # themselves; FortiClient is held at its version
        for name_, rule_ in (("Google Chrome", "self"), ("Zoom Workplace", "self"), ("Notepad++", "person"),
                             ("FortiClient VPN", "hold")):
            c.execute("UPDATE store_apps SET update_rule=? WHERE id=?", (rule_, store_ids[name_]))
        c.execute("INSERT INTO update_versions(store_app_id, version, first_seen_utc) VALUES(?,?,?)",
                  (store_ids["7-Zip"], "24.09", _ts(now - timedelta(days=1, hours=2))))
        c.execute("INSERT INTO update_versions(store_app_id, version, first_seen_utc) VALUES(?,?,?)",
                  (store_ids["Notepad++"], "8.7.4", _ts(now - timedelta(days=3))))
        for n_, (lap, did_) in enumerate(sorted(D.items())):
            c.execute("UPDATE devices SET updates_checked_utc=?, updates_note='' WHERE id=?",
                      (_ts(now - timedelta(hours=1 + n_ % 5)), did_))
            if not (tester and did_ == tester[0]):
                c.execute("INSERT INTO app_updates(device_id, store_app_id, user_sid, installed_version, available_version, "
                          "found_utc) VALUES(?,?,'',?,?,?)", (did_, store_ids["7-Zip"], "24.08", "24.09",
                                                               _ts(now - timedelta(hours=1 + n_ % 5))))
            if n_ % 2 == 0:
                c.execute("INSERT INTO app_updates(device_id, store_app_id, user_sid, installed_version, available_version, "
                          "found_utc) VALUES(?,?,'',?,?,?)", (did_, store_ids["Notepad++"], "8.7.1", "8.7.4",
                                                               _ts(now - timedelta(hours=1 + n_ % 5))))
        if tester:
            c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
                      "finished_utc, result, details) VALUES(?, 'install', ?, 'done', ?, ?, ?, ?, ?, ?, ?)",
                      (tester[0], json.dumps({"app_id": store_ids["7-Zip"], "name": "7-Zip", "source": "winget",
                                              "winget_id": "7zip.7zip", "update": {"from": "24.08", "to": "24.09",
                                                                                   "auto": True}}),
                       _ts(now - timedelta(hours=20)), "IO Store (automatic update)", _ts(now + timedelta(hours=4)),
                       _ts(now - timedelta(hours=20)), _ts(now - timedelta(hours=20, minutes=-1)), "7-Zip: Installed",
                       json.dumps({"scope": "machine", "steps": [{"step": "Getting ready", "seconds": 6},
                                                                 {"step": "Downloading", "seconds": 4},
                                                                 {"step": "Installing", "seconds": 9}]})))

        # updates of apps that are not in the IO Store (Step 6u): what the laptops' checks found for everything else
        # winget knows there. PowerToys on every laptop, Firefox on half, the VC++ runtime and Docker on some, Spotify
        # in one person's own profile; one Docker update failed because the app was open
        other = [("Microsoft.PowerToys", "PowerToys (Preview) x64", "0.86.0", "0.95.1", 0),
                 ("Mozilla.Firefox", "Mozilla Firefox (x64 en-US)", "132.0.2", "146.0", 1),
                 ("Microsoft.VCRedist.2015+.x64", "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.40.33810.0",
                  "14.44.35211.0", 2), ("Docker.DockerDesktop", "Docker Desktop", "4.36.0", "4.49.0", 3)]
        for wid_, nm_, _i, av_, _d in other:
            c.execute("INSERT INTO other_update_versions(wkey, version, first_seen_utc) VALUES(?,?,?)",
                      (wid_.lower(), av_, _ts(now - timedelta(days=2))))
        for n_, (lap, did_) in enumerate(sorted(D.items())):
            for wid_, nm_, iv_, av_, every_ in other:
                if n_ % (every_ + 1) == 0:
                    c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                              "available_version, found_utc) VALUES(?,?,?,'',?,?,?,?)",
                              (did_, wid_.lower(), wid_, nm_, iv_, av_, _ts(now - timedelta(hours=1 + n_ % 5))))
        first_lap = sorted(D.items())[0][1]
        c.execute("INSERT INTO other_updates(device_id, wkey, winget_id, user_sid, name, installed_version, "
                  "available_version, found_utc) VALUES(?,?,?,?,?,?,?,?)",
                  (first_lap, "spotify.spotify", "Spotify.Spotify", "s-1-5-21-1004-2004-3004-1001", "Spotify", "1.2.40",
                   "1.2.52", _ts(now - timedelta(hours=1))))
        c.execute("INSERT INTO other_update_versions(wkey, version, first_seen_utc) VALUES(?,?,?)",
                  ("spotify.spotify", "1.2.52", _ts(now - timedelta(days=1))))
        c.execute("INSERT INTO jobs(device_id, kind, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
                  "finished_utc, result, details) VALUES(?, 'other_update', ?, 'failed', ?, ?, ?, ?, ?, ?, ?)",
                  (first_lap, json.dumps({"winget_id": "Docker.DockerDesktop", "name": "Docker Desktop", "scope": "machine",
                                          "user_sid": "", "from": "4.36.0", "to": "4.49.0", "auto": False,
                                          "asked_by": "Omkar Maturkar (omkar)"}),
                   _ts(now - timedelta(hours=3)), "Omkar Maturkar (omkar)", _ts(now + timedelta(hours=21)),
                   _ts(now - timedelta(hours=3)), _ts(now - timedelta(hours=3, minutes=-2)),
                   "Docker Desktop: The app is open on the laptop. Close it and try again.",
                   json.dumps({"problem": "app_open", "scope": "machine"})))

        # Rohan: admin time running now, Node.js installed during it
        c.execute("INSERT INTO device_apps(device_id, app_key, name, version, publisher, install_date, scope, source, "
                  "first_seen_utc, last_seen_utc) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (D["IOTPL341PC341"], "nodejs", "Node.js", "22.11.0", "OpenJS Foundation", now.strftime("%Y-%m-%d"),
                   "machine", "admin_time", _ts(now - timedelta(minutes=4)), _ts(now)))
        r1 = c.execute("INSERT INTO requests(kind, person_id, device_id, minutes_asked, reason, status, created_utc, "
                       "decided_utc, decided_by, minutes_given, result, ok) VALUES('admin_time',?,?,30,?, 'done',?,?,?,30,"
                       "'Admin time started, 30 min', 1)",
                       (P["Rohan Mehta"], D["IOTPL341PC341"], "Install Node.js LTS for the billing project build",
                        _ts(now - timedelta(minutes=21)), _ts(now - timedelta(minutes=17)), "Omkar Maturkar (omkar)")).lastrowid
        c.execute("INSERT INTO admin_sessions(request_id, device_id, person_id, started_utc, ends_utc, changes_count) "
                  "VALUES(?,?,?,?,?,2)", (r1, D["IOTPL341PC341"], P["Rohan Mehta"], _ts(now - timedelta(minutes=17)),
                                          _ts(now + timedelta(minutes=13))))
        # Neha: admin time running now
        r2 = c.execute("INSERT INTO requests(kind, person_id, device_id, minutes_asked, reason, status, created_utc, "
                       "decided_utc, decided_by, minutes_given, result, ok) VALUES('admin_time',?,?,30,?, 'done',?,?,?,30,"
                       "'Admin time started, 30 min', 1)",
                       (P["Neha Patil"], D["IOTPL388PC388"], "Add Maven to PATH for the payroll build",
                        _ts(now - timedelta(minutes=24)), _ts(now - timedelta(minutes=21)), "Omkar Maturkar (omkar)")).lastrowid
        c.execute("INSERT INTO admin_sessions(request_id, device_id, person_id, started_utc, ends_utc, changes_count) "
                  "VALUES(?,?,?,?,?,1)", (r2, D["IOTPL388PC388"], P["Neha Patil"], _ts(now - timedelta(minutes=21)),
                                          _ts(now + timedelta(minutes=9))))
        # Aditya: admin time ended, made a local account (red alert)
        r3 = c.execute("INSERT INTO requests(kind, person_id, device_id, minutes_asked, reason, status, created_utc, "
                       "decided_utc, decided_by, minutes_given, result, ok) VALUES('admin_time',?,?,15,?, 'done',?,?,?,15,"
                       "'Admin time started, 15 min', 1)",
                       (P["Aditya Joshi"], D["IOTPL371PC371"], "Install the printer driver for floor 3",
                        _ts(now - timedelta(minutes=50)), _ts(now - timedelta(minutes=47)), "Omkar Maturkar (omkar)")).lastrowid
        c.execute("INSERT INTO admin_sessions(request_id, device_id, person_id, started_utc, ends_utc, ended_utc, "
                  "end_reason, changes_count) VALUES(?,?,?,?,?,?, 'time up', 3)",
                  (r3, D["IOTPL371PC371"], P["Aditya Joshi"], _ts(now - timedelta(minutes=47)),
                   _ts(now - timedelta(minutes=32)), _ts(now - timedelta(minutes=32))))
        # four requests waiting for IT (three people)
        for n_, (who, kind, app, minutes, reason, ago) in enumerate((
            ("Vikram Nair", "app", "Wireshark", None, "Need to check network traffic for the client VPN issue, ticket IO-2291.", 47),
            ("Ishita Rao", "admin_time", None, 30, "Update the Realtek audio driver, the microphone stopped working after the Windows update.", 15),
            ("Priya Sharma", "app", "SQL Server Management Studio", None, "Need to check the HR portal database for the sprint bugs.", 11),
            ("Vikram Nair", "suggestion", "Figma", None, "The design team shares mock-ups in Figma.", 6),
        )):
            dev = D[[l for n, _, ls, _ in PEOPLE if n == who for l in ls][0]]
            c.execute("INSERT INTO requests(kind, person_id, device_id, store_app_id, app_name, minutes_asked, reason, "
                      "status, created_utc, user_sid, user_account) VALUES(?,?,?,?,?,?,?, 'waiting', ?,?,?)",
                      (kind, P[who], dev, store_ids.get(app) if kind == "app" else None, app, minutes, reason,
                       _ts(now - timedelta(minutes=ago)), f"S-1-12-1-1000{n_}-2000-3000-4000",
                       "AzureAD\\" + who.replace(" ", "")))
        # recent decisions
        for who, app, ok, by, note, ago in (
            ("Karan Deshmukh", "Postman", True, "Omkar Maturkar (omkar)", "", 26),
            ("Sneha Kulkarni", "Python 3.13", False, "Omkar Maturkar (omkar)",
             "Use the Python in the team's dev container instead.", 30),
        ):
            dev = D[[l for n, _, ls, _ in PEOPLE if n == who for l in ls][0]]
            c.execute("INSERT INTO requests(kind, person_id, device_id, store_app_id, app_name, reason, status, ok, "
                      "created_utc, decided_utc, decided_by, decision_note, result) VALUES('app',?,?,?,?,?,?,?,?,?,?,?,?)",
                      (P[who], dev, store_ids[app], app, "For the sprint work.", "done" if ok else "denied", 1 if ok else 0,
                       _ts(now - timedelta(hours=ago)), _ts(now - timedelta(hours=ago - 1)), by, note,
                       "Installed" if ok else None))

    # ---------------------------------------------------------------- activity (two days)
    for name, _, laptops, minutes_ago in PEOPLE:
        pid = person_ids[name]
        for lap in laptops:
            did = device_ids[lap]
            day0 = now - timedelta(days=1, hours=rnd.randint(1, 4))
            ev(day0, "LAPTOP_ONLINE", f"{lap} online, {name} signed in", dev=did, per=pid)
            ev(day0 + timedelta(minutes=1), "HEALTH_OK", "Health check: Defender, BitLocker and firewall on", dev=did, per=pid)
            if minutes_ago is None:
                t = now - timedelta(hours=rnd.randint(2, 5), minutes=rnd.randint(0, 59))
                ev(t, "LAPTOP_ONLINE", f"{lap} online, {name} signed in", dev=did, per=pid)
                ev(t + timedelta(minutes=1), "HEALTH_OK", "Health check: Defender, BitLocker and firewall on", dev=did, per=pid)

    R, N, A, S = person_ids["Rohan Mehta"], person_ids["Neha Patil"], person_ids["Aditya Joshi"], person_ids["Sneha Kulkarni"]
    dR, dN, dA, dS = device_ids["IOTPL341PC341"], device_ids["IOTPL388PC388"], device_ids["IOTPL371PC371"], device_ids["IOTPL372PC372"]
    K, dK = person_ids["Karan Deshmukh"], device_ids["IOTPL359PC359"]
    ev(now - timedelta(days=1, hours=2), "SOFTWARE_REMOVED", "Removed Skype 8.130", dev=dR, per=R, details={"how": "Settings > Apps"})
    ev(now - timedelta(days=2, hours=1), "SOFTWARE_REMOVED", "Removed Zoom 6.2", dev=dK, per=K)
    ev(now - timedelta(hours=3, minutes=32), "STORE_INSTALLED", "Installed Notepad++ 8.7.1 from the IO Store", dev=dR, per=R,
       details={"needed_admin": False})
    ev(now - timedelta(minutes=22), "STORE_INSTALLED", "Installed 7-Zip 24.08 from the IO Store", dev=dS, per=S)
    ev(now - timedelta(minutes=21), "REQUEST_SENT", "Asked for 30 min of admin time", dev=dR, per=R,
       details={"reason": "Install Node.js LTS for the billing project build"})
    ev(now - timedelta(minutes=17), "ADMIN_TIME_STARTED", "Admin time started, 30 min", dev=dR, per=R,
       actor="Omkar Maturkar (omkar)", details={"approved_by": "Omkar Maturkar", "reason": "Install Node.js LTS for the billing project build"})
    ev(now - timedelta(minutes=13), "PROGRAM_OPENED", "Opened Windows PowerShell as admin", dev=dR, per=R,
       details={"also": "Device Manager, Settings > Apps", "admin_time": True})
    ev(now - timedelta(minutes=6), "CHANGE_PATH", "PATH changed: added C:\\Program Files\\nodejs\\", dev=dR, per=R,
       details={"admin_time": True})
    ev(now - timedelta(minutes=4), "SOFTWARE_INSTALLED", "Installed Node.js 22.11.0 with admin rights", dev=dR, per=R,
       details={"how": "From PowerShell: winget install OpenJS.NodeJS.LTS", "admin_time": True})
    ev(now - timedelta(minutes=50), "REQUEST_SENT", "Asked for 15 min of admin time", dev=dA, per=A)
    ev(now - timedelta(minutes=47), "ADMIN_TIME_STARTED", "Admin time started, 15 min", dev=dA, per=A, actor="Omkar Maturkar (omkar)")
    ev(now - timedelta(minutes=40), "CHANGE_ACCOUNT", "New local account \u201csupport1\u201d created", sev="alert", dev=dA, per=A,
       details={"action": "added", "account": "support1", "admin_time": True})
    ev(now - timedelta(minutes=32), "ADMIN_TIME_ENDED", "Admin time ended (time up). Recording of opened programs continues for 10 min",
       dev=dA, per=A, details={"changes": 3})
    ev(now - timedelta(minutes=24), "REQUEST_SENT", "Asked for 30 min of admin time", dev=dN, per=N)
    ev(now - timedelta(minutes=21), "ADMIN_TIME_STARTED", "Admin time started, 30 min", dev=dN, per=N, actor="Omkar Maturkar (omkar)")
    ev(now - timedelta(minutes=8), "CHANGE_PATH", "Changed PATH: added C:\\tools\\maven\\bin", dev=dN, per=N,
       details={"admin_time": True})
    # more red alerts for the alert list: open ones, a repeat that is counted, and one that resolved by itself
    def lap(who):
        return device_ids[[l_ for n_, _, ls_, _ in PEOPLE if n_ == who for l_ in ls_][0]]
    ev(now - timedelta(hours=3), "HEALTH_PROBLEM", "Defender is off on IOTPL363PC363", sev="alert",
       dev=lap("Arjun Singh"), per=person_ids["Arjun Singh"], details={"off": ["defender"]})
    for k, ago in enumerate((9, 5, 2)):
        ev(now - timedelta(hours=ago, minutes=k * 3), "PROGRAM_BLOCKED",
           "Stopped systemreset.exe: resetting the laptop is not allowed", sev="alert", dev=lap("Meera Iyer"),
           per=person_ids["Meera Iyer"], details={"name": "systemreset.exe", "kind": "reset"})
    ev(now - timedelta(hours=5, minutes=20), "CHANGE_DEFENDER", "Defender exclusion added (folder or file): C:\\Tools\\scan",
       sev="alert", dev=lap("Vikram Nair"), per=person_ids["Vikram Nair"],
       details={"action": "added", "kind": "paths", "value": "C:\\Tools\\scan"})
    ev(now - timedelta(hours=26), "CHANGE_ADMINS", "AzureAD\\SnehaKulkarni added to the Administrators group", sev="alert",
       dev=lap("Sneha Kulkarni"), per=person_ids["Sneha Kulkarni"],
       details={"action": "added", "member": "AzureAD\\SnehaKulkarni", "sid": "S-1-12-1-5551"})
    ev(now - timedelta(hours=50), "HEALTH_PROBLEM", "BitLocker is off on IOTPL384PC384", sev="alert",
       dev=lap("Divya Menon"), per=person_ids["Divya Menon"], details={"off": ["bitlocker"]})
    ev(now - timedelta(hours=30), "HEALTH_OK", "BitLocker on again on IOTPL384PC384", dev=lap("Divya Menon"),
       per=person_ids["Divya Menon"], details={"on": ["bitlocker"]})
    for who, text, ago in (("Vikram Nair", "Asked for Wireshark 4.4.2 (needs admin)", 47),
                           ("Ishita Rao", "Asked for 30 min of admin time", 15),
                           ("Priya Sharma", "Asked for SQL Server Management Studio 21 (needs admin)", 11)):
        laptop = [l for n, _, ls, _ in PEOPLE if n == who for l in ls][0]
        ev(now - timedelta(minutes=ago), "REQUEST_SENT", text, dev=device_ids[laptop], per=person_ids[who])

    # Windows' own tips tasks (SoftLanding): kept in the log, hidden until "Show hidden"
    own = "Windows' own tips and suggestions (SoftLanding)"
    for laptop, who in sorted({(l, n) for n, _, ls, _ in PEOPLE for l in ls})[:4]:
        for k in range(3):
            t = now - timedelta(hours=3 + k * 5, minutes=k * 7)
            task = f"\\SoftLanding\\S-1-12-1-{1000 + k}\\SoftLandingTriggerTask-{1280000000 + k}"
            runs = "%windir%\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SoftLandingTask.exe"
            ev(t, "CHANGE_TASK", f"Scheduled task removed: {task}", dev=device_ids[laptop], per=person_ids[who],
               details={"action": "removed", "task": task, "runs": runs, "windows_own": own, "hidden": own})
            ev(t + timedelta(seconds=40), "CHANGE_TASK", f"New scheduled task: {task}-next", dev=device_ids[laptop],
               per=person_ids[who], details={"action": "added", "task": task + "-next", "runs": runs,
                                             "windows_own": own, "hidden": own})

    events.sort(key=lambda e: e[0])
    for when, type_, summary, sev, actor, dev, per, details in events:
        teams = None
        if sev == "alert":
            teams = {"title": summary, "text": "Made during admin time.", "org": "Info Origin"}
        audit.record(db, type_, summary, severity=sev, actor=actor, device_id=dev, person_id=per,
                     details=details, ts=_ts(when), teams=teams)
    with db.tx() as c:
        c.execute("UPDATE alerts_outbox SET sent_utc=? WHERE sent_utc IS NULL", (_ts(now),))  # demo: never send to Teams
        sneha = c.execute("SELECT id FROM alerts WHERE kind='admins' AND status='open' LIMIT 1").fetchone()
    if sneha:                                            # one alert someone in IT is already on
        alertq.act(db, [sneha["id"]], "acknowledge", "Omkar Maturkar (omkar)", "Asked Sneha why; waiting for her answer")
    audit.record(db, "DEMO_DATA", f"Demo data made: {len(PEOPLE)} people, {len(device_ids)} laptops",
                 actor="command line", details={"copied_it_accounts": copied})
    return {"people": len(PEOPLE) + 1, "laptops": len(device_ids), "events": len(events), "it_accounts": copied,
            "folder": str(folder), "port": cfg["port"]}
