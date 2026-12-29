"""Command line of the server.

    python -m iostore_server <command> --data <data folder>

Commands:
    init            create or update the data folder and the database
    run             start the server
    create-user     add an IT account (asks for the password, nothing is shown)
    reset-password  set a new password for an IT account
    unlock-user     remove a sign-in lock from an IT account
    has-owner       exit code 0 when an IT owner exists, 3 when not
    list-users      show the IT accounts
    verify-log      check that the activity log chain is whole
    backup-now      make a database backup now
    set-teams       set the Teams Workflows link (read from the input, not shown)
    demo-data       fill a separate demo folder with made-up people and laptops
    move-to-postgres  copy the database from SQLite to PostgreSQL, checked, and use PostgreSQL from then on
    use-sqlite-again  go back to the SQLite file kept by move-to-postgres
    db-info         show which database the data folder uses, its version and size
    list-backups    show the backups that can be put back
    restore-backup  put a backup back (checked first; the database as it was is kept)
    fresh-start     a new, empty database that keeps the IT accounts, settings and IO Store apps
    make-code       make a laptop code (demo and test copies only: the self-tests)
    remove-laptop   remove a laptop, so its agent stops and it can register again
    laptop-info     show what the server knows about one laptop
    version         show the server version
"""

from __future__ import annotations

import argparse
import json
import getpass
import logging
import logging.handlers
from pathlib import Path

from . import VERSION, alertq, alerts, audit, backup, security
from .config import ConfigError, load
from .db import Database


def setup_logging(cfg, console: bool = True) -> None:
    root = logging.getLogger("iostore")
    root.setLevel(logging.INFO)
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    fh = logging.handlers.RotatingFileHandler(cfg.log_dir / "server.log", maxBytes=5 * 1024 * 1024,
                                              backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    if console:
        from .console import QueuedConsole
        ch = QueuedConsole()            # written by its own thread: a held window never stops the server
        ch.setFormatter(fmt)
        root.addHandler(ch)


def _open(args):
    cfg = load(args.data)
    db = Database(cfg)
    copy = backup.copy_before_update(cfg, db)
    if copy:
        print(f"OK copy of the database before the update: {Path(cfg.backup_dir) / copy}")
    applied = db.migrate()
    filled = alertq.fill(db)                 # once: the alerts already in the log go into the alert list
    if filled:
        print(f"OK alert list made from the activity log: {filled} alert(s)")
    if applied:
        audit.record(db, "DB_UPDATED", f"Database updated to version {max(applied)}", actor="command line",
                     details={"applied": applied, "copy_before": copy})
    return cfg, db


def _ask_password(username: str) -> str:
    """Ask twice in the console. Nothing is shown while typing."""
    for _ in range(3):
        first = getpass.getpass(f"New password for {username} (at least {security.MIN_PASSWORD} characters): ")
        problem = security.password_problem(first, username)
        if problem:
            print(f"  Not accepted: {problem}")
            continue
        second = getpass.getpass("Type it again: ")
        if first != second:
            print("  The two passwords are not the same. Try again.")
            continue
        return first
    raise SystemExit("No password set (3 tries). Nothing was changed.")


def cmd_init(args) -> int:
    cfg, db = _open(args)
    print(f"OK data folder ready: {cfg.data_dir}")
    print(f"OK database version {db.schema_version()}: {db.label}")
    print(f"OK address: {cfg['base_url']}")
    return 0


class _QuietLive(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args if isinstance(record.args, tuple) else ()
        return not (len(args) >= 3 and str(args[2]).startswith(("/api/agent/wait", "/api/admin/live")))


def cmd_run(args) -> int:
    from .console import no_quick_edit, uvicorn_log_config
    no_quick_edit()                     # a click in the server's window no longer holds the server
    cfg, db = _open(args)
    setup_logging(cfg)
    import uvicorn
    from .app import create_app

    port = args.port or cfg["port"]
    app = create_app(cfg, db)
    # use_colors=False: the Windows server window cannot show colour codes
    # the open "tell me when something changes" requests (live.py) are not written to the access log, and a
    # stop does not wait for them
    logging.getLogger("uvicorn.access").addFilter(_QuietLive())
    uvicorn.run(app, host=cfg["bind"], port=port, log_level="info", server_header=False,
                proxy_headers=False, access_log=True, use_colors=False, timeout_graceful_shutdown=3,
                log_config=uvicorn_log_config())
    return 0


def cmd_create_user(args) -> int:
    cfg, db = _open(args)
    password = _ask_password(args.username)
    try:
        user_id = security.create_user(db, args.username, args.display_name or args.username, args.role, password)
    except ValueError as exc:
        print(f"FAIL {exc}")
        return 1
    audit.record(db, "IT_USER_CREATED", f"IT account {args.username} created ({args.role})",
                 actor="command line on the server", details={"username": args.username, "role": args.role})
    print(f"OK IT account '{args.username}' created as {security.ROLE_TEXT[args.role]} (id {user_id}).")
    return 0


def cmd_reset_password(args) -> int:
    cfg, db = _open(args)
    with db.conn() as c:
        row = c.execute("SELECT id FROM it_users WHERE username=?", (args.username,)).fetchone()
    if not row:
        print(f"FAIL no IT account named {args.username}")
        return 1
    password = _ask_password(args.username)
    with db.tx() as c:
        c.execute("UPDATE it_users SET pw_hash=?, failed_count=0, locked_until=NULL, pw_changed_utc=? WHERE id=?",
                  (security.hash_password(password), audit.now_utc(), row["id"]))
    security.end_user_sessions(db, row["id"])
    audit.record(db, "IT_PASSWORD_CHANGED", f"Password of {args.username} reset on the server",
                 severity="warn", actor="command line on the server", details={"username": args.username})
    print(f"OK new password set for {args.username}. Their open sign-ins were ended.")
    return 0


def cmd_unlock_user(args) -> int:
    cfg, db = _open(args)
    with db.tx() as c:
        n = c.execute("UPDATE it_users SET failed_count=0, locked_until=NULL WHERE username=?",
                      (args.username,)).rowcount
    if not n:
        print(f"FAIL no IT account named {args.username}")
        return 1
    audit.record(db, "SETTINGS_CHANGED", f"Sign-in lock removed from {args.username}",
                 actor="command line on the server", details={"username": args.username})
    print(f"OK {args.username} can sign in again.")
    return 0


def cmd_has_owner(args) -> int:
    cfg, db = _open(args)
    return 0 if security.has_owner(db) else 3


def cmd_list_users(args) -> int:
    cfg, db = _open(args)
    users = security.list_users(db)
    if not users:
        print("No IT accounts yet.")
    for u in users:
        state = "on" if u["active"] else "off"
        print(f"{u['username']:<24} {u['role']:<9} {state:<4} last sign-in: {u['last_login_utc'] or 'never'}")
    return 0


def cmd_verify_log(args) -> int:
    cfg, db = _open(args)
    result = audit.verify(db)
    if result["ok"]:
        sl = audit.seal(db)
        print(f"OK activity log chain is whole ({result['checked']} events)" + (f", seal: {sl['text']}" if sl else ""))
        return 0
    print(f"FAIL activity log: {result['problem']} (first bad event {result['first_bad_seq']})")
    return 2


def cmd_panel_networks(args) -> int:
    """rc.47: who can open the admin panel. Without options: show the list. --standard: back to the private
    networks (the way back if a list ever shut IT out)."""
    from . import panelnet
    cfg, db = _open(args)
    if args.standard:
        nets = panelnet.set_standard(db, "command line on the server")
        print("OK the admin panel opens from the standard networks again: " + ", ".join(nets))
        return 0
    if args.set:
        try:
            nets = panelnet.parse(args.set)
        except panelnet.GateError as exc:
            print(f"FAIL {exc}")
            return 1
        if not nets:
            print("FAIL no network given (use --standard for the standard)")
            return 1
        before = panelnet.networks(db)
        db.set_setting(panelnet.KEY, json.dumps(nets), "command line on the server")
        audit.record(db, "SETTINGS_CHANGED", "Who can open the admin panel: " + ", ".join(nets), severity="warn",
                     actor="command line on the server", details={"panel_networks": nets, "was": before})
        print("OK the admin panel opens from: " + ", ".join(nets) + " (and this VM itself)")
        return 0
    saved = panelnet.stored(db)
    print("The admin panel opens from: " + ", ".join(saved or panelnet.STANDARD)
          + ("" if saved else " (the standard)") + " and this VM itself")
    return 0


def cmd_backup_now(args) -> int:
    cfg, db = _open(args)
    result = backup.backup_now(cfg, db, actor="command line on the server")
    print(("OK " if result["ok"] else "FAIL ") + result["message"] + (f" {result['file']}" if result["file"] else ""))
    return 0 if result["ok"] else 1


def cmd_set_teams(args) -> int:
    cfg, db = _open(args)
    print("Paste the Teams Workflows link and press Enter (it is not shown):")
    url = getpass.getpass("").strip()
    problem = alerts.webhook_problem(url) if url else None
    if problem:
        print(f"FAIL {problem}")
        return 1
    cfg.set_secret("teams_webhook_url", url)
    audit.record(db, "SETTINGS_CHANGED", "Teams link " + ("changed" if url else "removed"),
                 actor="command line on the server", details={"host": alerts.webhook_host(url)})
    print("OK Teams link saved." if url else "OK Teams link removed.")
    return 0


def cmd_demo_data(args) -> int:
    from . import demo
    result = demo.make(args.data, args.copy_users_from)
    print(f"OK demo data made in {result['folder']}: {result['people']} people, {result['laptops']} laptops, "
          f"{result['events']} events, {result['it_accounts']} IT account(s) copied. Port {result['port']}.")
    return 0


def cmd_move_to_postgres(args) -> int:
    import os
    from . import pgmove
    cfg = load(args.data)
    password = os.environ.get(args.password_env, "") if args.password_env else ""
    try:
        report = pgmove.move_to_postgres(cfg, args.database, password)
    except Exception as exc:  # noqa: BLE001 - any problem: the data folder is put back as it was
        print(f"FAIL {exc}")
        cfg = load(args.data)
        if not cfg.uses_postgres and cfg.db_path.exists():
            print("FAIL the data folder still uses SQLite (iostore.db), as before")
        else:
            print("FAIL the data folder could not be put back as it was: tell IT support (Claude)")
        return 1
    for table, n in report["tables"].items():
        print(f"OK    {table:<22} {n:>8} rows, the same as in SQLite")
    print(f"OK activity log whole in PostgreSQL: {report['events']} events, the same chain as in SQLite")
    print(f"OK database moved to PostgreSQL: {report['database']} ({report['rows']} rows checked)")
    print(f"OK SQLite kept as {report['kept']} (the way back: use-sqlite-again)")
    return 0


def cmd_use_sqlite_again(args) -> int:
    from . import pgmove
    cfg = load(args.data)
    try:
        name = pgmove.use_sqlite_again(cfg)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL {exc}")
        return 1
    print(f"OK the data folder uses SQLite again ({name} is iostore.db again). PostgreSQL was left as it is.")
    return 0


def cmd_db_info(args) -> int:
    import json as _json
    cfg = load(args.data)
    db = Database(cfg)
    out = {"engine": db.engine, "where": db.label, "version": db.schema_version()}
    with db.conn() as c:
        out["events"] = c.execute("SELECT COUNT(*) FROM events").fetchone()[0] if out["version"] else 0
        if db.is_pg:
            out["bytes"] = int(c.execute("SELECT pg_database_size(current_database())").fetchone()[0])
            out["server"] = str(c.execute("SHOW server_version").fetchone()[0])
    print(_json.dumps(out))
    return 0


def cmd_list_backups(args) -> int:
    cfg = load(args.data)
    items = backup.restorable(cfg)
    if not items:
        print(f"No backups in {cfg.backup_dir}")
        return 0
    print(f"Backups in {cfg.backup_dir} (newest first):")
    for i in items:
        print(f"  {i['time_local']}  {i['kind']:<10} {i['size'] / 1048576:>8.1f} MB  {i['name']}")
    return 0


def cmd_restore_backup(args) -> int:
    import sys
    cfg = load(args.data)
    try:
        plan = backup.check_restore(cfg, args.file)
    except (backup.RestoreError, OSError, RuntimeError) as exc:
        print(f"FAIL {exc}. Nothing was changed.")
        return 1
    print(f"OK backup {plan['file']} ({plan['kind']}, made {plan['made']}) is whole and can be put back")
    print(f"   It takes the place of the database {plan['database']}.")
    print(f"   Everything recorded after {plan['made']} is then no longer in the panel; the database as it is now")
    print("   is kept next to it (nothing is deleted).")
    if args.check:
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print("FAIL add --yes to put the backup back. Nothing was changed.")
            return 1
        if input("Type RESTORE to put the backup back: ").strip() != "RESTORE":
            print("Stopped. Nothing was changed.")
            return 1
    try:
        report = backup.restore_backup(cfg, args.file)
    except Exception as exc:  # noqa: BLE001 - the database in use was not changed
        print(f"FAIL {exc}")
        print("FAIL the database was not changed")
        return 1
    print(f"OK database restored from {report['file']}: version {report['version']}, activity log whole "
          f"({report['events']} events)")
    print(f"OK the database as it was before is kept as {report['kept']}")
    return 0


def cmd_open_copy(args) -> int:
    """Open an encrypted copy from SharePoint (offsite.py) into a new folder, with the recovery key."""
    from pathlib import Path
    from . import offsite
    try:
        key_text = Path(args.key).read_text(encoding="utf-8", errors="replace")
        found = offsite.open_copy(Path(args.file), key_text, Path(args.to))
    except (offsite.OffsiteError, OSError, ValueError) as exc:
        print(f"FAIL {exc}")
        return 1
    print(f"OK copy opened into {args.to}: made {found.get('made_utc', '?')} by {found.get('server', '?')}")
    print(f"OK database backup: {found.get('database', '?')} ({found.get('engine', '?')}), its SHA-256 checks out")
    print(f"OK files: {', '.join(found.get('found', []))}")
    print("OK certificate files: " + (", ".join(found["tls"]) if found.get("tls") else "none in this copy"))
    return 0


def cmd_seal_keys(args) -> int:
    """(root) Seal the server certificate's files for the nightly copy off the VM."""
    import pwd
    from pathlib import Path
    from . import offsite
    try:
        try:
            u = pwd.getpwnam(args.owner)
            uid, gid = u.pw_uid, u.pw_gid
        except KeyError:
            uid = gid = None
        print("OK " + offsite.seal_keys(Path(args.data), Path(args.tls), uid, gid))
    except (offsite.OffsiteError, OSError) as exc:
        print(f"FAIL {exc}")
        return 1
    return 0


def cmd_write_recovery_pub(args) -> int:
    """The recovery key's public half from the database into <data>/recovery/recovery.pub (for root's seal-keys)."""
    from pathlib import Path
    from . import offsite
    cfg, db = _open(args)
    pub = offsite.public_key(db)
    if not pub:
        print("INFO no recovery key yet (panel: Settings, Backups, Copy off the VM)")
        return 0
    folder = Path(cfg.data_dir) / "recovery"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "recovery.pub").write_text(pub + "\n", encoding="ascii")
    print("OK recovery key's public half written to " + str(folder / "recovery.pub"))
    return 0


def cmd_copy_now(args) -> int:
    from . import offsite
    cfg, db = _open(args)
    r = offsite.copy_now(db, cfg, actor="command line on the server")
    print(("OK " if r["ok"] else "FAIL ") + r["message"])
    return 0 if r["ok"] else 1


def cmd_fresh_start(args) -> int:
    import sys
    from . import fresh
    cfg = load(args.data)
    try:
        facts = fresh.plan(cfg)
    except (fresh.FreshError, OSError, RuntimeError) as exc:
        print(f"FAIL {exc}. Nothing was changed.")
        return 1
    k = facts["kept"]
    e = facts["empty"]
    print(f"OK a fresh start of {facts['database']} keeps: {k['it_users']} IT account(s), {k['settings']} setting(s) "
          f"(with Microsoft 365, Teams and sign-in), {k['enroll_codes']} laptop code(s), {k['store_apps']} IO Store "
          f"app(s) with {k['store_icons']} icon(s) and {k['store_files']} installer file(s), {k['app_icons']} picture(s) IT set")
    print(f"   It starts empty: {e.get('events', 0)} activity log event(s), {e.get('devices', 0)} laptop(s), "
          f"{e.get('people', 0)} people, {e.get('requests', 0)} request(s), {e.get('alerts', 0)} alert(s), "
          f"{e.get('admin_sessions', 0)} admin time(s), {e.get('jobs', 0)} job(s)")
    print("   Laptops register again with a laptop code; people come back from Entra ID at the next Intune read.")
    print("   The database as it is now is kept next to it (nothing is deleted).")
    if args.check:
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print("FAIL add --yes to make the fresh start. Nothing was changed.")
            return 1
        if input("Type FRESH to start with a new database: ").strip() != "FRESH":
            print("Stopped. Nothing was changed.")
            return 1
    try:
        report = fresh.fresh_start(cfg)
    except Exception as exc:  # noqa: BLE001 - the database in use was not changed
        print(f"FAIL {exc}")
        print("FAIL the database was not changed")
        return 1
    print(f"OK fresh start: a new database with {report['kept']['it_users']} IT account(s) and "
          f"{report['kept']['store_apps']} IO Store app(s); everything else starts empty")
    print(f"OK the database as it was before is kept as {report['kept_as']}")
    return 0


def cmd_make_code(args) -> int:
    from . import enroll
    from .app import real_server
    cfg, db = _open(args)
    if real_server(db, cfg):
        print("FAIL laptop codes are not used any more: laptops join by themselves (admin panel: Devices, Waiting to "
              "join). Codes are only for the demo and test copies.")
        return 2
    result = enroll.create(db, args.label, args.uses, args.days, None, "command line on the server")
    print(f"CODE {result['code']}")
    return 0


def cmd_remove_laptop(args) -> int:
    from . import agentapi
    _cfg, db = _open(args)
    dev = agentapi.device_by_name(db, args.name)
    if not dev or dev["status"] != "active":
        print(f"INFO no active laptop named {args.name}")
        return 0
    agentapi.remove_device(db, dev["id"], "command line on the server")
    print(f"OK {args.name} removed")
    return 0


def cmd_laptop_info(args) -> int:
    import json as _json
    from . import agentapi
    _cfg, db = _open(args)
    dev = agentapi.device_by_name(db, args.name)
    if not dev:
        print(_json.dumps({"found": False}))
        return 3
    with db.conn() as c:
        person = c.execute("SELECT upn, display_name FROM people WHERE id=?", (dev["person_id"],)).fetchone() \
            if dev["person_id"] else None
        apps = c.execute("SELECT COUNT(*) FROM device_apps WHERE device_id=?", (dev["id"],)).fetchone()[0]
    out = {"found": True, "id": dev["id"], "name": dev["name"], "status": dev["status"],
           "last_seen_utc": dev["last_seen_utc"], "agent_version": dev["agent_version"],
           "person": dict(person) if person else None, "apps": apps,
           "health": _json.loads(dev["health_json"] or "{}")}
    print(_json.dumps(out, indent=2))
    return 0


def cmd_version(args) -> int:
    print(VERSION)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="iostore_server", description="IO Store + Admin Access server")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--data", required=(name != "version"), help="data folder of the server")
        p.set_defaults(func=func)
        return p

    add("init", cmd_init, "create or update the data folder and database")
    p = add("run", cmd_run, "start the server")
    p.add_argument("--port", type=int, default=None)
    p = add("create-user", cmd_create_user, "add an IT account")
    p.add_argument("--username", required=True)
    p.add_argument("--display-name", default="")
    p.add_argument("--role", choices=security.ROLES, default="viewer")
    p = add("reset-password", cmd_reset_password, "set a new password for an IT account")
    p.add_argument("--username", required=True)
    p = add("unlock-user", cmd_unlock_user, "remove a sign-in lock")
    p.add_argument("--username", required=True)
    add("has-owner", cmd_has_owner, "exit 0 when an IT owner exists")
    add("list-users", cmd_list_users, "show IT accounts")
    add("verify-log", cmd_verify_log, "check the activity log chain")
    add("backup-now", cmd_backup_now, "make a backup now")
    p = add("panel-networks", cmd_panel_networks, "show or set the networks the admin panel opens from")
    p.add_argument("--standard", action="store_true", help="back to the standard (the private networks)")
    p.add_argument("--set", default="", help="the networks, separated by spaces (for example \"10.49.18.0/24 172.30.30.1\")")
    add("set-teams", cmd_set_teams, "set the Teams Workflows link")
    p = add("demo-data", cmd_demo_data, "make demo data in a folder whose name contains 'demo'")
    p.add_argument("--copy-users-from", default=None, help="data folder to copy the IT accounts from")
    p = add("move-to-postgres", cmd_move_to_postgres, "copy the database to PostgreSQL and use it")
    p.add_argument("--database", required=True, help="postgresql://user@host:port/name")
    p.add_argument("--password-env", default="", help="name of an environment variable that holds the password")
    add("use-sqlite-again", cmd_use_sqlite_again, "go back to the SQLite file kept by move-to-postgres")
    add("db-info", cmd_db_info, "show the database of the data folder")
    add("list-backups", cmd_list_backups, "show the backups that can be put back")
    p = add("fresh-start", cmd_fresh_start, "a new, empty database that keeps IT accounts, settings and IO Store apps")
    p.add_argument("--check", action="store_true", help="only show what is kept; change nothing")
    p.add_argument("--yes", action="store_true", help="do not ask first")
    p = add("restore-backup", cmd_restore_backup, "put a backup back in place of the database (server stopped)")
    p.add_argument("--file", required=True, help="file name of the backup (see list-backups)")
    p.add_argument("--check", action="store_true", help="only check the backup; change nothing")
    p.add_argument("--yes", action="store_true", help="do not ask before putting the backup back")
    p = add("open-copy", cmd_open_copy, "open an encrypted copy from SharePoint with the recovery key")
    p.add_argument("--file", required=True, help="the .iosb file")
    p.add_argument("--key", required=True, help="a text file that holds the recovery key")
    p.add_argument("--to", required=True, help="a new, empty folder")
    p = add("seal-keys", cmd_seal_keys, "(root) seal the certificate's files for the copy off the VM")
    p.add_argument("--tls", default="/etc/iostore/tls", help="the certificate folder")
    p.add_argument("--owner", default="iostore", help="the account that may read the sealed file")
    add("copy-now", cmd_copy_now, "send the encrypted copy to SharePoint now")
    add("write-recovery-pub", cmd_write_recovery_pub, "write the recovery key's public half for seal-keys")
    p = add("make-code", cmd_make_code, "make a laptop code")
    p.add_argument("--label", default="Made on the command line")
    p.add_argument("--uses", type=int, default=1)
    p.add_argument("--days", type=int, default=1)
    p = add("remove-laptop", cmd_remove_laptop, "remove a laptop")
    p.add_argument("--name", required=True)
    p = add("laptop-info", cmd_laptop_info, "show one laptop")
    p.add_argument("--name", required=True)
    add("version", cmd_version, "show the version")

    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        print(f"FAIL settings problem: {exc}")
        return 1
    except KeyboardInterrupt:
        print("Stopped.")
        return 130
