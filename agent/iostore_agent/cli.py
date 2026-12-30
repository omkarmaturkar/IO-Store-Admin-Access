"""Command line of the agent.

    python -m iostore_agent <command> [--data <folder>]

Commands:
    register   register this laptop with the server (needs a laptop code)
    run        run the agent in this window until Ctrl+C (--service: as the Windows service runs it)
    doctor     check the agent (files, identity, running parts, connection) and repair its files
    service    started by Windows for the "IO Store Agent" service of the laptop package
    collect    read everything once and show it (sends nothing)
    status     show registration, last report and waiting events
    scan-now   ask the running agent to check the laptop at once
    store      show the apps in the IO Store
    request    ask IT for something, as the person signed in:
                   request app <number> --reason "..."     an app from the store
                   request admin --minutes 30 --reason "..."   admin time (15 or 30 minutes)
                   request suggest --name "Figma" --reason "..."   an app that is not in the store yet
    requests   show your requests on this laptop
    version    show the agent version
    backstop   run by Windows: the second clean-up of admin time (see backstop.py)

store, request and requests are for testing while we build; employees will use the IO Store app.

The data folder is C:\\ProgramData\\IOStore\\Agent unless --data is given.
The laptop code is read from the environment variable IOSTORE_CODE, or asked
for (nothing is shown while typing). The register command never writes it to a file.
(The laptop package's install.ps1 keeps it in the agent's protected folder until the
agent has registered: see registration.py.)
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import threading
import time
from pathlib import Path

from . import VERSION
from .client import Client, ServerError, check_server_url
from .local import DEFAULT_DATA, AgentFiles, server_addresses, trusted_root

EXIT = {"already_active": 4, "bad_code": 5, "network": 6, "tls": 7}


def _ok(name: str, text: str) -> None:
    print(f"OK    {name}  {text}", flush=True)


def _fail(name: str, text: str) -> None:
    print(f"FAIL  {name}  {text}", flush=True)


def _warn(name: str, text: str) -> None:
    print(f"WARN  {name}  {text}", flush=True)


def cmd_register(args) -> int:
    files = AgentFiles(args.data).ensure()
    try:
        server = check_server_url(args.server)
    except ValueError as exc:
        _fail("Register", str(exc))
        return 1
    cfg = files.config()
    if files.registered() and not args.again:
        if cfg.get("server_url") == server:
            _ok("Register", f"already registered as {cfg.get('name')} (number {cfg.get('device_id')})")
            return 0
    code = os.environ.get(args.code_env, "").strip() or getpass.getpass("Laptop code (not shown): ").strip()
    if not code:
        _fail("Register", "no laptop code given")
        return 1
    from .registration import register
    ok, problem, text = register(files, server, code)
    if not ok:
        _fail("Register", text)
        return EXIT.get(problem, 1)
    files.clear_enroll()
    _ok("Register", text)
    return 0


def cmd_run(args) -> int:
    from .agent import Agent, setup_logging
    from .selfcare import Care
    started = time.time()
    if not args.service:
        from .console import no_quick_edit
        no_quick_edit()                 # a click in the agent's window no longer holds the agent
    files = AgentFiles(args.data).ensure()
    setup_logging(files, console=not args.service)
    log = logging.getLogger("iostore.agent")
    if files.clear_old_stop(started):
        log.info("Removed a stop-now left from an earlier agent (it was not for this one)")
    stop = threading.Event()
    try:
        agent = Agent(files, Care(files, self_restart=args.service))
    except Exception:  # noqa: BLE001 - written to agent.log, so IT and the self-tests can see why
        log.exception("The agent could not start")
        logging.shutdown()
        return 70
    worker = threading.Thread(target=agent.run, args=(stop,), name="agent", daemon=True)
    worker.start()
    if not args.service:
        log.info("The agent is running. Leave this window open. Press Ctrl+C to stop it.")
    try:
        while worker.is_alive():
            worker.join(1)
    except KeyboardInterrupt:
        print("Stopping...", flush=True)
        stop.set()
        worker.join(30)
    if not stop.is_set():
        log.error("The agent's main loop ended by itself; ending with code 70")
        return 70                        # a service starts it again
    return 0


def cmd_service(args) -> int:
    """Started by Windows for the "IO Store Agent" service (laptop package); not for people."""
    from .service import run_as_service
    return run_as_service(args.data)


def cmd_doctor(args) -> int:
    """Check the agent and repair its files (the same repairs as a start does)."""
    from .selfcare import as_json, doctor
    files = AgentFiles(args.data)
    if not files.dir.exists():
        _fail("Doctor", f"no agent data folder at {files.dir}")
        return 1
    items = doctor(files)
    if args.json:
        print(as_json(items))
    else:
        for name, ok, text in items:
            (_ok if ok else _fail)(name, text)
    bad = sum(1 for _, ok, _ in items if not ok)
    print(f"Doctor: {len(items) - bad} fine, {bad} problem(s)", flush=True)
    return 0 if bad == 0 else 1


def cmd_collect(args) -> int:
    from . import winsys
    failures = 0
    everything: dict = {}

    def part(name, fn, summary, *fargs, critical=True):
        nonlocal failures
        try:
            value = fn(*fargs)
        except Exception as exc:  # noqa: BLE001 - show every reader problem
            (_fail if critical else _warn)(name, f"{type(exc).__name__}: {str(exc)[:200]}")
            failures += 1 if critical else 0
            return None
        everything[name] = value
        try:
            _ok(name, summary(value))
        except Exception as exc:  # noqa: BLE001
            _ok(name, f"(read, but could not summarise: {exc})")
        return value

    with winsys.com():
        part("Laptop", winsys.device_info,
                   lambda d: f"{d['name']} \u00b7 {d['model'] or 'model not known'} \u00b7 serial {d['serial'] or '-'} "
                             f"\u00b7 {d['os_version']}")
        user = part("Signed-in user", winsys.signed_in_user,
                    lambda u: "nobody is signed in" if not u else
                    f"{u['display_name']} <{u['upn'] or 'work email not found'}> ({u['account']})")
        if user and not user.get("upn"):
            _warn("Signed-in user", "no work email (UPN) found for this account; the panel will not link it to a person")
        part("Defender", winsys.defender_status,
             lambda d: ("on" if d["on"] else "OFF") + (f", updated {d['updated']}" if d["updated"] else "")
             + (", tamper protection " + ("on" if d["tamper"] else "off") if d["tamper"] is not None else ""))
        part("BitLocker", winsys.bitlocker_status, lambda b: b["status"])
        from .firewallcheck import describe as firewall_text
        part("Firewall", winsys.firewall_status, firewall_text)
        part("Disk", winsys.disk_space, lambda d: f"{d['free_gb']} GB free of {d['total_gb']} GB")
        part("Last restart", winsys.last_boot_utc, lambda t: t)
        part("Administrators", winsys.administrators,
             lambda m: f"{len(m)} member(s): " + ", ".join(x["name"] for x in m))
        part("Local accounts", winsys.local_accounts,
             lambda a: f"{len(a)} account(s), {sum(1 for x in a if x['enabled'])} turned on: "
                       + ", ".join(x["name"] for x in a))
        part("Installed apps", winsys.machine_apps, lambda a: f"{len(a)} apps for the whole laptop")
        sids = part("Signed-in users", winsys.loaded_user_sids, lambda s: f"{len(s)} user(s) with settings loaded")
        for sid in sids or []:
            part("User apps", winsys.user_apps, lambda a: f"{len(a)} apps only for one user", sid, critical=False)
            part("User settings", winsys.user_parts,
                 lambda u: f"{u['account']}: {len(u['run'])} startup item(s), user PATH "
                           f"{len([x for x in u['path'].split(';') if x])} folder(s)", sid, critical=False)
        part("Store apps", winsys.store_apps, lambda a: f"{len(a)} Microsoft Store apps", critical=False)
        part("Services", winsys.services, lambda s: f"{len(s)} services")
        part("Drivers", winsys.services, lambda s: f"{len(s)} drivers", True)
        part("Scheduled tasks", winsys.scheduled_tasks, lambda t: f"{len(t)} tasks (not counting Windows' own)")
        part("Startup items", winsys.machine_startup, lambda s: f"{len(s)} item(s)")
        part("PATH", winsys.machine_path, lambda p: f"{len([x for x in p.split(';') if x])} folder(s)")
        part("Defender exclusions", winsys.defender_exclusions,
             lambda e: "hidden by policy (cannot be checked)" if e["hidden"] else
             (f"{len(e['paths'])} folder(s), {len(e['processes'])} program(s), {len(e['extensions'])} file type(s)"))
    if args.json:
        print(json.dumps(everything, indent=2, default=str))
    print(f"Collect: {failures} problem(s)", flush=True)
    return 0 if failures == 0 else 1


def cmd_status(args) -> int:
    files = AgentFiles(args.data)
    cfg = files.config()
    state = files.state()
    print(json.dumps({
        "version": VERSION, "data_folder": str(files.dir), "registered": files.registered(),
        "server_url": cfg.get("server_url"), "laptop": cfg.get("name"), "number": cfg.get("device_id"),
        "last_heartbeat_utc": state.get("last_heartbeat_utc"), "last_ok_utc": state.get("last_ok_utc"),
        "last_error": state.get("last_error"), "last_scan_utc": state.get("last_scan_utc"),
        "apps_sent_utc": state.get("apps_sent_utc"), "events_waiting": files.outbox_count() if files.dir.exists() else 0,
        "connection": (state.get("net") or {}).get("state"), "repairs_last_day": len((state.get("care") or {}).get("repairs") or []),
    }, indent=2))
    return 0


def cmd_scan_now(args) -> int:
    files = AgentFiles(args.data)
    if not files.dir.exists():
        _fail("Scan", f"no agent data in {files.dir}")
        return 1
    files.set_flag()
    _ok("Scan", "asked the running agent to check the laptop now")
    return 0


def _signed_client(args):
    files = AgentFiles(args.data)
    if not files.registered():
        _fail("Agent", "this laptop is not registered yet")
        return None, None
    cfg = files.config()
    try:
        key = files.key()
    except OSError as exc:
        _fail("Agent", f"the laptop key cannot be read (run PowerShell as administrator): {exc}")
        return None, None
    return Client(cfg["server_url"], int(cfg["device_id"]), key, ca_file=trusted_root(),
                  addresses=server_addresses(files)), files


def _user() -> dict | None:
    from . import winsys
    u = winsys.signed_in_user()
    return {k: u[k] for k in ("account", "sid", "upn", "display_name")} if u else None


def cmd_store(args) -> int:
    client, _files = _signed_client(args)
    if client is None:
        return 1
    try:
        apps = client.post("/api/agent/store", {}).get("apps", [])
    except ServerError as exc:
        _fail("Store", exc.message)
        return 1
    if not apps:
        print("The IO Store has no apps yet. IT adds them in the panel (IO Store).")
        return 0
    print(f"{'No.':>4}  {'App':<34} {'Category':<22} Needs IT approval")
    for a in apps:
        print(f"{a['id']:>4}  {a['name'][:34]:<34} {a['category'][:22]:<22} {'yes' if a['needs_approval'] else 'no'}")
    return 0


def cmd_request(args) -> int:
    client, _files = _signed_client(args)
    if client is None:
        return 1
    user = _user()
    if not user or "@" not in (user.get("upn") or ""):
        _fail("Request", "nobody with a work account is signed in on this laptop")
        return 1
    data = {"user": user, "reason": args.reason or ""}
    if args.kind == "app":
        if not args.target or not args.target.isdigit():
            _fail("Request", "give the app number from: python -m iostore_agent store")
            return 1
        data.update({"kind": "app", "store_app_id": int(args.target)})
    elif args.kind == "admin":
        data.update({"kind": "admin_time", "minutes": args.minutes})
    else:
        data.update({"kind": "suggestion", "app_name": args.name or ""})
    try:
        r = client.post("/api/agent/requests", data).get("request", {})
    except ServerError as exc:
        _fail("Request", exc.message)
        return 1
    _ok("Request", f"number {r.get('id')}: {r.get('kind_text')} {r.get('app_name') or ''} - {r.get('status_text')}")
    if r.get("status") == "approved":
        print("      It installs now; the running agent picks it up within 20 seconds.")
    elif r.get("status") == "waiting":
        print("      IT sees it in the panel under Approvals.")
    return 0


def cmd_requests(args) -> int:
    client, _files = _signed_client(args)
    if client is None:
        return 1
    try:
        rows = client.post("/api/agent/my-requests", {"user": _user() or {}}).get("rows", [])
    except ServerError as exc:
        _fail("Requests", exc.message)
        return 1
    if not rows:
        print("No requests in the last 30 days.")
    for r in rows:
        what = r.get("app_name") or (f"{r.get('minutes_given') or r.get('minutes_asked')} min" if r.get("kind") == "admin_time" else "")
        line = f"{r['id']:>5}  {r['kind_text']:<14} {what[:30]:<30} {r['status_text']}"
        if r.get("decision_note"):
            line += f"  ({r['decision_note']})"
        print(line)
    return 0


def cmd_backstop(args) -> int:
    """Run by the scheduled task \\IO Store\\AdminTimeEnd, as SYSTEM (backstop.py); not for people."""
    from .backstop import cmd_backstop as run
    return run(args)


def cmd_version(args) -> int:
    print(VERSION)
    return 0


def cmd_goodbye(args) -> int:
    """Tell the server that IO Store is being removed from this laptop (rc.50; uninstall.ps1 runs it before it
    removes anything). One line of JSON; exit code as goodbye.py says."""
    from . import goodbye
    from .local import PACKAGE_ROOT
    try:
        result = goodbye.run(args.how, Path(args.data), PACKAGE_ROOT, version=VERSION)
    except Exception as exc:  # noqa: BLE001 - one JSON line, whatever happened
        result = {"result": "failed", "message": f"{type(exc).__name__}: {exc}"[:300]}
    print(goodbye.line(result))
    return goodbye.EXIT.get(result.get("result"), 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="iostore_agent", description="IO Store + Admin Access agent")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--data", default=DEFAULT_DATA, help="agent data folder")
        p.set_defaults(func=func)
        return p

    p = add("register", cmd_register, "register this laptop")
    p.add_argument("--server", required=True, help="server address, for example https://ioadminaccess.infoorigin.com")
    p.add_argument("--code-env", default="IOSTORE_CODE", help="environment variable that holds the laptop code")
    p.add_argument("--again", action="store_true", help="register again even if this laptop is registered")
    p = add("run", cmd_run, "run the agent in this window")
    p.add_argument("--service", action="store_true",
                   help="run by the Windows service: no window output, and the agent may restart itself when stuck")
    add("service", cmd_service, "(started by Windows) run as the IO Store Agent service")
    p = add("doctor", cmd_doctor, "check the agent and repair its files")
    p.add_argument("--json", action="store_true", help="print the checks as JSON")
    p = add("collect", cmd_collect, "read everything once and show it")
    p.add_argument("--json", action="store_true", help="also print all values")
    add("status", cmd_status, "show the agent status")
    add("scan-now", cmd_scan_now, "ask the running agent to check now")
    add("store", cmd_store, "show the apps in the IO Store")
    p = add("request", cmd_request, "ask IT for an app, admin time, or suggest an app")
    p.add_argument("kind", choices=["app", "admin", "suggest"])
    p.add_argument("target", nargs="?", help="the app number (for app)")
    p.add_argument("--minutes", type=int, default=30, choices=[15, 30])
    p.add_argument("--name", help="the app name (for suggest)")
    p.add_argument("--reason", default="", help="why you need it")
    add("requests", cmd_requests, "show your requests on this laptop")
    add("version", cmd_version, "show the version")
    p = add("goodbye", cmd_goodbye, "tell the server that IO Store is being removed from this laptop")
    p.add_argument("--how", default="uninstall", choices=["script", "uninstall", "uninstall_data"])
    add("backstop", cmd_backstop, "(run by Windows) the second clean-up of admin time")
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
