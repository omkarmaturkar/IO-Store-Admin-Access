r"""Builds the IO Store laptop package (on the build PC, with the build environment's Python).

    C:\IOStore\dev\venv\Scripts\python.exe C:\IOStore\src\package\build_package.py
        --out C:\IOStore\build --server https://ioadminaccess.infoorigin.com [--root-ca iostore-root-ca.crt]

The package carries its own Python (copied from the Python this build PC runs, the same version the self-tests
passed with), only the parts it needs (pywin32, cryptography, pywebview with pythonnet), the agent and the
IO Store app. Laptops need nothing installed first.

Output (the folder Intune packs into a .intunewin, or that install.ps1 is run from by hand):
    C:\IOStore\build\IOStore-<version>\
        install.ps1   uninstall.ps1   detect.ps1   IOStore-Watchdog.ps1   README.txt
        IOStore-<version>.zip          the program: python\ (with IOStore.exe and IOStoreAgent.exe: IO Store's own
                                       names in Task Manager, exebrand.py), agent\, app\, watchdog\, trust\, package.json,
                                       MANIFEST.sha256 (the fingerprint of every file, for the watchdog)
        IOStore-<version>.zip.sha256

Every Python file is compiled ahead (unchecked-hash .pyc), and everything runs with -B, so the program folder
never changes on a laptop: any change found by the watchdog is a real change and is put back.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent                                   # C:\IOStore\src
ROOTS = ["cryptography", "pywin32", "pywebview"]      # what the agent and the app import (and what they need)
SKIP_LIB = {"test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "pydoc_data", "site-packages",
            "__pycache__", "venv"}
SKIP_DLLS = re.compile(r"^(_tkinter\.pyd|tcl\d+t?\.dll|tk\d+t?\.dll|_test.*\.pyd|_ctypes_test\.pyd|xxlimited.*\.pyd)$",
                       re.I)
SKIP_SITE = re.compile(r"(^|/)(demos?|tests?|pythonwin)(/|$)|__pycache__|\.pyc$", re.I)
ZIP_TIME = (2020, 1, 1, 0, 0, 0)


def pth_text() -> str:
    """The python3XX._pth file: the exact search path (nothing from the laptop's settings), plus site for pywin32."""
    return "\n".join(["Lib", "DLLs", r"Lib\site-packages", r"..\agent", r"..\app", "import site", ""])


def _requirement(text: str):
    try:
        from packaging.requirements import Requirement
    except ImportError:
        from pip._vendor.packaging.requirements import Requirement
    return Requirement(text)


def closure(roots: list[str]) -> list:
    """The installed distributions the roots need (by their requirements, for this computer, no extras)."""
    import importlib.metadata as md

    seen: dict[str, object] = {}
    todo = list(roots)
    while todo:
        name = todo.pop()
        key = re.sub(r"[-_.]+", "-", name).lower()
        if key in seen:
            continue
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            if name in roots:
                raise SystemExit(f"FAIL  {name} is not installed in the build environment")
            continue
        seen[key] = dist
        for req_text in dist.requires or []:
            req = _requirement(req_text)
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue
            todo.append(req.name)
    return sorted(seen.values(), key=lambda d: d.metadata["Name"].lower())


def copy_runtime(base: Path, dest: Path) -> int:
    """python.exe, pythonw.exe, the Python DLLs, DLLs\\ and Lib\\ of the build PC's Python (no tests, no Tk)."""
    n = 0
    dest.mkdir(parents=True)
    for f in base.iterdir():
        if f.is_file() and (f.name.lower() in ("python.exe", "pythonw.exe", "license.txt")
                            or f.suffix.lower() == ".dll"):
            shutil.copy2(f, dest / f.name)
            n += 1
    for f in (base / "DLLs").iterdir():
        if f.is_file() and not SKIP_DLLS.match(f.name):
            (dest / "DLLs").mkdir(exist_ok=True)
            shutil.copy2(f, dest / "DLLs" / f.name)
            n += 1
    lib = base / "Lib"
    for path in lib.rglob("*"):
        rel = path.relative_to(lib)
        if any(part in SKIP_LIB for part in rel.parts) or not path.is_file() or path.suffix == ".pyc":
            continue
        target = dest / "Lib" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        n += 1
    return n


def copy_site(dists: list, dest: Path) -> int:
    n = 0
    for dist in dists:
        for f in dist.files or []:
            rel = str(f).replace("\\", "/")
            if rel.startswith("..") or SKIP_SITE.search(rel):
                continue
            src = Path(dist.locate_file(f))
            if not src.is_file():
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            n += 1
    return n


def copy_tree(src: Path, dest: Path, pattern: str = "*") -> int:
    n = 0
    for path in sorted(src.rglob(pattern)):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            target = dest / path.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            n += 1
    return n


def write_manifest(root: Path) -> int:
    lines = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = str(path.relative_to(root)).replace("/", "\\")
        if rel == "MANIFEST.sha256":
            continue
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {rel}\n")
    (root / "MANIFEST.sha256").write_text("".join(lines), encoding="ascii", newline="\n")
    return len(lines)


def make_zip(root: Path, zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(path.relative_to(root).as_posix(), ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, path.read_bytes())


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version() -> str:
    text = (SRC / "agent" / "iostore_agent" / "__init__.py").read_text(encoding="utf-8")
    return re.search(r'^VERSION = "([^"]+)"', text, re.M).group(1)


def sign_scripts(thumbprint: str, files: list) -> str:
    """Sign PowerShell scripts with the build PC's code-signing certificate (Set-AuthenticodeSignature, SHA-256, with
    a time stamp when the time-stamp server answers). Returns a problem, or "" when every file is signed."""
    thumb = "".join(ch for ch in thumbprint if ch.isalnum()).upper()
    paths = ",".join("'" + str(f).replace("'", "''") + "'" for f in files)
    script = (f"$c = Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{thumb}' -ErrorAction Stop; "
              f"foreach ($f in @({paths})) {{ "
              "$s = $null; try { $s = Set-AuthenticodeSignature -LiteralPath $f -Certificate $c -HashAlgorithm SHA256 "
              "-TimestampServer 'http://timestamp.digicert.com' -ErrorAction Stop } catch { } "
              "if (-not $s -or -not $s.SignerCertificate) { $s = Set-AuthenticodeSignature -LiteralPath $f -Certificate $c "
              "-HashAlgorithm SHA256 } "
              "if (-not $s.SignerCertificate) { Write-Output ('NOT SIGNED ' + $f + ': ' + $s.StatusMessage) } }")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True)
    text = (r.stdout + r.stderr).strip()
    if r.returncode != 0 or "NOT SIGNED" in text:
        return "The scripts could not be signed: " + text[:500]
    return ""


def server_addresses(server_url: str, given=None) -> list:
    """The server's addresses for package.json (rc.49): those given, else what this PC's DNS finds now. The
    agent uses them only when a laptop cannot look the name up (client.ServerAddresses)."""
    import ipaddress
    import socket
    import urllib.parse
    out = []
    for g in given or []:
        try:
            a = str(ipaddress.ip_address(str(g).strip()))
        except ValueError:
            continue
        if a not in out:
            out.append(a)
    if out:
        return out[:4]
    host = urllib.parse.urlsplit(server_url).hostname or ""
    if not host or host in ("127.0.0.1", "localhost", "::1"):
        return []
    try:
        infos = socket.getaddrinfo(host, 443, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    for info in infos:
        a = info[4][0].split("%")[0]
        try:
            ipaddress.ip_address(a)
        except ValueError:
            continue
        if a not in out:
            out.append(a)
    return out[:4]


# --------------------------------------------------------------------------- IO Store updates itself (rc.51)
UPDATE_SIG_PREFIX = "IOSTORE-UPDATE-1"


def update_key(path: Path) -> tuple[object, str, bool]:
    """The build PC's update key (Ed25519, PEM): (private key, public key in base64, made now). Made the first time,
    readable only by Administrators and SYSTEM. It never leaves this PC: laptops get only the public half
    (package.json "update_key") and refuse any update not signed with it."""
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    made = False
    if path.is_file():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 key")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        os.replace(tmp, path)
        made = True
    if sys.platform == "win32":
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F"],
                       capture_output=True, text=True)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, base64.b64encode(pub).decode("ascii"), made


def update_signed_text(version: str, sha: str, size: int) -> bytes:
    return "\n".join([UPDATE_SIG_PREFIX, version, sha.lower(), str(int(size))]).encode("utf-8")


def make_update(out: Path, ver: str, key) -> tuple[Path, Path]:
    """IOStore-<ver>-update.zip (the package folder's files) and IOStore-<ver>-update.sig next to the folder (not in
    it: Intune's file is made from the folder alone)."""
    import base64
    upd = out.parent / f"IOStore-{ver}-update.zip"
    sig = out.parent / f"IOStore-{ver}-update.sig"
    with zipfile.ZipFile(upd, "w", zipfile.ZIP_STORED) as z:          # the package zip is packed already
        for f in sorted(out.iterdir()):
            if f.is_file():
                z.write(f, f.name)
    digest, size = sha256(upd), upd.stat().st_size
    signature = base64.b64encode(key.sign(update_signed_text(ver, digest, size))).decode("ascii")
    sig.write_text(json.dumps({"version": ver, "sha256": digest, "size": size, "signature": signature}, indent=2)
                   + "\n", encoding="ascii")
    return upd, sig


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the IO Store laptop package")
    ap.add_argument("--out", required=True, help=r"output folder, for example C:\IOStore\build")
    ap.add_argument("--server", required=True, help="server address the laptops report to")
    ap.add_argument("--root-ca", default="", help="the root certificate laptops trust for the server (pinned)")
    ap.add_argument("--sign", default="", help="thumbprint of the code-signing certificate (CurrentUser\\My) that "
                    "signs the package's PowerShell scripts")
    ap.add_argument("--server-address", action="append", default=[],
                    help="the server's IP address, for laptops whose DNS cannot find its name (rc.49; standard: the "
                         "address this PC finds for the server's name now)")
    ap.add_argument("--update-key", default="", help="the build PC's update key (rc.51; made the first time): laptops "
                    "take an IO Store update from the server only when it is signed with it")
    args = ap.parse_args(argv)
    if sys.platform != "win32":
        print("FAIL  The package is built on the Windows build PC.")
        return 2
    sys.path.insert(0, str(SRC / "agent"))
    from iostore_agent.client import check_server_url

    try:
        server = check_server_url(args.server)
    except ValueError as exc:
        print(f"FAIL  {exc}")
        return 2
    if not Path(args.out).is_absolute():
        print(f"FAIL  The output folder must be a full path, for example C:\\IOStore\\build (not '{args.out}')")
        return 2
    if args.root_ca and not Path(args.root_ca).is_file():
        print(f"FAIL  The root certificate {args.root_ca} was not found")
        return 2
    ver = version()
    pyver = f"{sys.version_info.major}{sys.version_info.minor}"
    out = Path(args.out) / f"IOStore-{ver}"
    stage = Path(args.out) / f"stage-{ver}"
    for d in (out, stage):
        if d.exists():
            shutil.rmtree(d)
    base = Path(sys.base_prefix)
    site = stage / "python" / "Lib" / "site-packages"

    n_rt = copy_runtime(base, stage / "python")
    (stage / "python" / f"python{pyver}._pth").write_text(pth_text(), encoding="ascii")
    # IO Store's own programs (rc.39): Task Manager shows "IO Store" and "IO Store Agent", not "Python"
    import exebrand
    ico = SRC / "app" / "iostore_app" / "ui" / "io-store.ico"
    try:
        named = [exebrand.make(stage / "python" / src, stage / "python" / dst, desc, ver, ico)
                 for src, dst, desc in (("pythonw.exe", "IOStore.exe", "IO Store"),
                                        ("python.exe", "IOStoreAgent.exe", "IO Store Agent"))]
    except (OSError, ValueError) as exc:
        print(f"FAIL  IO Store's own programs could not be made: {exc}")
        return 1
    if named != ["IO Store", "IO Store Agent"]:
        print(f"FAIL  Windows reads other names from IO Store's own programs: {named}")
        return 1
    print("OK    IO Store's own programs: IOStore.exe (the app) and IOStoreAgent.exe (the service), with IO Store's "
          "icon; Task Manager shows IO Store and IO Store Agent")
    dists = closure(ROOTS)
    n_site = copy_site(dists, site)
    n_agent = copy_tree(SRC / "agent" / "iostore_agent", stage / "agent" / "iostore_agent", "*.py")
    n_app = copy_tree(SRC / "app" / "iostore_app", stage / "app" / "iostore_app")
    shutil.copy2(SRC / "app" / "IOStore.pyw", stage / "app" / "IOStore.pyw")
    (stage / "watchdog").mkdir()
    shutil.copy2(HERE / "IOStore-Watchdog.ps1", stage / "watchdog" / "IOStore-Watchdog.ps1")
    if args.sign:
        problem = sign_scripts(args.sign, [stage / "watchdog" / "IOStore-Watchdog.ps1"])
        if problem:
            print(f"FAIL  {problem}")
            return 1
    root_ca = None
    if args.root_ca:
        (stage / "trust").mkdir()
        shutil.copy2(args.root_ca, stage / "trust" / "iostore-root-ca.crt")
        root_ca = "trust/iostore-root-ca.crt"
    elif server.startswith("https://"):
        print("NOTE  No --root-ca: laptops will trust the server through the Windows certificate store only.")
    addresses = server_addresses(server, args.server_address)
    if addresses:
        print("OK    The server's address for laptops whose DNS cannot find its name: " + ", ".join(addresses)
              + " (the certificate is still checked for the name)")
    else:
        print("NOTE  The server's name could not be looked up on this PC: laptops whose DNS cannot find it will "
              "learn its address once they reached it")
    ukey, upub = None, ""
    if args.update_key:
        try:
            ukey, upub, made = update_key(Path(args.update_key))
        except (OSError, ValueError) as exc:
            print(f"FAIL  The update key {args.update_key} could not be read: {exc}")
            return 1
        print(("OK    Update key MADE: " if made else "OK    Update key: ") + args.update_key
              + " (only Administrators can read it; laptops get its public half)")
    else:
        print("NOTE  No --update-key: these laptops will not take IO Store updates from the server (only from Intune).")
    info = {"product": "IO Store", "version": ver, "server_url": server, "root_ca": root_ca,
            "server_addresses": addresses, "update_key": upub,
            "signed_by": args.sign.upper() if args.sign else "",
            "python": platform.python_version(),
            "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    (stage / "package.json").write_text(json.dumps(info, indent=2) + "\n", encoding="ascii")
    print(f"OK    Copied: Python {platform.python_version()} ({n_rt} files), "
          f"{len(dists)} packages ({n_site} files: {', '.join(d.metadata['Name'] for d in dists)}), "
          f"agent ({n_agent}), app ({n_app + 1})")

    r = subprocess.run([sys.executable, "-m", "compileall", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash",
                        str(stage / "python" / "Lib"), str(stage / "agent"), str(stage / "app")],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("NOTE  Some files could not be compiled ahead (they are compiled when used):")
        print("      " + (r.stdout + r.stderr).strip().replace("\n", "\n      ")[:1500])
    else:
        print("OK    All Python files compiled ahead")

    # the packaged Python must start on its own (no build environment, no user settings) and load every part
    probe = ("import sys, iostore_agent, iostore_app, win32api, win32service, servicemanager, win32ts, win32profile, "
             "cryptography.hazmat.bindings._rust, webview, clr; print(sys.version.split()[0], sys.prefix)")
    r = subprocess.run([str(stage / "python" / "python.exe"), "-B", "-c", probe], capture_output=True, text=True,
                       cwd=str(stage), env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
    if r.returncode != 0 or "venv" in r.stdout.lower():
        print("FAIL  The packaged Python does not start on its own:")
        print("      " + (r.stdout + r.stderr).strip().replace("\n", "\n      ")[:2000])
        return 1
    print(f"OK    The packaged Python starts on its own and loads every part ({r.stdout.strip()})")
    r = subprocess.run([str(stage / "python" / "IOStoreAgent.exe"), "-B", "-c", probe], capture_output=True, text=True,
                       cwd=str(stage), env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
    if r.returncode != 0 or "venv" in r.stdout.lower():
        print("FAIL  IOStoreAgent.exe does not start the packaged Python:")
        print("      " + (r.stdout + r.stderr).strip().replace("\n", "\n      ")[:2000])
        return 1
    seen = stage / "iostore-exe-probe.txt"       # IOStore.exe has no console: it writes what it loaded to a file
    r = subprocess.run([str(stage / "python" / "IOStore.exe"), "-B", "-c",
                        probe.rsplit(";", 1)[0] + f"; open(r'{seen}', 'w').write(sys.version.split()[0] + ' ' + sys.prefix)"],
                       capture_output=True, text=True, timeout=120, cwd=str(stage),
                       env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
    try:
        loaded = seen.read_text().strip()
        seen.unlink()
    except OSError:
        loaded = ""
    if r.returncode != 0 or not loaded:
        print(f"FAIL  IOStore.exe does not start the packaged Python (exit code {r.returncode})")
        return 1
    print("OK    IOStore.exe and IOStoreAgent.exe start the packaged Python and load every part")

    n_files = write_manifest(stage)
    out.mkdir(parents=True)
    zip_path = out / f"IOStore-{ver}.zip"
    make_zip(stage, zip_path)
    digest = sha256(zip_path)
    (out / f"{zip_path.name}.sha256").write_text(f"{digest}  {zip_path.name}\n", encoding="ascii")
    for name in ("install.ps1", "uninstall.ps1", "README.txt"):
        shutil.copy2(HERE / name, out / name)
    shutil.copy2(stage / "watchdog" / "IOStore-Watchdog.ps1", out / "IOStore-Watchdog.ps1")   # the same (signed) file
    (out / "detect.ps1").write_text((HERE / "detect.ps1").read_text(encoding="ascii").replace("__VERSION__", ver),
                                    encoding="ascii")
    if args.sign:
        problem = sign_scripts(args.sign, [out / "install.ps1", out / "uninstall.ps1", out / "detect.ps1"])
        if problem:
            print(f"FAIL  {problem}")
            return 1
        print(f"OK    PowerShell scripts signed with the code-signing certificate {args.sign.upper()}")
    shutil.rmtree(stage, ignore_errors=True)
    if ukey is not None:
        upd, sig = make_update(out, ver, ukey)
        print(f"OK    Update for the server: {upd} and {sig.name} (signed with the update key; upload both in the "
              "panel, Settings, IO Store updates)")
    size_mb = zip_path.stat().st_size / 1024 ** 2
    print(f"OK    Package {zip_path} ({size_mb:.0f} MB, {n_files} files), SHA-256 {digest}")
    print(f"OK    For server {server}" + (" with the pinned root certificate" if root_ca else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
