"""The copy off the VM: every night, after the backup, an encrypted copy goes to a SharePoint site of Info Origin.

What is copied (one file, iostore-copy-<time>.iosb)
    the newest database backup (with its .sha256), config.json, secrets.json (the Microsoft secret, the SMTP
    password, the session key), and the server certificate's files when they were sealed on the VM
    (sudo iostore seal-keys: only root can read the certificate's key). IO Store installer files go to the
    folder installers/ next to it, once each (they are not secret; their SHA-256 is in their name).

Encryption ("only IT can open it")
    IT makes a recovery key in the panel (Backups, Copy off the VM). The VM keeps only its public half; the
    private half is shown once and kept by IT (a password safe). Each copy is encrypted to the public half:
    X25519 (a new key for every copy) + HKDF-SHA256 -> AES-256-GCM, in chunks of 1 MiB, each with its own nonce
    and tag, the last one marked. Nobody who gets the copy, or the VM, can open old copies without the key.

    file  = b"IOSB1\\n" + header (one JSON line) + chunks
    chunk = 4-byte length (big-endian) + AES-GCM(ciphertext + tag)
            nonce = 4 zero bytes + 8-byte counter; associated data = SHA-256(header) + counter + last flag

Microsoft
    The IO Store's app registration (Settings, Microsoft 365) with the Graph permission Sites.Selected
    (Application), and write access to that one site given by an admin (POST /sites/{site-id}/permissions).
    The app can reach no other site.

Opening a copy: iostore open-copy FILE --key KEYFILE --to FOLDER (setup.sh --restore-copy does it on a new VM).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import struct
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import audit, netsafe
from .db import Database, now_utc, parse_utc

log = logging.getLogger("iostore.offsite")

SETTING = "offsite"
STATUS = "offsite_status"
PUB_SETTING = "recovery_public_key"
DEFAULT = {"on": False, "site_url": "", "folder": "IO Store backups", "keep": 14}
KEEP_MAX = 90
MAGIC = b"IOSB1\n"
CHUNK = 1 << 20
UPLOAD_PART = 327680 * 32            # 10 MiB, a multiple of 320 KiB as Microsoft asks
KEY_PREFIX = "iostore-recovery-key-1:"
COPY_RE = re.compile(r"^iostore-copy-\d{8}-\d{6}\.iosb$")
SITE_RE = re.compile(r"^https://([a-z0-9-]+\.sharepoint\.com)(/(sites|teams)/[A-Za-z0-9._~%-]+)/?$", re.I)
FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$")
SEALED_NAME = "tls-keys.iosb"           # in <data>/recovery: the certificate's files, sealed by root
_lock = threading.Lock()


class OffsiteError(Exception):
    pass


# ---------------------------------------------------------------------- the recovery key
def _crypto():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return hashes, serialization, X25519PrivateKey, X25519PublicKey, AESGCM, HKDF


def fingerprint(pub_raw: bytes) -> str:
    h = hashlib.sha256(pub_raw).hexdigest()[:16].upper()
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def make_key() -> tuple[str, str, str]:
    """A new recovery key: (the private key as text for IT, the public key (base64), its fingerprint)."""
    _, serialization, X25519PrivateKey, _, _, _ = _crypto()
    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    check = hashlib.sha256(raw).hexdigest()[:8]
    text = KEY_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") + ":" + check
    return text, base64.b64encode(pub).decode("ascii"), fingerprint(pub)


def read_key(text: str):
    """The private key from the text IT kept (the whole file, or only its key line)."""
    _, _, X25519PrivateKey, _, _, _ = _crypto()
    for line in str(text or "").splitlines() + [str(text or "")]:
        line = line.strip()
        if not line.startswith(KEY_PREFIX):
            continue
        body = line[len(KEY_PREFIX):]
        if ":" not in body:
            continue
        b64, check = body.rsplit(":", 1)
        try:
            raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        except (ValueError, TypeError):
            continue
        if len(raw) != 32 or hashlib.sha256(raw).hexdigest()[:8] != check.strip().lower():
            raise OffsiteError("The recovery key is damaged (its check does not match). Copy it again from where "
                               "it is kept.")
        return X25519PrivateKey.from_private_bytes(raw)
    raise OffsiteError("No recovery key found in the text (it starts with " + KEY_PREFIX + ").")


def _derive(shared: bytes, salt: bytes) -> bytes:
    hashes, _, _, _, _, HKDF = _crypto()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"iostore-backup-v1").derive(shared)


def seal_file(src: Path, dst: Path, pub_b64: str, header_extra: dict | None = None) -> dict:
    """Encrypt src into dst for the holder of the recovery key. Returns the header."""
    _, serialization, X25519PrivateKey, X25519PublicKey, AESGCM, _ = _crypto()
    pub_raw = base64.b64decode(pub_b64)
    eph = X25519PrivateKey.generate()
    salt = os.urandom(16)
    key = _derive(eph.exchange(X25519PublicKey.from_public_bytes(pub_raw)), salt)
    header = {"v": 1, "made_utc": now_utc(), "key": fingerprint(pub_raw), "chunk": CHUNK,
              "epk": base64.b64encode(eph.public_key().public_bytes(serialization.Encoding.Raw,
                                                                     serialization.PublicFormat.Raw)).decode("ascii"),
              "salt": base64.b64encode(salt).decode("ascii"), "size": src.stat().st_size, **(header_extra or {})}
    head = json.dumps(header, sort_keys=True).encode("utf-8") + b"\n"
    head_hash = hashlib.sha256(head).digest()
    aes = AESGCM(key)
    tmp = dst.with_name(dst.name + ".part")
    with open(src, "rb") as fin, open(tmp, "wb") as fout:
        fout.write(MAGIC + head)
        n = 0
        block = fin.read(CHUNK)
        while True:
            nxt = fin.read(CHUNK) if block else b""
            last = not nxt
            nonce = b"\0\0\0\0" + struct.pack(">Q", n)
            ct = aes.encrypt(nonce, block, head_hash + struct.pack(">Q", n) + (b"\1" if last else b"\0"))
            fout.write(struct.pack(">I", len(ct)) + ct)
            n += 1
            if last:
                break
            block = nxt
    os.replace(tmp, dst)
    return header


def open_file(src: Path, dst: Path, private_key) -> dict:
    """Decrypt a sealed file. Raises OffsiteError when it is not whole or the key is not the one."""
    from cryptography.exceptions import InvalidTag
    _, serialization, _, X25519PublicKey, AESGCM, _ = _crypto()
    with open(src, "rb") as fin:
        if fin.read(len(MAGIC)) != MAGIC:
            raise OffsiteError(f"{src.name} is not an IO Store copy.")
        head = fin.readline()
        try:
            header = json.loads(head)
        except ValueError:
            raise OffsiteError(f"{src.name}: its header is damaged.")
        mine = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if header.get("key") != fingerprint(mine):
            raise OffsiteError(f"{src.name} was made for the recovery key {header.get('key')}, not for this one "
                               f"({fingerprint(mine)}).")
        key = _derive(private_key.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(header["epk"]))),
                      base64.b64decode(header["salt"]))
        aes = AESGCM(key)
        head_hash = hashlib.sha256(head).digest()
        n, ended = 0, False
        tmp = dst.with_name(dst.name + ".part")
        with open(tmp, "wb") as fout:
            while True:
                raw_len = fin.read(4)
                if not raw_len:
                    break
                if ended or len(raw_len) != 4:
                    raise OffsiteError(f"{src.name} has data after its end: it is damaged.")
                (length,) = struct.unpack(">I", raw_len)
                ct = fin.read(length)
                if len(ct) != length:
                    raise OffsiteError(f"{src.name} is cut short (copy it again).")
                nonce = b"\0\0\0\0" + struct.pack(">Q", n)
                for flag in (b"\0", b"\1"):
                    try:
                        fout.write(aes.decrypt(nonce, ct, head_hash + struct.pack(">Q", n) + flag))
                        ended = flag == b"\1"
                        break
                    except InvalidTag:
                        continue
                else:
                    raise OffsiteError(f"{src.name} was changed or damaged (part {n + 1} does not check out).")
                n += 1
        if not ended:
            tmp.unlink(missing_ok=True)
            raise OffsiteError(f"{src.name} is cut short (its last part is missing).")
    os.replace(tmp, dst)
    return header


# ---------------------------------------------------------------------- settings
def get(db: Database) -> dict:
    try:
        raw = json.loads(db.get_setting(SETTING) or "{}")
    except ValueError:
        raw = {}
    out = dict(DEFAULT)
    if isinstance(raw, dict):
        for k in DEFAULT:
            if k in raw and type(raw[k]) is type(DEFAULT[k]):
                out[k] = raw[k]
    return out


def status(db: Database) -> dict:
    try:
        raw = json.loads(db.get_setting(STATUS) or "{}")
    except ValueError:
        raw = {}
    return raw if isinstance(raw, dict) else {}


def _set_status(db: Database, **changes) -> dict:
    st = status(db)
    st.update(changes)
    db.set_setting(STATUS, json.dumps(st, sort_keys=True), "system")
    return st


def public_key(db: Database) -> str:
    return db.get_setting(PUB_SETTING) or ""


def view(db: Database, cfg) -> dict:
    """What the panel shows."""
    s, st, pub = get(db), status(db), public_key(db)
    sealed = Path(cfg.data_dir) / "recovery" / SEALED_NAME
    return {**s, "key_set": bool(pub), "key_fingerprint": fingerprint(base64.b64decode(pub)) if pub else "",
            "key_made_utc": db.get_setting("recovery_key_made_utc") or "",
            "sealed": sealed.exists(), "sealed_utc": datetime.fromtimestamp(sealed.stat().st_mtime, timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ") if sealed.exists() else "",
            "last_ok_utc": st.get("last_ok_utc", ""), "last_file": st.get("last_file", ""),
            "last_size": st.get("last_size", 0), "last_error": st.get("last_error", ""),
            "last_try_utc": st.get("last_try_utc", ""), "installers": st.get("installers", 0),
            "keep_max": KEEP_MAX}


def check(data: dict) -> dict:
    on = data.get("on")
    if not isinstance(on, bool):
        raise OffsiteError("on must be true or false.")
    site = str(data.get("site_url") or "").strip()
    folder = str(data.get("folder") or "").strip()
    keep = data.get("keep")
    if on or site:
        if not SITE_RE.match(site):
            raise OffsiteError("The SharePoint site is an address like https://infoorigin.sharepoint.com/sites/IT "
                               "(copy it from the browser while the site is open).")
    if not FOLDER_RE.match(folder or "x"):
        raise OffsiteError("The folder name may have letters, digits, spaces, dots, dashes and underscores "
                           "(at most 80).")
    if not isinstance(keep, int) or isinstance(keep, bool) or not 3 <= keep <= KEEP_MAX:
        raise OffsiteError(f"Keep between 3 and {KEEP_MAX} copies on SharePoint.")
    return {"on": on, "site_url": site.rstrip("/"), "folder": folder or DEFAULT["folder"], "keep": keep}


def save(db: Database, new: dict, by: str) -> None:
    db.set_setting(SETTING, json.dumps(new, sort_keys=True), by)
    st = status(db)
    if st.get("site_url") != new["site_url"]:
        _set_status(db, site_url=new["site_url"], site_id="")


def save_public_key(db: Database, cfg, pub_b64: str, by: str) -> None:
    db.set_setting(PUB_SETTING, pub_b64, by)
    db.set_setting("recovery_key_made_utc", now_utc(), by)
    folder = Path(cfg.data_dir) / "recovery"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "recovery.pub").write_text(pub_b64 + "\n", encoding="ascii")
    try:
        (folder / SEALED_NAME).unlink()          # sealed for the old key: root seals it again
    except OSError:
        pass


# ---------------------------------------------------------------------- Microsoft Graph (SharePoint)
def _graph(db: Database, cfg):
    from . import graph
    return graph.client(db, cfg)


def _call(g, method: str, url: str, body=None, headers: dict | None = None, auth: bool = True,
          timeout: int = 120) -> tuple[int, dict]:
    data = None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif isinstance(body, bytes):
        data = body
    if auth:
        hdrs["Authorization"] = "Bearer " + g.token()
    full = url if url.startswith("http") else g.api + url
    for attempt in range(4):
        req = urllib.request.Request(full, data=data, method=method, headers=hdrs)
        try:
            with netsafe.urlopen(req, timeout=timeout, local_ok=getattr(g, "local", False)) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else {})
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503, 504) and attempt < 3:
                time.sleep(min(max(int(exc.headers.get("Retry-After", "5") or 5), 1), 30))
                continue
            text = exc.read().decode("utf-8", "replace")[:400]
            return exc.code, {"_error": text}
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            if attempt < 2:
                time.sleep(3)
                continue
            raise OffsiteError(f"This server could not reach Microsoft ({exc}).")
    raise OffsiteError("Microsoft is busy; the copy is tried again later.")


def _problem(code: int, answer: dict, what: str) -> OffsiteError:
    text = str(answer.get("_error", ""))
    if code in (401, 403):
        return OffsiteError("IO Store may not write to this SharePoint site. Give the app registration the Microsoft "
                            "Graph permission Sites.Selected (Application, with admin consent), then give it write "
                            "access to the site (the steps on the card).")
    if code == 404:
        return OffsiteError(f"{what} was not found on SharePoint. Check the site address.")
    return OffsiteError(f"SharePoint answered {code} for {what}: {text[:200]}")


def _site_id(db: Database, g, site_url: str) -> str:
    st = status(db)
    if st.get("site_id") and st.get("site_url") == site_url:
        return st["site_id"]
    m = SITE_RE.match(site_url)
    if not m:
        raise OffsiteError("The SharePoint site address is not set.")
    code, ans = _call(g, "GET", f"/v1.0/sites/{m.group(1)}:{urllib.parse.quote(m.group(2))}?$select=id,webUrl")
    if code != 200 or not ans.get("id"):
        raise _problem(code, ans, "The site " + site_url)
    _set_status(db, site_url=site_url, site_id=ans["id"])
    return ans["id"]


def _path(folder: str, name: str = "") -> str:
    return urllib.parse.quote(folder + ("/" + name if name else ""))


def _ensure_folder(g, site: str, folder: str, sub: str = "") -> None:
    full = folder + ("/" + sub if sub else "")
    code, ans = _call(g, "GET", f"/v1.0/sites/{site}/drive/root:/{_path(full)}?$select=id,folder")
    if code == 200:
        return
    if code != 404:
        raise _problem(code, ans, "The folder " + full)
    parent = f"/v1.0/sites/{site}/drive/root:/{_path(folder)}:/children" if sub else \
        f"/v1.0/sites/{site}/drive/root/children"
    code, ans = _call(g, "POST", parent, {"name": sub or folder, "folder": {},
                                          "@microsoft.graph.conflictBehavior": "replace"})
    if code not in (200, 201):
        raise _problem(code, ans, "Making the folder " + full)


def _upload(g, site: str, folder: str, name: str, src: Path) -> dict:
    code, ans = _call(g, "POST", f"/v1.0/sites/{site}/drive/root:/{_path(folder, name)}:/createUploadSession",
                      {"item": {"@microsoft.graph.conflictBehavior": "replace"}})
    url = ans.get("uploadUrl") if code == 200 else None
    if not url:
        raise _problem(code, ans, "Starting the upload of " + name)
    total = src.stat().st_size
    item: dict = {}
    with open(src, "rb") as f:
        start = 0
        while start < total or total == 0:
            part = f.read(UPLOAD_PART)
            end = start + len(part) - 1
            code, ans = _call(g, "PUT", url, part, {"Content-Range": f"bytes {start}-{end}/{total}"
                                                    if total else "bytes 0-0/0"}, auth=False, timeout=600)
            if code not in (200, 201, 202):
                _call(g, "DELETE", url, auth=False)
                raise _problem(code, ans, "Uploading " + name)
            item = ans
            start = end + 1
            if total == 0:
                break
    if total and int(item.get("size", total)) != total:
        raise OffsiteError(f"SharePoint kept {item.get('size')} bytes of {name}, not {total}.")
    return item


def _children(g, site: str, folder: str) -> list[dict]:
    out, url = [], f"/v1.0/sites/{site}/drive/root:/{_path(folder)}:/children?$select=id,name,size,file,folder&$top=200"
    for _ in range(50):
        code, ans = _call(g, "GET", url)
        if code != 200:
            raise _problem(code, ans, "The folder " + folder)
        out.extend(x for x in ans.get("value", []) if isinstance(x, dict))
        nxt = ans.get("@odata.nextLink")
        if not nxt:
            break
        url = nxt
    return out


# ---------------------------------------------------------------------- the copy
def _newest_backup(cfg) -> Path | None:
    files = sorted((p for p in Path(cfg.backup_dir).glob("iostore-*")
                    if p.suffix in (".dump", ".db") and not p.name.endswith(".part")),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def build_copy(db: Database, cfg, work: Path, pub: str) -> tuple[Path, list[str]]:
    """The encrypted copy in work/. Returns (its path, the names inside)."""
    newest = _newest_backup(cfg)
    if newest is None:
        raise OffsiteError("There is no database backup to copy yet (Backups, Back up now).")
    names = []
    tar_path = work / "copy.tar"
    with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT) as tar:
        def add(path: Path, arc: str):
            if path.exists():
                tar.add(str(path), arcname=arc, recursive=False)
                names.append(arc)
        add(newest, "backups/" + newest.name)
        add(newest.with_name(newest.name + ".sha256"), "backups/" + newest.name + ".sha256")
        add(Path(cfg.config_path), "config.json")
        add(Path(cfg.secrets_path), "secrets.json")
        add(Path(cfg.data_dir) / "recovery" / SEALED_NAME, "recovery/" + SEALED_NAME)
        manifest = json.dumps({"made_utc": now_utc(), "server": cfg["base_url"], "files": names,
                               "database": newest.name, "engine": "postgresql" if db.is_pg else "sqlite"},
                              indent=1).encode("utf-8")
        info = tarfile.TarInfo("manifest.json")
        info.size, info.mtime = len(manifest), int(time.time())
        tar.addfile(info, io.BytesIO(manifest))
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = work / f"iostore-copy-{stamp}.iosb"
    from . import VERSION
    log_seal = (audit.seal(db) or {}).get("text", "")      # rc.47: the activity log's seal goes off the VM too
    seal_file(tar_path, out, pub, {"version": VERSION, "server": cfg["base_url"], "database": newest.name,
                                   "log_seal": log_seal})
    tar_path.unlink(missing_ok=True)
    return out, names


def copy_now(db: Database, cfg, actor: str = "system (nightly copy)", alert: bool = True) -> dict:
    """Make and upload the copy; keep the newest `keep` copies; copy new installer files."""
    s = get(db)
    if not s["on"]:
        return {"ok": False, "message": "The copy off the VM is off."}
    pub = public_key(db)
    if not pub:
        return {"ok": False, "message": "Make the recovery key first."}
    if not _lock.acquire(blocking=False):
        return {"ok": False, "message": "A copy is being made right now."}
    _set_status(db, last_try_utc=now_utc())
    try:
        with tempfile.TemporaryDirectory(prefix="iostore-copy-", dir=str(cfg.backup_dir)) as tmp:
            path, names = build_copy(db, cfg, Path(tmp), pub)
            g = _graph(db, cfg)
            site = _site_id(db, g, s["site_url"])
            _ensure_folder(g, site, s["folder"])
            _upload(g, site, s["folder"], path.name, path)
            size = path.stat().st_size
        removed = 0
        copies = sorted((x for x in _children(g, site, s["folder"]) if COPY_RE.match(str(x.get("name", "")))),
                        key=lambda x: x["name"], reverse=True)
        for old in copies[s["keep"]:]:
            code, _ = _call(g, "DELETE", f"/v1.0/sites/{site}/drive/items/{old['id']}")
            removed += code in (200, 204)
        installers = sync_installers(db, cfg, g, site, s["folder"])
        _set_status(db, last_ok_utc=now_utc(), last_file=path.name, last_size=size, last_error="", fails=0,
                    installers=installers["total"])
        sealed = "recovery/" + SEALED_NAME in names
        audit.record(db, "OFFSITE_COPY_DONE", f"Encrypted copy sent to SharePoint: {path.name} "
                     f"({size // 1024} KB" + ("" if sealed else ", without the certificate's files: run "
                                              "sudo iostore seal-keys on the VM") + ")", actor=actor,
                     details={"file": path.name, "size": size, "inside": names, "removed_old": removed,
                              "installers_sent": installers["sent"], "site": s["site_url"], "folder": s["folder"]})
        return {"ok": True, "message": f"Copy sent to SharePoint: {path.name}.", "file": path.name}
    except Exception as exc:  # noqa: BLE001
        message = str(exc) if isinstance(exc, OffsiteError) else f"{type(exc).__name__}: {exc}"
        st = status(db)
        fails = int(st.get("fails", 0) or 0) + 1
        _set_status(db, last_error=message[:400], fails=fails)
        log.warning("The copy off the VM failed: %s", message)
        audit.record(db, "OFFSITE_COPY_FAILED", f"The encrypted copy to SharePoint failed: {message}"[:500],
                     severity="alert" if alert and fails >= 2 else "warn", actor=actor,
                     details={"error": message[:400], "fails": fails},
                     teams={"title": "The copy of the IO Store off the VM failed",
                            "text": message[:400] + " (Settings, Backups, Copy off the VM)",
                            "org": cfg["org_name"], "link": cfg["base_url"]} if alert and fails == 2 else None)
        return {"ok": False, "message": message}
    finally:
        _lock.release()


def sync_installers(db: Database, cfg, g, site: str, folder: str) -> dict:
    """IO Store installer files, once each, to <folder>/installers/<sha256>-<name>."""
    with db.conn() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM store_files")]
    if not rows:
        return {"total": 0, "sent": 0}
    _ensure_folder(g, site, folder, "installers")
    have = {x.get("name") for x in _children(g, site, folder + "/installers")}
    sent = 0
    for r in rows:
        sha = str(r.get("sha256") or "")
        name = re.sub(r"[^A-Za-z0-9._ -]", "_", str(r.get("file_name") or ""))
        path = _store_path(cfg, r)
        if not sha or path is None or not path.exists():
            continue
        remote = f"{sha}-{name}"[:200]
        if remote in have:
            continue
        _upload(g, site, folder + "/installers", remote, path)
        sent += 1
    return {"total": len(rows), "sent": sent}


def _store_path(cfg, row: dict) -> Path | None:
    """Where the IO Store keeps an uploaded installer (store.file_path: the data folder's store/<sha256>)."""
    sha = str(row.get("sha256") or "")
    return Path(cfg.store_dir) / sha if re.match(r"^[0-9a-f]{64}$", sha) else None


def fetch_missing_installers(db: Database, cfg) -> dict:
    """After a recovery on a new VM: installer files that are not here are taken back from SharePoint."""
    s = get(db)
    if not s["on"]:
        return {"fetched": 0}
    with db.conn() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM store_files")]
    missing = [r for r in rows if _store_path(cfg, r) is not None and not _store_path(cfg, r).exists()]
    if not missing:
        return {"fetched": 0}
    g = _graph(db, cfg)
    site = _site_id(db, g, s["site_url"])
    remote = {x.get("name"): x for x in _children(g, site, s["folder"] + "/installers")}
    fetched = 0
    for r in missing:
        name = f"{r.get('sha256')}-" + re.sub(r"[^A-Za-z0-9._ -]", "_", str(r.get("file_name") or ""))
        name = name[:200]
        item = remote.get(name)
        path = _store_path(cfg, r)
        if not item or path is None:
            continue
        code, ans = _call(g, "GET", f"/v1.0/sites/{site}/drive/items/{item['id']}?$select=id,@microsoft.graph.downloadUrl")
        url = ans.get("@microsoft.graph.downloadUrl") if code == 200 else None
        if not url:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".part")
        with netsafe.urlopen(url, timeout=600, local_ok=getattr(g, "local", False)) as resp, open(tmp, "wb") as f:
            h = hashlib.sha256()
            while True:
                block = resp.read(1 << 20)
                if not block:
                    break
                h.update(block)
                f.write(block)
        if h.hexdigest() != r.get("sha256"):
            tmp.unlink(missing_ok=True)
            continue
        os.replace(tmp, path)
        fetched += 1
    if fetched:
        audit.record(db, "OFFSITE_INSTALLERS_FETCHED", f"{fetched} IO Store installer file(s) taken back from SharePoint",
                     details={"fetched": fetched})
    return {"fetched": fetched}


class NightlyCopy:
    """Called by the backup scheduler after the nightly backup (and once an hour after a failure)."""

    @staticmethod
    def after_backup(db: Database, cfg) -> None:
        if get(db)["on"] and public_key(db):
            copy_now(db, cfg)

    @staticmethod
    def retry_due(db: Database) -> bool:
        st = status(db)
        if not (get(db)["on"] and public_key(db)) or not st.get("last_error"):
            return False
        last = parse_utc(st.get("last_try_utc") or "")
        return last is None or parse_utc(now_utc()) - last > timedelta(hours=1)


# ---------------------------------------------------------------------- opening a copy (recovery)
def _safe_extract(tar: tarfile.TarFile, to: Path) -> list[str]:
    names = []
    for m in tar.getmembers():
        target = (to / m.name).resolve()
        if not str(target).startswith(str(to.resolve()) + os.sep) or not (m.isfile() or m.isdir()):
            raise OffsiteError(f"The copy holds an unexpected entry: {m.name}")
        if m.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        src = tar.extractfile(m)
        with open(target, "wb") as f:
            while True:
                block = src.read(1 << 20)
                if not block:
                    break
                f.write(block)
        os.chmod(target, 0o600)
        names.append(m.name)
    return names


def open_copy(path: Path, key_text: str, to: Path) -> dict:
    """Decrypt and unpack a copy into `to` (a new, empty folder). The certificate's sealed files are opened too
    (into to/tls). Returns the manifest with what was found."""
    key = read_key(key_text)
    to.mkdir(parents=True, exist_ok=True)
    if any(to.iterdir()):
        raise OffsiteError(f"{to} is not empty.")
    os.chmod(to, 0o700)
    tar_path = to / ".copy.tar"
    header = open_file(path, tar_path, key)
    with tarfile.open(tar_path) as tar:
        names = _safe_extract(tar, to)
    tar_path.unlink(missing_ok=True)
    manifest = json.loads((to / "manifest.json").read_text(encoding="utf-8")) if (to / "manifest.json").exists() else {}
    db_name = manifest.get("database") or ""
    dump = to / "backups" / db_name
    sha = to / "backups" / (db_name + ".sha256")
    if db_name and dump.exists() and sha.exists():
        want = sha.read_text(encoding="ascii").split()[0].lower()
        h = hashlib.sha256()
        with open(dump, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != want:
            raise OffsiteError(f"The database backup in the copy does not match its SHA-256: {db_name}")
    sealed = to / "recovery" / SEALED_NAME
    tls = []
    if sealed.exists():
        inner = to / ".tls.tar"
        open_file(sealed, inner, key)
        with tarfile.open(inner) as tar:
            tls = _safe_extract(tar, to / "tls")
        inner.unlink(missing_ok=True)
    return {**manifest, "header": header, "found": names, "tls": tls}


def seal_keys(data_dir: Path, tls_dir: Path, owner_uid: int | None = None, owner_gid: int | None = None) -> str:
    """(Run by root.) Seal the certificate's files with the recovery key's public half, for the nightly copy."""
    pub_file = Path(data_dir) / "recovery" / "recovery.pub"
    if not pub_file.exists():
        raise OffsiteError("No recovery key yet: make it in the panel (Settings, Backups, Copy off the VM).")
    pub = pub_file.read_text(encoding="ascii").strip()
    files = [p for p in sorted(Path(tls_dir).iterdir()) if p.is_file() and not p.name.endswith((".new", ".bak"))]
    if not files:
        raise OffsiteError(f"No certificate files in {tls_dir}.")
    out = Path(data_dir) / "recovery" / SEALED_NAME
    with tempfile.TemporaryDirectory(prefix="iostore-seal-", dir="/dev/shm" if Path("/dev/shm").is_dir() else None) as tmp:
        tar_path = Path(tmp) / "tls.tar"
        with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT) as tar:
            for p in files:
                tar.add(str(p), arcname=p.name, recursive=False)
        seal_file(tar_path, out, pub, {"what": "tls"})
    os.chmod(out, 0o600)
    if owner_uid is not None:
        os.chown(out, owner_uid, owner_gid if owner_gid is not None else -1)
    return f"{len(files)} certificate file(s) sealed into {out}"
