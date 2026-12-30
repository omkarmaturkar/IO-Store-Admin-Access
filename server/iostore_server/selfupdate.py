"""IO Store updates itself from this server (rc.51), like the Microsoft Store updates itself.

Before, every IO Store version had to be packed for Intune and uploaded there by hand, and laptops waited for Intune.
Now Intune installs IO Store once; later versions come from here:

 1. The build PC makes the laptop package and an update file (IOStore-<version>-update.zip) and SIGNS it with the
    update key that only the build PC has (IOStore-<version>-update.sig: version, SHA-256, size, signature).
 2. An IT owner uploads both in the panel (Settings, IO Store updates). The server checks the signature with the key
    inside the package and refuses a package signed with another key than the last one.
 3. The heartbeat answer offers it to the laptops of the ring IT chose (test laptops first, then everyone), at most
    MAX_AT_ONCE at a time, never during admin time or on a metered connection.
 4. The agent checks the signature with the key of the IO Store ALREADY INSTALLED on the laptop (package.json
    "update_key"), downloads the file (its SHA-256 checked), and runs the package's install.ps1 as SYSTEM (a Windows
    task), the same install Intune runs. So a server that was broken into cannot give laptops anything the build PC
    did not sign, and never an older version.
 5. The laptop tells how it went (POST /api/agent/self-update); its next heartbeat with the new version ends it.

Signed text:  IOSTORE-UPDATE-1 \\n version \\n sha256 \\n size   (Ed25519, the signature in base64)
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import audit, store
from .db import Database, now_utc, parse_utc

KEY = "self_update"                 # the release: {version, sha256, size, signature, key, ring, utc, by, file_name}
KEY_TRUSTED = "self_update_key"     # the update key of the first release (a later one must be signed with it)
SIG_PREFIX = "IOSTORE-UPDATE-1"
RINGS = ("off", "testers", "everyone")
MAX_AT_ONCE = 25                    # laptops downloading or installing at the same time (the VM's network)
BUSY_MINUTES = 30                   # a laptop that said "downloading"/"installing" this recently counts as busy
RETRY_HOURS = 6                     # after a failed try, the same laptop is offered it again this much later
MAX_TRIES = 3                       # failed tries of one version on one laptop; then IT looks (the panel lists it)
NAME_RE = re.compile(r"^IOStore-(\d+\.\d+\.\d+(?:-rc\.\d+)?)-update\.zip$")
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
STATES = ("downloading", "installing", "failed")


class SelfUpdateError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def version_key(v: str):
    m = VERSION_RE.match(str(v or "").strip())
    if not m:
        return None
    a, b, c, rc = m.groups()
    return int(a), int(b), int(c), 1 if rc is None else 0, int(rc or 0)


def signed_text(version: str, sha256: str, size: int) -> bytes:
    return "\n".join([SIG_PREFIX, version, sha256.lower(), str(int(size))]).encode("utf-8")


def verify(public_b64: str, version: str, sha256: str, size: int, signature_b64: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True))
        key.verify(base64.b64decode(signature_b64, validate=True), signed_text(version, sha256, size))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def fingerprint(public_b64: str) -> str:
    try:
        raw = base64.b64decode(public_b64, validate=True)
    except (ValueError, TypeError):
        return ""
    h = hashlib.sha256(raw).hexdigest().upper()
    return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def get(db: Database) -> dict:
    try:
        data = json.loads(db.get_setting(KEY) or "{}")
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


# --------------------------------------------------------------------------- the upload (panel, IT owner)
class UpdateUpload(store.Upload):
    """The update file, received in pieces like an installer (kept with the installers, under its SHA-256)."""

    @staticmethod
    def check_name(file_name: str) -> str:
        name = (file_name or "").strip().replace("\\", "/").split("/")[-1]
        if not NAME_RE.match(name):
            raise store.StoreError("Choose the update file the build PC made: IOStore-<version>-update.zip "
                                   "(C:\\IOStore\\build-vm).")
        return name

    def write(self, chunk: bytes) -> None:
        if self.size == 0 and chunk and not chunk.startswith(b"PK\x03\x04"):
            raise store.StoreError("This is not the update file (a .zip).")
        self.size += len(chunk)
        if self.size > self.limit:
            raise store.StoreError(f"The file is larger than {self.cfg['max_upload_mb']} MB.", 413)
        self.hash.update(chunk)
        self._f.write(chunk)


def _package_facts(path) -> dict:
    """version and update_key from the package.json inside the update file (IOStore-<v>.zip inside it)."""
    try:
        with zipfile.ZipFile(path) as outer:
            names = outer.namelist()
            inner_name = next((n for n in names if re.match(r"^IOStore-[0-9.rc-]+\.zip$", n)), None)
            if not inner_name or "install.ps1" not in names:
                raise SelfUpdateError("The update file has no laptop package in it (install.ps1 and IOStore-<version>.zip).")
            with zipfile.ZipFile(io.BytesIO(outer.read(inner_name))) as inner:
                pkg = json.loads(inner.read("package.json").decode("utf-8-sig"))
    except SelfUpdateError:
        raise
    except (zipfile.BadZipFile, KeyError, ValueError, OSError) as exc:
        raise SelfUpdateError(f"The update file could not be read: {exc}"[:300])
    if not isinstance(pkg, dict):
        raise SelfUpdateError("The package's package.json is not readable.")
    return {"version": str(pkg.get("version") or ""), "update_key": str(pkg.get("update_key") or "")}


def release(db: Database, cfg, sha256: str, sig_text: str, actor: str, new_key: bool = False) -> dict:
    """Makes an uploaded update file the release (ring: test laptops first)."""
    sha = str(sha256 or "").lower()
    if not store.SHA_RE.match(sha):
        raise SelfUpdateError("Upload the update file first.")
    with db.conn() as c:
        f = c.execute("SELECT * FROM store_files WHERE sha256=?", (sha,)).fetchone()
    path = store.file_path(cfg, sha)
    if not f or not path.is_file():
        raise SelfUpdateError("Upload the update file first.", 404)
    try:
        sig = json.loads(sig_text or "")
    except ValueError:
        raise SelfUpdateError("Choose the .sig file the build PC made next to the update file.")
    if not isinstance(sig, dict):
        raise SelfUpdateError("Choose the .sig file the build PC made next to the update file.")
    version, signature = str(sig.get("version") or ""), str(sig.get("signature") or "")
    if version_key(version) is None:
        raise SelfUpdateError("The .sig file has no version.")
    if str(sig.get("sha256") or "").lower() != sha or int(sig.get("size") or -1) != int(f["size"]):
        raise SelfUpdateError("The .sig file belongs to another update file (its SHA-256 or size differs).")
    m = NAME_RE.match(f["file_name"] or "")
    if not m or m.group(1) != version:
        raise SelfUpdateError(f"The update file's name does not say version {version}.")
    facts = _package_facts(path)
    if facts["version"] != version:
        raise SelfUpdateError(f"The package inside is version {facts['version'] or '?'}, the .sig says {version}.")
    if not facts["update_key"]:
        raise SelfUpdateError("The package has no update key (it was built before rc.51).")
    if not verify(facts["update_key"], version, sha, int(f["size"]), signature):
        raise SelfUpdateError("The signature does not match: this update file was not signed by the build PC's update key.")
    trusted = db.get_setting(KEY_TRUSTED) or ""
    if trusted and trusted != facts["update_key"] and not new_key:
        raise SelfUpdateError("This update is signed with a NEW update key (" + fingerprint(facts["update_key"])
                              + "), not the one laptops trust (" + fingerprint(trusted) + "). Laptops would refuse "
                              "it: they get a package with a new key only from Intune. Release anyway only after "
                              "Intune gave every laptop that package.", 409)
    old = get(db)
    data = {"version": version, "sha256": sha, "size": int(f["size"]), "signature": signature,
            "key": facts["update_key"], "ring": "testers", "utc": now_utc(), "by": actor, "file_name": f["file_name"]}
    db.set_setting(KEY, json.dumps(data), actor)
    db.set_setting(KEY_TRUSTED, facts["update_key"], actor)
    audit.record(db, "IT_SELF_UPDATE_RELEASED",
                 f"IO Store {version} made the update for the laptops (test laptops first)"
                 + (f"; before: {old.get('version')}" if old.get("version") else ""), severity="warn", actor=actor,
                 details={"version": version, "sha256": sha, "size": int(f["size"]),
                          "key": fingerprint(facts["update_key"]), "new_key": bool(trusted and trusted != facts["update_key"])})
    _tell()
    return view(db)


def set_ring(db: Database, ring, actor: str) -> dict:
    if ring not in RINGS:
        raise SelfUpdateError("ring must be off, testers or everyone.")
    data = get(db)
    if not data.get("version"):
        raise SelfUpdateError("Upload an update first.", 404)
    if data.get("ring") == ring:
        return view(db)
    was = data.get("ring")
    data["ring"] = ring
    db.set_setting(KEY, json.dumps(data), actor)
    words = {"off": "paused (no laptop gets it now)", "testers": "given to the test laptops only",
             "everyone": "given to every laptop"}
    audit.record(db, "IT_SELF_UPDATE_RING", f"IO Store {data['version']} update {words[ring]}", severity="warn",
                 actor=actor, details={"version": data["version"], "ring": ring, "was": was})
    _tell()
    return view(db)


def _tell() -> None:
    try:
        from . import live
        live.LIVE.event_recorded()
    except Exception:  # noqa: BLE001 - the laptops see it at their next heartbeat anyway
        pass


# --------------------------------------------------------------------------- the laptops
def _state(dev: dict) -> dict:
    try:
        data = json.loads(dev.get("update_json") or "{}")
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _age_minutes(utc: str | None) -> float:
    when = parse_utc(utc or "")
    return 1e9 if not when else (parse_utc(now_utc()) - when).total_seconds() / 60


def _busy_count(c) -> int:
    n = 0
    for r in c.execute("SELECT update_json FROM devices WHERE status='active' AND update_json IS NOT NULL"):
        st = _state(dict(r))
        if st.get("state") in ("downloading", "installing") and _age_minutes(st.get("utc")) < BUSY_MINUTES:
            n += 1
    return n


def offer(db: Database, device_id: int) -> dict | None:
    """What the heartbeat answer offers this laptop: {version, sha256, size, signature} or None."""
    rel = get(db)
    if not rel.get("version") or rel.get("ring") not in ("testers", "everyone"):
        return None
    with db.conn() as c:
        row = c.execute("SELECT * FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if not row:
            return None
        dev = dict(row)
        have, want = version_key(dev.get("agent_version") or ""), version_key(rel["version"])
        if have is None or want is None or have >= want or have < (5, 0, 0, 0, 51):
            return None                                    # newer, the same, a test agent, or before rc.51
        if rel["ring"] == "testers" and not dev.get("store_tester"):
            return None
        st = _state(dev)
        if st.get("version") == rel["version"]:
            if st.get("state") in ("downloading", "installing") and _age_minutes(st.get("utc")) < BUSY_MINUTES:
                return dict(_public(rel), again=True)   # it is at it: the same offer (it ignores a second one)
            if st.get("state") == "failed" and (int(st.get("tries") or 0) >= MAX_TRIES
                                                or _age_minutes(st.get("utc")) < RETRY_HOURS * 60):
                return None
        if c.execute("SELECT 1 FROM admin_sessions WHERE device_id=? AND ended_utc IS NULL AND ends_utc > ?",
                     (device_id, now_utc())).fetchone():
            return None                                    # never during admin time
        from . import laptopprefs
        if laptopprefs.held(laptopprefs.read(dev.get("prefs_json"))) == "metered":
            return None
        if _busy_count(c) >= MAX_AT_ONCE:
            return None
    return _public(rel)


def _public(rel: dict) -> dict:
    return {"version": rel["version"], "sha256": rel["sha256"], "size": rel["size"], "signature": rel["signature"]}


def file_allowed(db: Database, device_id: int, sha256: str) -> bool:
    """A laptop may download the update file while it is offered to it (or it is at it)."""
    rel = get(db)
    return bool(rel.get("sha256") == sha256 and offer(db, device_id))


def report(db: Database, device: dict, data: dict, address: str) -> dict:
    """POST /api/agent/self-update: downloading, installing, or failed (with why)."""
    state = str(data.get("state") or "")
    version = str(data.get("version") or "")[:40]
    message = str(data.get("message") or "")[:500]
    if state not in STATES or version_key(version) is None:
        from .agentapi import AgentError
        raise AgentError(400, "state must be downloading, installing or failed, with the version.", "bad_request")
    now = now_utc()
    with db.tx() as c:
        row = c.execute("SELECT update_json, name, person_id, agent_version FROM devices WHERE id=?",
                        (device["id"],)).fetchone()
        st = _state(dict(row))
        tries = int(st.get("tries") or 0) if st.get("version") == version else 0
        if state == "failed":
            tries += 1
        new = {"version": version, "state": state, "utc": now, "message": message, "tries": tries,
               "from": row["agent_version"]}
        c.execute("UPDATE devices SET update_json=? WHERE id=?", (json.dumps(new), device["id"]))
    if state == "installing":
        audit.record(db, "SELF_UPDATE_STARTED", f"{row['name']} installs IO Store {version} (from {row['agent_version']})",
                     actor=f"agent ({address})", device_id=device["id"], person_id=row["person_id"],
                     details={"version": version, "from": row["agent_version"]})
    elif state == "failed":
        last = tries >= MAX_TRIES
        audit.record(db, "SELF_UPDATE_FAILED", f"{row['name']} could not update IO Store to {version}: {message}"
                     + (f" ({tries} tries: no more tries for this version)" if last else f" (it tries again in {RETRY_HOURS} hours)"),
                     severity="alert" if last else "warn", actor=f"agent ({address})", device_id=device["id"],
                     person_id=row["person_id"], details={"version": version, "tries": tries, "message": message})
    return {"ok": True}


def after_heartbeat(db: Database, device_id: int, old_version: str, new_version: str) -> None:
    """The laptop reports a newer version than before while an update to it was under way: it worked."""
    if not new_version or new_version == old_version:
        return
    with db.tx() as c:
        row = c.execute("SELECT update_json, name, person_id FROM devices WHERE id=?", (device_id,)).fetchone()
        st = _state(dict(row)) if row else {}
        if not row or st.get("version") != new_version:
            return
        c.execute("UPDATE devices SET update_json=? WHERE id=?",
                  (json.dumps({"version": new_version, "state": "done", "utc": now_utc(), "from": old_version}),
                   device_id))
    audit.record(db, "SELF_UPDATE_DONE", f"IO Store on {row['name']} updated itself to {new_version} (from {old_version})",
                 actor="agent", device_id=device_id, person_id=row["person_id"],
                 details={"version": new_version, "from": old_version})


def view(db: Database) -> dict:
    """The panel's card: the release, its ring, and how the laptops are doing."""
    rel = get(db)
    out = {"release": ({k: rel.get(k) for k in ("version", "sha256", "size", "ring", "utc", "by", "file_name")}
                       | {"key": fingerprint(rel.get("key") or "")}) if rel.get("version") else None,
           "trusted_key": fingerprint(db.get_setting(KEY_TRUSTED) or ""), "rings": list(RINGS),
           "max_at_once": MAX_AT_ONCE, "max_tries": MAX_TRIES}
    want = version_key(rel.get("version") or "")
    counts = {"done": 0, "waiting": 0, "busy": 0, "failed": 0, "too_old": 0}
    failed = []
    with db.conn() as c:
        for r in c.execute("SELECT id, name, agent_version, store_tester, update_json FROM devices WHERE status='active'"):
            d = dict(r)
            have = version_key(d["agent_version"] or "")
            if want is None or have is None:
                continue
            st = _state(d)
            if have >= want:
                counts["done"] += 1
            elif have < (5, 0, 0, 0, 51):
                counts["too_old"] += 1             # before rc.51: only Intune can bring it to a self-updating version
            elif st.get("version") == rel["version"] and st.get("state") == "failed":
                counts["failed"] += 1
                failed.append({"id": d["id"], "name": d["name"], "message": st.get("message"), "tries": st.get("tries"),
                               "utc": st.get("utc")})
            elif st.get("version") == rel["version"] and st.get("state") in ("downloading", "installing") \
                    and _age_minutes(st.get("utc")) < BUSY_MINUTES:
                counts["busy"] += 1
            else:
                counts["waiting"] += 1
    out["counts"] = counts
    out["failed"] = failed[:100]
    return out


def retry(db: Database, device_id: int, actor: str) -> dict:
    """IT asks a laptop whose tries failed to try again (at its next heartbeat)."""
    with db.tx() as c:
        row = c.execute("SELECT name, update_json FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
        if not row:
            raise SelfUpdateError("This laptop does not exist or was removed.", 404)
        c.execute("UPDATE devices SET update_json=NULL WHERE id=?", (device_id,))
    audit.record(db, "IT_SELF_UPDATE_RETRY", f"{row['name']} tries the IO Store update again", actor=actor,
                 device_id=device_id)
    return {"ok": True}
