"""Reading the laptop (Windows only). Every reader returns plain lists and dicts.

Readers never change anything on the laptop. Each one can fail on its own (for
example when a Windows component is missing); the agent then reports what it
could not read and keeps the last known values for change checks.

COM (WMI, Task Scheduler, Firewall) must be started in the thread that calls
these readers: use `with com():`.
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import ctypes
import json
import os
import re
import shutil
import subprocess
import threading
import time
import winreg
from datetime import datetime, timedelta, timezone

import pythoncom
import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32com.client
import win32net
import win32netcon
import win32security
import win32service
import win32ts

from . import firewallcheck
from .appmods import app_module

ISO = "%Y-%m-%dT%H:%M:%SZ"
CREATE_NO_WINDOW = 0x08000000
HKLM = winreg.HKEY_LOCAL_MACHINE
HKU = winreg.HKEY_USERS
VIEW64 = winreg.KEY_WOW64_64KEY
VIEW32 = winreg.KEY_WOW64_32KEY
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
USER_SID_RE = re.compile(r"^S-1-(5-21|12-1)-[0-9-]+$")
ADMINS_SID = "S-1-5-32-544"


@contextlib.contextmanager
def com():
    pythoncom.CoInitialize()
    try:
        yield
    finally:
        pythoncom.CoUninitialize()


def utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO)


# --------------------------------------------------------------------------- registry helpers
def reg_values(root, path: str, view: int = VIEW64) -> dict:
    """All values of one key ({} when the key is missing)."""
    out: dict = {}
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | view)
    except OSError:
        return out
    with key:
        i = 0
        while True:
            try:
                name, data, _type = winreg.EnumValue(key, i)
            except OSError:
                break
            out[name] = data
            i += 1
    return out


def reg_subkeys(root, path: str, view: int = VIEW64) -> list[str]:
    out: list[str] = []
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | view)
    except OSError:
        return out
    with key:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(key, i))
            except OSError:
                break
            i += 1
    return out


def loaded_user_sids() -> list[str]:
    """Users whose registry is loaded now (signed in, or still loading/unloading)."""
    return [s for s in reg_subkeys(HKU, "", 0) if USER_SID_RE.match(s)]


# --------------------------------------------------------------------------- WMI
def wmi_query(namespace: str, query: str) -> list[dict]:
    locator = win32com.client.Dispatch("WbemScripting.SWbemLocator")
    service = locator.ConnectServer(".", namespace)
    rows = []
    for obj in service.ExecQuery(query):
        row = {}
        for prop in obj.Properties_:
            row[prop.Name] = prop.Value
        rows.append(row)
    return rows


# --------------------------------------------------------------------------- the laptop itself
def windows_version() -> dict:
    v = reg_values(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    product = str(v.get("ProductName") or "Windows")
    release = str(v.get("DisplayVersion") or v.get("ReleaseId") or "")
    build = str(v.get("CurrentBuild") or v.get("CurrentBuildNumber") or "")
    ubr = v.get("UBR")
    if build.isdigit() and int(build) >= 22000:
        product = product.replace("Windows 10", "Windows 11")
    full_build = f"{build}.{ubr}" if ubr is not None else build
    short = product.replace("Windows ", "", 1)
    return {"product": product, "release": release, "build": full_build,
            "text": f"{product} {release} ({full_build})".replace("  ", " "),
            "short": f"{short} {release}".strip()}


def device_info() -> dict:
    name = os.environ.get("COMPUTERNAME") or win32api.GetComputerName()
    serial = manufacturer = model = ""
    try:
        bios = wmi_query("root\\cimv2", "SELECT SerialNumber FROM Win32_BIOS")
        serial = str((bios[0].get("SerialNumber") if bios else "") or "").strip()
    except Exception:
        pass
    try:
        cs = wmi_query("root\\cimv2", "SELECT Manufacturer, Model FROM Win32_ComputerSystem")
        if cs:
            manufacturer = str(cs[0].get("Manufacturer") or "").strip()
            model = str(cs[0].get("Model") or "").strip()
        if manufacturer.upper().startswith("LENOVO"):
            csp = wmi_query("root\\cimv2", "SELECT Version FROM Win32_ComputerSystemProduct")
            friendly = str((csp[0].get("Version") if csp else "") or "").strip()
            if friendly:
                model = friendly
    except Exception:
        pass
    maker = re.sub(r"\s+(Inc\.?|Corporation|Corp\.?)$", "", manufacturer, flags=re.I).strip()
    if maker.upper() == "LENOVO":
        maker = "Lenovo"
    full_model = model if (not maker or model.lower().startswith(maker.lower())) else f"{maker} {model}"
    return {"name": name.upper(), "serial": serial, "model": full_model.strip(),
            "os_version": windows_version()["text"]}


# --------------------------------------------------------------------------- who is signed in
def _sid_text(sid) -> str:
    return win32security.ConvertSidToStringSid(sid)


def account_sid(domain: str, user: str) -> str:
    try:
        sid, _dom, _type = win32security.LookupAccountName(None, f"{domain}\\{user}")
        return _sid_text(sid)
    except pywintypes.error:
        pass
    # signed-in users have a loaded registry hive with their name in it
    for sid in loaded_user_sids():
        env = reg_values(HKU, sid + r"\Volatile Environment", 0)
        if str(env.get("USERNAME", "")).lower() == user.lower():
            return sid
    return ""


def identity_for_sid(sid: str) -> dict:
    """Work or school email (UPN) and full name, from what Windows keeps about the account."""
    upns: list[str] = []
    names: list[str] = []

    def take(values: dict, *keys: str) -> None:
        for k in keys:
            val = str(values.get(k) or "").strip()
            if not val:
                continue
            if "@" in val:
                upns.append(val)
            elif k in ("DisplayName", "LastLoggedOnDisplayName", "UserName", "FriendlyName"):
                names.append(val)

    if not sid:
        return {"upn": "", "display_name": ""}
    base = r"SOFTWARE\Microsoft\IdentityStore"
    take(reg_values(HKLM, rf"{base}\Cache\{sid}\IdentityCache\{sid}"), "UserName", "DisplayName")
    for provider in reg_subkeys(HKLM, base + r"\LogonCache"):
        take(reg_values(HKLM, rf"{base}\LogonCache\{provider}\Sid2Name\{sid}"), "IdentityName", "DisplayName")
    for acct in reg_subkeys(HKU, rf"{sid}\Software\Microsoft\OneDrive\Accounts", 0):
        if acct.lower().startswith("business"):
            take(reg_values(HKU, rf"{sid}\Software\Microsoft\OneDrive\Accounts\{acct}", 0), "UserEmail")
    logon = reg_values(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI")
    if str(logon.get("LastLoggedOnUserSID", "")).upper() == sid.upper():
        take(logon, "LastLoggedOnDisplayName")
    return {"upn": upns[0].lower() if upns else "", "display_name": names[0] if names else ""}


def signed_in_user() -> dict | None:
    """The person using the laptop now (console first, then any active session). None when nobody is."""
    server = win32ts.WTS_CURRENT_SERVER_HANDLE
    console = win32ts.WTSGetActiveConsoleSessionId()
    sessions = win32ts.WTSEnumerateSessions(server, 1, 0)
    order = [console] + [s["SessionId"] for s in sessions
                         if s.get("State") == win32ts.WTSActive and s["SessionId"] != console]
    for session_id in order:
        if session_id in (0, 0xFFFFFFFF):
            continue
        try:
            user = win32ts.WTSQuerySessionInformation(server, session_id, win32ts.WTSUserName)
            domain = win32ts.WTSQuerySessionInformation(server, session_id, win32ts.WTSDomainName)
        except pywintypes.error:
            continue
        if not user:
            continue
        sid = account_sid(domain, user)
        ident = identity_for_sid(sid)
        return {"account": f"{domain}\\{user}", "sid": sid, "upn": ident["upn"],
                "display_name": ident["display_name"] or user, "session_id": session_id}
    return None


# --------------------------------------------------------------------------- the Windows device certificate
ENTRA_PROOF_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
    $data = [Convert]::FromBase64String($env:IOS_JOIN_DATA)
    $st = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
    $cs = @($st.Certificates | Where-Object { $_.Issuer -match 'CN=MS-Organization-Access' -and $_.HasPrivateKey -and
        $_.NotAfter -gt (Get-Date) } | Sort-Object NotBefore -Descending)
    $st.Close()
    if (-not $cs.Count) {
        ConvertTo-Json -Compress -InputObject @{ none = 'this laptop has no Windows device certificate (it is not joined to Microsoft Entra ID)' }
        exit 0
    }
    $errs = @()
    foreach ($c in $cs) {
        try {
            $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
            if (-not $k) { $errs += 'no RSA key'; continue }
            $sig = $k.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            ConvertTo-Json -Compress -InputObject @{ cert = [Convert]::ToBase64String($c.RawData); sig = [Convert]::ToBase64String($sig) }
            exit 0
        } catch { $errs += $_.Exception.Message }
    }
    ConvertTo-Json -Compress -InputObject @{ none = ('the Windows device certificate could not sign: ' + ($errs -join '; ')) }
} catch {
    ConvertTo-Json -Compress -InputObject @{ none = ('the Windows device certificate could not be read: ' + $_.Exception.Message) }
}
"""


def entra_proof(data: bytes) -> tuple[dict | None, str]:
    """Signs data with this laptop's Windows device certificate (Microsoft Entra ID, issued by MS-Organization-Access;
    its key stays in the laptop, often in the TPM). Needs SYSTEM or admin rights. (proof {cert, sig}, why not)."""
    env = dict(os.environ, IOS_JOIN_DATA=base64.b64encode(data).decode("ascii"))
    try:
        res = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                              "-Command", ENTRA_PROOF_SCRIPT], capture_output=True, timeout=60, env=env,
                             creationflags=CREATE_NO_WINDOW)
        text = (res.stdout or b"").decode("utf-8", "replace").strip().splitlines()
        out = json.loads(text[-1]) if text else {}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return None, f"the Windows device certificate could not be read ({type(exc).__name__})"
    if isinstance(out, dict) and out.get("cert") and out.get("sig"):
        return {"cert": str(out["cert"]), "sig": str(out["sig"])}, ""
    return None, str((out or {}).get("none") or "no answer from PowerShell")[:200]


# --------------------------------------------------------------------------- health
def defender_status() -> dict:
    rows = wmi_query("root\\Microsoft\\Windows\\Defender",
                     "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, "
                     "AntivirusSignatureAge FROM MSFT_MpComputerStatus")
    if not rows:
        raise RuntimeError("Defender status is empty")
    r = rows[0]
    av = bool(r.get("AntivirusEnabled"))
    rt = bool(r.get("RealTimeProtectionEnabled"))
    age = r.get("AntivirusSignatureAge")
    if isinstance(age, int):
        updated = "today" if age == 0 else "yesterday" if age == 1 else f"{age} days ago"
    else:
        updated = ""
    return {"on": av and rt, "antivirus": av, "realtime": rt,
            "tamper": None if r.get("IsTamperProtected") is None else bool(r.get("IsTamperProtected")),
            "service": bool(r.get("AMServiceEnabled")), "signature_age_days": age, "updated": updated}


def defender_exclusions() -> dict:
    rows = wmi_query("root\\Microsoft\\Windows\\Defender",
                     "SELECT ExclusionPath, ExclusionProcess, ExclusionExtension FROM MSFT_MpPreference")
    r = rows[0] if rows else {}
    out: dict = {"hidden": False}
    for prop, kind in (("ExclusionPath", "paths"), ("ExclusionProcess", "processes"),
                       ("ExclusionExtension", "extensions")):
        values = [str(x) for x in (r.get(prop) or ()) if x]
        if any(v.startswith("N/A") for v in values):
            out["hidden"] = True
            values = []
        out[kind] = sorted(values)
    return out


def bitlocker_status() -> dict:
    drive = os.environ.get("SystemDrive", "C:")
    rows = wmi_query("root\\CIMV2\\Security\\MicrosoftVolumeEncryption",
                     "SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume "
                     f"WHERE DriveLetter='{drive}'")
    if not rows:
        return {"on": False, "status": "not encrypted"}
    ps, cs = rows[0].get("ProtectionStatus"), rows[0].get("ConversionStatus")
    if ps == 1:
        return {"on": True, "status": "on"}
    if cs == 1:
        return {"on": True, "status": "suspended (protection comes back after a restart)"}
    if cs in (2, 4):
        return {"on": True, "status": "encrypting"}
    if cs in (3, 5):
        return {"on": False, "status": "decrypting"}
    return {"on": False, "status": "off"}


def _firewall_profile_on(policy, profile: int) -> bool:
    try:
        return bool(policy.FirewallEnabled(profile))
    except Exception:
        dispid = policy._oleobj_.GetIDsOfNames("FirewallEnabled")
        return bool(policy._oleobj_.Invoke(dispid, 0, pythoncom.DISPATCH_PROPERTYGET, True, profile))


# The firewall (rc.37): judged the way Windows Security shows it (firewallcheck.py says how and why).
FIREWALL_POLICY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"   # the laptop's own
FIREWALL_MDM = FIREWALL_POLICY + r"\Mdm"                                                        # set by Intune
FIREWALL_GPO = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"                                 # set by a group policy
FIREWALL_KEYS = {"domain": ("DomainProfile",), "private": ("StandardProfile", "PrivateProfile"),
                 "public": ("PublicProfile",)}
WSC_SECURITY_PROVIDER_FIREWALL = 0x1


def _firewall_values(base: str) -> dict:
    """EnableFirewall of each network type under one registry key (None where it is not set)."""
    out: dict = {}
    for p, keys in FIREWALL_KEYS.items():
        out[p] = None
        for k in keys:
            v = reg_values(HKLM, base + "\\" + k).get("EnableFirewall")
            if isinstance(v, int):
                out[p] = bool(v)
                break
    return out


def _firewall_local() -> dict:
    """The laptop's own Windows Firewall setting of each network type (as before rc.37); the registry when the
    firewall's COM object does not answer."""
    out: dict = {"domain": None, "private": None, "public": None}
    try:
        policy = win32com.client.Dispatch("HNetCfg.FwPolicy2")
    except Exception:  # noqa: BLE001 - the registry below still says it
        policy = None
    if policy is not None:
        for p, n in (("domain", 1), ("private", 2), ("public", 4)):
            try:
                out[p] = _firewall_profile_on(policy, n)
            except Exception:  # noqa: BLE001
                out[p] = None
    if any(v is None for v in out.values()):
        reg = _firewall_values(FIREWALL_POLICY)
        out = {p: (out[p] if out[p] is not None else reg[p]) for p in out}
    return out


def _security_center_firewall():
    """Windows Security's own answer for the firewall (0 good, 1 not watched, 2 poor, 3 snoozed), or None when it
    gives none (its service is not running: S_FALSE; or wscapi.dll is not there, as on Windows Server)."""
    try:
        fn = ctypes.WinDLL("wscapi").WscGetSecurityProviderHealth
        fn.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_int)]
        fn.restype = ctypes.c_long
        health = ctypes.c_int(-1)
        hr = fn(WSC_SECURITY_PROVIDER_FIREWALL, ctypes.byref(health))
    except (OSError, AttributeError):
        return None
    if hr != 0:
        return None
    return health.value if health.value in firewallcheck.WSC_TEXT else None


def _firewall_programs() -> list[dict]:
    """Firewall programs of other companies that Windows Security knows (Windows Firewall itself is not listed)."""
    try:
        rows = wmi_query("root\\SecurityCenter2", "SELECT displayName, productState FROM FirewallProduct")
    except Exception:  # noqa: BLE001 - not on every Windows; never a reason to fail the check
        return []
    return [{"name": str(r.get("displayName") or ""), "on": firewallcheck.product_on(r.get("productState"))}
            for r in rows]


def firewall_status() -> dict:
    return firewallcheck.judge(_firewall_local(), _firewall_values(FIREWALL_MDM), _firewall_values(FIREWALL_GPO),
                               _security_center_firewall(), _firewall_programs())


def disk_space() -> dict:
    drive = os.environ.get("SystemDrive", "C:") + "\\"
    usage = shutil.disk_usage(drive)
    return {"free_gb": round(usage.free / 1024 ** 3), "total_gb": round(usage.total / 1024 ** 3)}


RESTART_KEYS = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")


def restart_pending() -> bool:
    """Whether Windows itself waits for a restart (Windows Update or a Windows part it installed)."""
    for path in RESTART_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                return True
        except OSError:
            continue
    return False


def last_boot_utc() -> str:
    tick = ctypes.windll.kernel32.GetTickCount64
    tick.restype = ctypes.c_ulonglong
    up = timedelta(milliseconds=int(tick()))
    return utc_iso(datetime.now(timezone.utc) - up)


# Names of accounts (for the Administrators list) are kept: Windows asks the network for a name it does not know
# (for example an Entra ID group or role that is a member of Administrators), which can take a minute or more each
# time. The agent asked again every few seconds, so its main loop was busy for minutes (no heartbeat, no stop).
# Now a name is looked up once in the background, waited for at most a few seconds, and kept for hours.
NAME_KEEP_SECONDS = 6 * 3600       # a name Windows found
NAME_MISS_SECONDS = 6 * 3600       # a name Windows could not find (it is asked again after this)
NAME_WAIT_SECONDS = 3.0            # how long a caller waits for a name before it uses what is known now
_names: dict[str, tuple[float, str]] = {}
_asking: dict[str, concurrent.futures.Future] = {}
_names_lock = threading.Lock()


def _known_name(text: str) -> str:
    """A name without asking the network: what Windows keeps about the account (work email, full name)."""
    try:
        ident = identity_for_sid(text)
        return ident["upn"] or ident["display_name"] or text
    except Exception:  # noqa: BLE001
        return text


def _look_up(text: str) -> str:
    try:
        name, domain, _t = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(text))
        found, keep = (f"{domain}\\{name}" if domain else name), NAME_KEEP_SECONDS
    except pywintypes.error:
        found, keep = _known_name(text), NAME_MISS_SECONDS
    with _names_lock:
        _names[text] = (time.monotonic() + keep, found)
        _asking.pop(text, None)
    return found


def _ask_windows(text: str) -> concurrent.futures.Future:
    """Look the name up in a background thread of its own (a daemon: a lookup that hangs never holds up the stop
    of the agent)."""
    job: concurrent.futures.Future = concurrent.futures.Future()

    def run() -> None:
        try:
            job.set_result(_look_up(text))
        except BaseException as exc:  # noqa: BLE001
            with _names_lock:
                _asking.pop(text, None)
            job.set_exception(exc)
    threading.Thread(target=run, name="account-name", daemon=True).start()
    return job


def _sid_name(sid) -> str:
    text = sid if isinstance(sid, str) else _sid_text(sid)
    now = time.monotonic()
    with _names_lock:
        hit = _names.get(text)
        if hit and now < hit[0]:
            return hit[1]
        job = _asking.get(text)
        if job is None:
            job = _asking[text] = _ask_windows(text)
    try:
        return job.result(timeout=NAME_WAIT_SECONDS)
    except concurrent.futures.TimeoutError:
        return hit[1] if hit else _known_name(text)        # the answer comes into the list when Windows has it
    except Exception:  # noqa: BLE001
        return hit[1] if hit else text


def _admins_group() -> str:
    return win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(ADMINS_SID))[0]


def administrator_sids() -> set[str]:
    """Who is in Administrators, without their names (fast: no question to the network). For the quick check."""
    group = _admins_group()
    out: set[str] = set()
    resume = 0
    while True:
        data, _total, resume = win32net.NetLocalGroupGetMembers(None, group, 0, resume)
        out.update(_sid_text(m["sid"]) for m in data)
        if not resume:
            break
    return out


def administrators() -> list[dict]:
    group = _admins_group()
    members: list[dict] = []
    resume = 0
    while True:
        data, _total, resume = win32net.NetLocalGroupGetMembers(None, group, 0, resume)
        for m in data:
            members.append({"sid": _sid_text(m["sid"]), "name": _sid_name(m["sid"])})
        if not resume:
            break
    return members


def local_accounts() -> list[dict]:
    out: list[dict] = []
    resume = 0
    while True:
        data, _total, resume = win32net.NetUserEnum(None, 1, win32netcon.FILTER_NORMAL_ACCOUNT, resume)
        for u in data:
            out.append({"name": u["name"], "enabled": not (u["flags"] & win32netcon.UF_ACCOUNTDISABLE)})
        if not resume:
            break
    return out


# --------------------------------------------------------------------------- installed apps
def _install_date(text) -> str:
    t = str(text or "").strip()
    if re.fullmatch(r"\d{8}", t):
        return f"{t[0:4]}-{t[4:6]}-{t[6:8]}"
    return ""


def _uninstall_entries(root, path: str, view: int, scope: str, prefix: str) -> list[dict]:
    out = []
    for sub in reg_subkeys(root, path, view):
        v = reg_values(root, path + "\\" + sub, view)
        name = str(v.get("DisplayName") or "").strip()
        if not name:
            continue
        if v.get("SystemComponent") == 1 or v.get("ParentKeyName"):
            continue
        if str(v.get("ReleaseType") or "").lower() in ("update", "hotfix", "security update", "service pack"):
            continue
        out.append({"key": f"{prefix}:{sub}".lower()[:200], "name": name[:200],
                    "version": str(v.get("DisplayVersion") or "").strip()[:100],
                    "publisher": str(v.get("Publisher") or "").strip()[:200],
                    "install_date": _install_date(v.get("InstallDate")), "scope": scope})
    return out


def machine_apps() -> list[dict]:
    apps = _uninstall_entries(HKLM, UNINSTALL, VIEW64, "machine", "m64")
    apps += _uninstall_entries(HKLM, UNINSTALL, VIEW32, "machine", "m32")
    return apps


def uninstall_info(key: str) -> dict | None:
    """How Windows uninstalls one machine app (key from machine_apps, like m64:{guid}). None when it is gone.

    Only HKLM entries are used: a standard user cannot write there, so the commands are the installer's own."""
    prefix, _, sub = (key or "").partition(":")
    view = {"m64": VIEW64, "m32": VIEW32}.get(prefix)
    if view is None or not sub or "\\" in sub:
        return None
    v = reg_values(HKLM, UNINSTALL + "\\" + sub, view)
    if not v.get("DisplayName"):
        return None
    return {"key": key, "subkey": sub, "name": str(v.get("DisplayName") or "")[:200],
            "msi": v.get("WindowsInstaller") == 1,
            "uninstall": str(v.get("UninstallString") or "").strip()[:2000],
            "quiet": str(v.get("QuietUninstallString") or "").strip()[:2000]}


def user_apps(sid: str) -> list[dict]:
    return _uninstall_entries(HKU, sid + "\\" + UNINSTALL, 0, "user", "u:" + sid)


STORE_SCRIPT = (
    "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$p=Get-AppxPackage -AllUsers -PackageTypeFilter Main | Where-Object { $_.SignatureKind -eq 'Store' "
    "-and -not $_.IsFramework -and -not $_.NonRemovable };"
    "ConvertTo-Json -Compress -InputObject @($p | ForEach-Object { [pscustomobject]@{ n=$_.Name; "
    "f=$_.PackageFamilyName; v=[string]$_.Version; p=$_.Publisher; k=$_.PackageFullName; l=$_.InstallLocation } })"
)


def store_apps() -> list[dict]:
    """Microsoft Store apps for all users (needs SYSTEM or admin rights)."""
    res = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-Command", STORE_SCRIPT], capture_output=True, timeout=180,
                         creationflags=CREATE_NO_WINDOW)
    if res.returncode != 0:
        raise RuntimeError((res.stderr or b"").decode("utf-8", "replace").strip()[:300] or "PowerShell failed")
    text = (res.stdout or b"").decode("utf-8", "replace").strip()
    data = json.loads(text) if text else []
    if isinstance(data, dict):
        data = [data]
    out, seen = [], set()
    for a in data:
        fam = str(a.get("f") or "")
        if not fam or fam in seen:
            continue
        seen.add(fam)
        raw = str(a.get("n") or fam)
        name = raw.split(".", 1)[1] if "." in raw else raw
        pub = re.search(r"CN=([^,]+)", str(a.get("p") or ""))
        publisher = pub.group(1).strip() if pub else ""
        if re.fullmatch(r"[0-9A-F-]{30,}", publisher, re.I):
            publisher = ""
        shown = _package_text(str(a.get("k") or ""), str(a.get("l") or ""))
        if shown:                                   # the name Windows shows ("Windows App", not "Windows365")
            name, publisher = shown["name"], shown["publisher"] or publisher
        out.append({"key": f"store:{fam}".lower()[:200], "name": name[:200], "version": str(a.get("v") or "")[:100],
                    "publisher": publisher[:200], "install_date": "", "scope": "store"})
    return out


def _package_text(full: str, root: str) -> dict | None:
    """The name and publisher Windows shows for an app package (apppackages.py), or None."""
    if not full or not root:
        return None
    try:
        return app_module("apppackages").describe(full, root)
    except Exception:  # noqa: BLE001 - the package's own name is kept
        return None


def user_packages(sid: str) -> list[dict]:
    """A signed-in person's app packages (Microsoft Store-type apps, MSIX): keys u:<sid>:pkg:<family>."""
    return app_module("apppackages").person_packages(sid, own=False)


def provisioned_packages() -> list[dict]:
    """App packages installed for everyone (Windows adds them for each person at sign-in): keys pkg:<family>."""
    return app_module("apppackages").provisioned_packages()


# --------------------------------------------------------------------------- services, drivers, tasks
PER_USER_SERVICE = re.compile(r"_[0-9a-f]{4,8}$", re.I)


def services(drivers: bool = False) -> dict:
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
    try:
        kind = win32service.SERVICE_DRIVER if drivers else win32service.SERVICE_WIN32
        items = win32service.EnumServicesStatus(scm, kind, win32service.SERVICE_STATE_ALL)
    finally:
        win32service.CloseServiceHandle(scm)
    out = {}
    for name, display, status in items:
        stype = status[0]
        if stype & 0x40 or stype & 0x80 or (not drivers and PER_USER_SERVICE.search(name)):
            continue  # per-user copies of services come and go with every sign-in
        out[name] = display
    return out


def service_path(name: str) -> str:
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        h = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
        try:
            return str(win32service.QueryServiceConfig(h)[3] or "")[:500]
        finally:
            win32service.CloseServiceHandle(h)
    finally:
        win32service.CloseServiceHandle(scm)


def scheduled_tasks() -> list[str]:
    """Paths of scheduled tasks, without Windows' own (\\Microsoft\\Windows\\...)."""
    sched = win32com.client.Dispatch("Schedule.Service")
    sched.Connect()
    found: list[str] = []

    def walk(folder) -> None:
        try:
            for t in folder.GetTasks(1):
                found.append(str(t.Path))
        except Exception:
            pass
        try:
            subs = list(folder.GetFolders(0))
        except Exception:
            subs = []
        for f in subs:
            fp = str(f.Path).lower()
            if fp == "\\microsoft\\windows" or fp.startswith("\\microsoft\\windows\\"):
                continue
            walk(f)

    walk(sched.GetFolder("\\"))
    return sorted(p for p in found if not p.lower().startswith("\\microsoft\\windows\\"))


# Windows' own tasks that are not in \Microsoft\Windows\: (task folder, the only programs they may start, where).
# Their changes are kept in the log but hidden by default (the panel has a button to show them). A task is only
# counted as Windows' own when every program it starts is one of these files, in that Windows folder, and nobody
# without admin rights can change that file or folder; a task that only borrows the folder name is shown.
WINDOWS_TASKS = (
    ("\\softlanding\\", ("softlandingtask.exe", "softlanding.dll", "windows.ui.softlanding.dll"), "SystemApps",
     "Windows' own tips and suggestions (SoftLanding)"),
)


PACKAGED_COM = "SOFTWARE\\Classes\\PackagedCom"
PACKAGE_REPOSITORY = ("SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\"
                      "PackageRepository\\Packages")
TASK_SID_RE = re.compile(r"^\\[^\\]+\\(S-1-(?:5-21|12-1)(?:-\d+)+)\\", re.IGNORECASE)


def _package_root(full_name: str) -> str:
    """Where a Windows app package is installed (by its full name)."""
    path = str(reg_values(HKLM, PACKAGE_REPOSITORY + "\\" + full_name).get("Path") or "").strip()
    if path:
        return os.path.expandvars(path)
    parts = full_name.split("_")                     # Name_Version_Arch_ResourceId_PublisherId
    if len(parts) >= 5:                              # Windows' own apps: %SystemRoot%\SystemApps\Name_PublisherId
        return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SystemApps", parts[0] + "_" + parts[-1])
    return ""


def _packaged_com(classes_root, base: str, clsid: str) -> str:
    """The program of a COM class that a Windows app package registered (packaged COM), or "". base is the
    PackagedCom key (HKLM\\SOFTWARE\\Classes\\PackagedCom, or a person's HKU\\<sid>_Classes\\PackagedCom)."""
    for full_name in reg_subkeys(classes_root, f"{base}\\ClassIndex\\{clsid}"):
        cls = reg_values(classes_root, f"{base}\\Package\\{full_name}\\Class\\{clsid}")
        rel = str(cls.get("DllPath") or "").strip()
        server = cls.get("ServerId")
        if not rel and isinstance(server, int):
            rel = str(reg_values(classes_root, f"{base}\\Package\\{full_name}\\Server\\{server}")
                      .get("Executable") or "").strip()
        root = _package_root(full_name)
        if rel and root and not os.path.isabs(rel) and ".." not in rel.replace("/", "\\").split("\\"):
            return os.path.join(root, rel)[:500]
    return ""


def _com_dll(clsid: str, sid: str = "") -> str:
    """The program (DLL or .exe) a scheduled task's COM handler runs, found the way Windows finds it for the task's
    user: that person's own registrations first (HKU\\<sid>_Classes; "" when they could change it: an own CLSID
    there is a way to hide a program, so such a task is never Windows' own), then HKLM, then packaged COM."""
    if not re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", clsid or ""):
        return ""
    if sid:
        if reg_subkeys(HKU, f"{sid}_Classes\\CLSID\\{clsid}") or reg_values(HKU, f"{sid}_Classes\\CLSID\\{clsid}"):
            return ""
    for view in (VIEW64, VIEW32):
        for kind in ("InprocServer32", "LocalServer32"):
            v = reg_values(HKLM, f"SOFTWARE\\Classes\\CLSID\\{clsid}\\{kind}", view)
            if v.get(""):
                path = os.path.expandvars(str(v[""]).strip())
                if path.startswith('"'):
                    path = path[1:].split('"', 1)[0]
                elif kind == "LocalServer32":
                    path = path.split(" -", 1)[0].split(" /", 1)[0].strip()
                return path[:500]
    if sid:
        found = _packaged_com(HKU, f"{sid}_Classes\\PackagedCom", clsid)
        if found:
            return found
    return _packaged_com(HKLM, PACKAGED_COM, clsid)


def task_details(path: str) -> dict:
    """What a scheduled task starts: {"runs": text for people, "programs": [full paths], "windows_own": why or ""}."""
    sched = win32com.client.Dispatch("Schedule.Service")
    sched.Connect()
    folder_path, _, name = path.rpartition("\\")
    task = sched.GetFolder(folder_path or "\\").GetTask(name)
    parts, programs = [], []
    for action in task.Definition.Actions:
        if action.Type == 0:                    # run a program
            exe = str(action.Path or "").strip().strip('"')
            parts.append(f"{exe} {action.Arguments or ''}".strip())
            programs.append(os.path.expandvars(exe))
        elif action.Type == 5:                  # a COM handler (a DLL, or a program of a Windows app package)
            m = TASK_SID_RE.match(path or "")
            dll = _com_dll(str(action.ClassId or ""), m.group(1) if m else "")
            parts.append(f"COM handler {action.ClassId} ({dll or 'unknown DLL'})")
            programs.append(dll)
        else:                                   # old e-mail and message actions
            parts.append("another kind of action")
            programs.append("")
    return {"runs": " | ".join(parts)[:500], "programs": [x[:500] for x in programs][:10],
            "windows_own": windows_own_task(path, programs)}


def windows_own_task(path: str, programs: list[str]) -> str:
    """Why this task is Windows' own (see WINDOWS_TASKS), or "" when it is not (or it can't be told)."""
    try:
        return _windows_own_task(path, programs)
    except Exception:  # noqa: BLE001 - a check that fails must not stop the reading of the tasks: then it is shown
        return ""


def _windows_own_task(path: str, programs: list[str]) -> str:
    from .winact import writable_by_others
    windir = os.path.normcase(os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")))
    low = (path or "").lower()
    for folder, names, where, why in WINDOWS_TASKS:
        if not low.startswith(folder) or not programs:
            continue
        base = os.path.join(windir, os.path.normcase(where)) + os.sep
        for prog in programs:
            full = os.path.normcase(os.path.abspath(prog or "")) if prog else ""
            if (not full or not full.startswith(base) or os.path.basename(full) not in names
                    or not os.path.isfile(full) or writable_by_others(full)
                    or writable_by_others(os.path.dirname(full))):
                break
        else:
            return why
    return ""


# --------------------------------------------------------------------------- startup items and PATH
def _run_entries(root, path: str, view: int, label: str) -> dict:
    return {f"{label}\\{name}": str(value)[:500] for name, value in reg_values(root, path, view).items() if name}


def machine_startup() -> dict:
    items = _run_entries(HKLM, RUN, VIEW64, "HKLM\\Run")
    items.update(_run_entries(HKLM, RUN, VIEW32, "HKLM32\\Run"))
    common = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                          r"Microsoft\Windows\Start Menu\Programs\StartUp")
    items.update(_folder_entries(common, "Startup folder (all users)"))
    # each person's Startup folder (readable even when they are signed out)
    profiles = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    for sid in reg_subkeys(HKLM, profiles):
        if not USER_SID_RE.match(sid):
            continue
        home = os.path.expandvars(str(reg_values(HKLM, profiles + "\\" + sid).get("ProfileImagePath") or ""))
        if not home:
            continue
        folder = os.path.join(home, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
        items.update(_folder_entries(folder, f"Startup folder of {os.path.basename(home)}"))
    return items


def _folder_entries(folder: str, label: str) -> dict:
    out = {}
    try:
        for entry in os.scandir(folder):
            if entry.is_file() and entry.name.lower() != "desktop.ini":
                out[f"{label}\\{entry.name}"] = entry.path
    except OSError:
        pass
    return out


def machine_path() -> str:
    return str(reg_values(HKLM, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment").get("Path") or "")


def user_parts(sid: str) -> dict:
    """Run key and PATH of one signed-in user."""
    env = reg_values(HKU, sid + r"\Volatile Environment", 0)
    account = f"{env.get('USERDOMAIN', '')}\\{env.get('USERNAME', '')}".strip("\\") or sid
    return {"account": account,
            "run": _run_entries(HKU, sid + "\\" + RUN, 0, "HKCU\\Run"),
            "path": str(reg_values(HKU, sid + r"\Environment", 0).get("Path") or "")}
