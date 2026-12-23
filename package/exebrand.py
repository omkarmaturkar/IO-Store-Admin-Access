r"""IO Store's own program names (rc.39): Task Manager shows "IO Store" and "IO Store Agent", not "Python".

Task Manager names a program by the description in its version information, and shows the program's icon. The
package's Python is python.org's, so the IO Store app (pythonw.exe) and the agent (python.exe) were both "Python".
The package builder therefore makes two copies with IO Store's own name, version and icon:

    python\IOStore.exe        a copy of pythonw.exe: the IO Store app (the window and the small icon next to the clock)
    python\IOStoreAgent.exe   a copy of python.exe: the "IO Store Agent" service

They are the same Python (they read the same python3XX._pth next to the Python DLL), only their resources differ:
the manifest of the original (kept as it is), IO Store's version information and IO Store's icon. python.org's
signature can't stay on a changed copy, so it is taken off first (a program without a signature, like any
program built in-house; a code-signing certificate signs them later). python.exe and pythonw.exe stay in the
package next to them, unchanged.

Windows only (the Win32 resource functions, through ctypes). make() is called by build_package.py on the build PC.
The pure parts (version information, icon groups, the PE header) also run elsewhere, for the self-tests.
"""

from __future__ import annotations

import shutil
import struct
from pathlib import Path

RT_ICON, RT_GROUP_ICON, RT_VERSION, RT_MANIFEST = 3, 14, 16, 24
LANG_EN_US = 0x0409
CODEPAGE_UNICODE = 0x04B0
LOAD_LIBRARY_AS_DATAFILE = 0x00000002
LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x00000020


# --------------------------------------------------------------------------------------------- version information
def _sz(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\0\0"


def _pad4(b: bytes) -> bytes:
    return b + b"\0" * (-len(b) % 4)


def _node(key: str, value: bytes, value_len: int, wtype: int, children: list[bytes]) -> bytes:
    """One block of version information: wLength, wValueLength, wType, the key, the value, the children (each on a
    4-byte boundary). wLength counts everything but the padding after the block (as Windows writes it)."""
    b = _pad4(struct.pack("<HHH", 0, value_len, wtype) + _sz(key))
    b += value
    for child in children:
        b = _pad4(b) + child
    return struct.pack("<H", len(b)) + b[2:]


def _version_words(version: str) -> tuple[int, int, int, int]:
    """"5.0.0-rc.39" -> 5, 0, 0, 39 (the numbers Windows shows in the file's Details)."""
    import re
    nums = [int(x) for x in re.findall(r"\d+", version)][:4]
    nums += [0] * (4 - len(nums))
    return tuple(min(n, 0xFFFF) for n in nums)  # type: ignore[return-value]


def version_info(description: str, version: str, product: str = "IO Store", company: str = "Info Origin",
                 file_name: str = "", copyright_text: str = "") -> bytes:
    """VS_VERSIONINFO (the RT_VERSION resource): FileDescription is what Task Manager shows."""
    a, b, c, d = _version_words(version)
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, (a << 16) | b, (c << 16) | d, (a << 16) | b, (c << 16) | d,
                        0x3F, 0, 0x00040004, 1, 0, 0, 0)
    strings = [("CompanyName", company), ("FileDescription", description), ("FileVersion", version),
               ("InternalName", Path(file_name).stem or description), ("LegalCopyright", copyright_text or company),
               ("OriginalFilename", file_name or description), ("ProductName", product), ("ProductVersion", version)]
    kids = [_node(k, _sz(v), len(v) + 1, 1, []) for k, v in strings if v]
    table = _node(f"{LANG_EN_US:04X}{CODEPAGE_UNICODE:04X}", b"", 0, 1, kids)
    sfi = _node("StringFileInfo", b"", 0, 1, [table])
    var = _node("Translation", struct.pack("<HH", LANG_EN_US, CODEPAGE_UNICODE), 4, 0, [])
    vfi = _node("VarFileInfo", b"", 0, 1, [var])
    return _node("VS_VERSION_INFO", fixed, len(fixed), 0, [sfi, vfi])


def read_version_strings(data: bytes) -> dict:
    """The strings of a VS_VERSIONINFO (for the self-tests: walks the blocks the way Windows reads them)."""
    out: dict = {}

    def walk(off: int, end: int, depth: int) -> None:
        while off + 6 <= end:
            length, vlen, wtype = struct.unpack_from("<HHH", data, off)
            if length < 6 or off + length > end:
                raise ValueError(f"a block at {off} has a wrong length ({length})")
            k = off + 6
            z = k
            while data[z:z + 2] != b"\0\0":
                z += 2
            key = data[k:z].decode("utf-16-le")
            val = z + 2 + (-(z + 2) % 4)
            if depth == 3:                               # a String: its value is text
                out[key] = data[val:val + max(0, vlen - 1) * 2].decode("utf-16-le")
            elif key == "VS_VERSION_INFO":
                out["_fixed"] = struct.unpack_from("<13I", data, val)
                walk(val + vlen + (-(val + vlen) % 4), off + length, 1)
            elif key == "Translation":
                out["_translation"] = struct.unpack_from("<HH", data, val)
            else:
                walk(val, off + length, depth + 1)
            off += length + (-length % 4)

    walk(0, len(data), 0)
    return out


# --------------------------------------------------------------------------------------------- icons
def icon_resources(ico: bytes, first_id: int = 1) -> tuple[list[tuple[int, bytes]], bytes]:
    """An .ico file -> its pictures as RT_ICON resources (id, data) and the RT_GROUP_ICON that lists them."""
    reserved, kind, count = struct.unpack_from("<HHH", ico, 0)
    if reserved != 0 or kind != 1 or not 0 < count <= 64:
        raise ValueError("not an .ico file")
    icons, group = [], struct.pack("<HHH", 0, 1, count)
    for i in range(count):
        w, h, colors, res, planes, bits, size, offset = struct.unpack_from("<BBBBHHII", ico, 6 + 16 * i)
        if offset + size > len(ico) or size == 0:
            raise ValueError("a picture of the .ico file is cut short")
        icons.append((first_id + i, ico[offset:offset + size]))
        group += struct.pack("<BBBBHHIH", w, h, colors, res, planes, bits, size, first_id + i)
    return icons, group


# --------------------------------------------------------------------------------------------- the signature
def security_directory(head: bytes) -> tuple[int, int, int]:
    """Where a program's signature is: (offset of the directory entry, file offset of the signature, its size)."""
    if head[:2] != b"MZ":
        raise ValueError("not a Windows program")
    pe = struct.unpack_from("<I", head, 0x3C)[0]
    if head[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a Windows program (no PE header)")
    opt = pe + 24
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError("unknown program format")
    dirs = opt + (96 if magic == 0x10B else 112)
    count = struct.unpack_from("<I", head, dirs - 4)[0]
    if count < 5:
        return dirs + 4 * 8, 0, 0
    at = dirs + 4 * 8
    off, size = struct.unpack_from("<II", head, at)
    return at, off, size


def strip_signature(path: Path) -> bool:
    """Take a program's signature off (it would no longer match once its resources change). True if it had one."""
    data = bytearray(path.read_bytes())
    at, off, size = security_directory(bytes(data[:4096]))
    if not off or not size:
        return False
    if off + size >= len(data) - 8:                  # the signature is at the end (as Windows always puts it)
        del data[off:]
    data[at:at + 8] = b"\0" * 8
    path.write_bytes(bytes(data))
    return True


# --------------------------------------------------------------------------------------------- Windows: write them
def _win():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    k.LoadLibraryExW.restype = wintypes.HMODULE
    k.FreeLibrary.argtypes = [wintypes.HMODULE]
    k.FindResourceExW.argtypes = [wintypes.HMODULE, wintypes.LPVOID, wintypes.LPVOID, wintypes.WORD]
    k.FindResourceExW.restype = wintypes.HANDLE
    k.SizeofResource.argtypes = [wintypes.HMODULE, wintypes.HANDLE]
    k.SizeofResource.restype = wintypes.DWORD
    k.LoadResource.argtypes = [wintypes.HMODULE, wintypes.HANDLE]
    k.LoadResource.restype = wintypes.HANDLE
    k.LockResource.argtypes = [wintypes.HANDLE]
    k.LockResource.restype = wintypes.LPVOID
    k.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    k.BeginUpdateResourceW.restype = wintypes.HANDLE
    k.UpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPVOID, wintypes.WORD, wintypes.LPVOID,
                                  wintypes.DWORD]
    k.UpdateResourceW.restype = wintypes.BOOL
    k.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    k.EndUpdateResourceW.restype = wintypes.BOOL
    return ctypes, wintypes, k


def _manifests(path: Path) -> list[tuple[int, int, bytes]]:
    """The program's manifests (RT_MANIFEST): (id, language, data). Python's is id 1."""
    ctypes, wintypes, k = _win()
    h = k.LoadLibraryExW(str(path), None, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)
    if not h:
        raise OSError(f"{path.name} could not be read (error {ctypes.get_last_error()})")
    langs: list[int] = []
    proc_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMODULE, wintypes.LPVOID, wintypes.LPVOID, wintypes.WORD,
                                wintypes.LPVOID)

    def each(_h, _t, _n, lang, _p):
        langs.append(int(lang))
        return True
    k.EnumResourceLanguagesW.argtypes = [wintypes.HMODULE, wintypes.LPVOID, wintypes.LPVOID, proc_t, wintypes.LPVOID]
    k.EnumResourceLanguagesW.restype = wintypes.BOOL
    out = []
    try:
        for mid in (1, 2, 3):
            langs.clear()
            k.EnumResourceLanguagesW(h, RT_MANIFEST, mid, proc_t(each), None)
            for lang in langs:
                r = k.FindResourceExW(h, RT_MANIFEST, mid, lang)
                if not r:
                    continue
                size = k.SizeofResource(h, r)
                ptr = k.LockResource(k.LoadResource(h, r))
                if ptr and size:
                    out.append((mid, lang, ctypes.string_at(ptr, size)))
    finally:
        k.FreeLibrary(h)
    return out


def _write(path: Path, resources: list[tuple[int, int, int, bytes]]) -> None:
    """Replace every resource of the program with these: (type, id, language, data)."""
    ctypes, _wintypes, k = _win()
    h = k.BeginUpdateResourceW(str(path), True)
    if not h:
        raise OSError(f"{path.name} could not be opened to change it (error {ctypes.get_last_error()})")
    ok = False
    try:
        for rtype, rid, lang, data in resources:
            buf = ctypes.create_string_buffer(data, len(data))
            if not k.UpdateResourceW(h, rtype, rid, lang, buf, len(data)):
                raise OSError(f"{path.name}: a resource could not be written (error {ctypes.get_last_error()})")
        ok = True
    finally:
        if not k.EndUpdateResourceW(h, not ok) and ok:
            raise OSError(f"{path.name} could not be saved (error {ctypes.get_last_error()})")


def file_description(path: Path) -> str:
    """What Task Manager shows for the program (its version information, read by Windows)."""
    import ctypes
    from ctypes import wintypes
    v = ctypes.WinDLL("version")
    v.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, wintypes.LPDWORD]
    v.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
    v.VerQueryValueW.argtypes = [wintypes.LPCVOID, wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPVOID),
                                 ctypes.POINTER(wintypes.UINT)]
    size = v.GetFileVersionInfoSizeW(str(path), None)
    if not size:
        return ""
    buf = ctypes.create_string_buffer(size)
    if not v.GetFileVersionInfoW(str(path), 0, size, buf):
        return ""
    ptr, n = wintypes.LPVOID(), wintypes.UINT()
    key = f"\\StringFileInfo\\{LANG_EN_US:04X}{CODEPAGE_UNICODE:04X}\\FileDescription"
    if not v.VerQueryValueW(buf, key, ctypes.byref(ptr), ctypes.byref(n)) or not ptr.value:
        return ""
    return ctypes.wstring_at(ptr.value, max(0, n.value - 1))


def make(src: Path, dest: Path, description: str, version: str, ico: Path) -> str:
    """dest: a copy of src with IO Store's name, version and icon (and src's manifest). Returns the description
    Windows reads back from it."""
    shutil.copy2(src, dest)
    strip_signature(dest)
    manifests = _manifests(dest)
    if not manifests:
        raise OSError(f"{src.name} has no manifest to keep")
    icons, group = icon_resources(ico.read_bytes())
    res = [(RT_MANIFEST, mid, lang, data) for mid, lang, data in manifests]
    res += [(RT_ICON, iid, LANG_EN_US, data) for iid, data in icons]
    res.append((RT_GROUP_ICON, 1, LANG_EN_US, group))
    res.append((RT_VERSION, 1, LANG_EN_US, version_info(description, version, file_name=dest.name)))
    _write(dest, res)
    return file_description(dest)
