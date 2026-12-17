"""Whether a program will ask Windows for admin rights when it starts, read from the program file itself.

A Windows program says what it needs in its manifest (a resource inside the .exe): requestedExecutionLevel
"asInvoker" runs with the rights of whoever starts it; "requireAdministrator" and "highestAvailable" make Windows
show its admin window. The IO Store never starts such a program for a person (no admin window from the IO Store):
mine.py checks an app's uninstaller before it runs it.

Plain Python (no Windows calls), so it can be checked anywhere: the PE file's resource table is read directly.
"""

from __future__ import annotations

import re
import struct

RT_MANIFEST = 24
READ_MAX = 64 * 1024 * 1024
LEVEL_RE = re.compile(rb"requestedExecutionLevel[^>]*?level\s*=\s*[\"']([A-Za-z]+)[\"']", re.IGNORECASE)


def _sections(data: bytes, pe: int) -> tuple[list[tuple[int, int, int, int]], int, int]:
    """[(virtual address, virtual size, raw offset, raw size)], resource directory RVA and size."""
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if dirs < opt:
        raise ValueError("not a PE program")
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, dirs + 2 * 8)
    table = opt + opt_size
    out = []
    for i in range(min(count, 96)):
        s = table + 40 * i
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, s + 8)
        out.append((vaddr, max(vsize, rsize), roff, rsize))
    return out, rsrc_rva, rsrc_size


def _offset(sections, rva: int) -> int:
    for vaddr, vsize, roff, rsize in sections:
        if vaddr <= rva < vaddr + vsize and rva - vaddr < rsize:
            return roff + (rva - vaddr)
    raise ValueError("address outside the file")


def _entries(data: bytes, base: int, at: int) -> list[tuple[int, int, bool]]:
    """A resource directory: [(id or name offset, target offset from base, is a directory)]."""
    named, ids = struct.unpack_from("<HH", data, base + at + 12)
    out = []
    for i in range(min(named + ids, 4096)):
        name, target = struct.unpack_from("<II", data, base + at + 16 + 8 * i)
        out.append((name, target & 0x7FFFFFFF, bool(target & 0x80000000)))
    return out


def manifest(data: bytes) -> bytes:
    """The manifest inside a program file's bytes (b'' when it has none, or when the file is not a program)."""
    try:
        if data[:2] != b"MZ":
            return b""
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return b""
        sections, rva, size = _sections(data, pe)
        if not rva or not size:
            return b""
        base = _offset(sections, rva)
        for type_id, sub, is_dir in _entries(data, base, 0):
            if type_id != RT_MANIFEST or not is_dir:
                continue
            for _name, sub2, is_dir2 in _entries(data, base, sub):
                target = sub2
                if is_dir2:                         # the language level
                    langs = _entries(data, base, sub2)
                    if not langs:
                        continue
                    target = langs[0][1]
                d_rva, d_size = struct.unpack_from("<II", data, base + target)
                start = _offset(sections, d_rva)
                return bytes(data[start:start + min(d_size, 1024 * 1024)])
        return b""
    except (struct.error, ValueError, IndexError):
        return b""


def level(data: bytes) -> str:
    """The requestedExecutionLevel of a program file's bytes: asInvoker, highestAvailable, requireAdministrator,
    or '' when it does not say (Windows then runs it with the rights of whoever starts it)."""
    m = LEVEL_RE.search(manifest(data))
    return m.group(1).decode("ascii", "replace") if m else ""


def asks_admin(path: str) -> bool:
    """Whether Windows shows its admin window when this program starts (its manifest asks for admin rights)."""
    try:
        with open(path, "rb") as f:
            data = f.read(READ_MAX)
    except OSError:
        return False
    return level(data).lower() in ("requireadministrator", "highestavailable")
