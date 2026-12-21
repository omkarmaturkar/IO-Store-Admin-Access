"""Do two app icons show the same picture? (store.better_icons)

An IO Store app whose icon came from before rc.30 does not say where it came from: often it is the app's own icon
(Check read it on a laptop, 256 x 256), sometimes the company's logo from the app's website (Microsoft's four squares
on SQL Server Management Studio). The laptops send every app's own icon at 64 x 64 (iconbank.py). When both show
the same picture, the bigger one stays (it is sharper in the IO Store app's large tiles); when they differ, the
app's own icon from the laptops replaces the other picture.

The pictures are compared roughly, on purpose: the panel fits a picture into a square with some space around it, so
each is cut to where it is not see-through, made 8 x 8, and the colours compared. Only PNG pictures (8 bits, not
interlaced: what the panel and the agents make) are read; anything else counts as different.
"""

from __future__ import annotations

import struct
import zlib

PNG_SIG = b"\x89PNG\r\n\x1a\n"
SIDE_MAX = 1024
GRID = 8
SAME_BELOW = 0.12            # mean colour difference (0 to 1) under which two icons count as the same picture
_cache: dict[str, list | None] = {}


def decode_png(data: bytes) -> tuple[int, int, bytes] | None:
    """A PNG picture as RGBA pixels (width, height, bytes), or None."""
    if not data or not data.startswith(PNG_SIG):
        return None
    pos, head, plte, trns, idat = 8, None, b"", b"", []
    try:
        while pos + 8 <= len(data):
            n = struct.unpack_from(">I", data, pos)[0]
            kind, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + n]
            pos += 12 + n
            if kind == b"IHDR":
                head = struct.unpack(">IIBBBBB", body[:13])
            elif kind == b"PLTE":
                plte = body
            elif kind == b"tRNS":
                trns = body
            elif kind == b"IDAT":
                idat.append(body)
            elif kind == b"IEND":
                break
    except struct.error:
        return None
    if not head:
        return None
    w, h, depth, ctype, _comp, _filt, inter = head
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype)
    if depth != 8 or inter != 0 or not bpp or not (0 < w <= SIDE_MAX and 0 < h <= SIDE_MAX):
        return None
    stride = w * bpp
    want = h * (stride + 1)
    try:
        raw = zlib.decompressobj().decompress(b"".join(idat), want + 1)
    except zlib.error:
        return None
    if len(raw) < want:
        return None
    out = bytearray(w * h * 4)
    prev = bytearray(stride)
    o = 0
    for y in range(h):
        f = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        if f == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif f == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif f == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif f == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        elif f != 0:
            return None
        prev = line
        for x in range(w):
            if ctype == 6:
                out[o:o + 4] = line[x * 4:x * 4 + 4]
            elif ctype == 2:
                out[o:o + 4] = bytes((line[x * 3], line[x * 3 + 1], line[x * 3 + 2], 255))
            elif ctype == 0:
                g = line[x]
                out[o:o + 4] = bytes((g, g, g, 255))
            elif ctype == 4:
                g = line[x * 2]
                out[o:o + 4] = bytes((g, g, g, line[x * 2 + 1]))
            else:
                i = line[x]
                if i * 3 + 2 >= len(plte):
                    return None
                out[o:o + 4] = bytes((plte[i * 3], plte[i * 3 + 1], plte[i * 3 + 2], trns[i] if i < len(trns) else 255))
            o += 4
    return w, h, bytes(out)


def signature(data: bytes) -> list | None:
    """The picture cut to where it is not see-through, as 8 x 8 colours (on a grey ground), or None."""
    got = decode_png(data)
    if not got:
        return None
    w, h, px = got
    xs, ys = [], []
    step = max(1, max(w, h) // 128)          # a big picture is looked at every few pixels (enough for 8 x 8)
    for y in range(0, h, step):
        row = y * w * 4
        for x in range(0, w, step):
            if px[row + x * 4 + 3] > 32:
                xs.append(x)
                ys.append(y)
    if not xs:
        return None
    x0, x1, y0, y1 = min(xs), max(xs) + 1, min(ys), max(ys) + 1
    cells = []
    for gy in range(GRID):
        for gx in range(GRID):
            ax, bx = x0 + (x1 - x0) * gx // GRID, x0 + (x1 - x0) * (gx + 1) // GRID
            ay, by = y0 + (y1 - y0) * gy // GRID, y0 + (y1 - y0) * (gy + 1) // GRID
            sums, n = [0.0, 0.0, 0.0], 0
            sx = max(1, (bx - ax) // 8)
            sy = max(1, (by - ay) // 8)
            for y in range(ay, max(by, ay + 1), sy):
                for x in range(ax, max(bx, ax + 1), sx):
                    i = (min(y, h - 1) * w + min(x, w - 1)) * 4
                    a = px[i + 3] / 255.0
                    for k in range(3):
                        sums[k] += px[i + k] * a + 128 * (1 - a)
                    n += 1
            cells.append(tuple(s / max(n, 1) / 255.0 for s in sums))
    return cells


def _sig(sha: str, data: bytes) -> list | None:
    if sha not in _cache:
        if len(_cache) > 500:
            _cache.clear()
        _cache[sha] = signature(data)
    return _cache[sha]


def same_picture(sha_a: str, data_a: bytes, sha_b: str, data_b: bytes) -> bool:
    """True when the two icons show the same picture (in another size or with space around it)."""
    if sha_a == sha_b:
        return True
    a, b = _sig(sha_a, data_a), _sig(sha_b, data_b)
    if not a or not b:
        return False
    diff = sum(abs(p - q) for ca, cb in zip(a, b) for p, q in zip(ca, cb)) / (len(a) * 3)
    return diff < SAME_BELOW
