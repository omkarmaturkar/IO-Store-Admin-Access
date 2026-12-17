"""The admin panel's React + TypeScript source (src/server/panel-src), for the self-tests that check what the panel
does. The panel the server sends is built from it (tools/build_panel.mjs) into web/assets/panel.js and signin.js."""

from __future__ import annotations

from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "panel-src"


def file(rel: str) -> str:
    """One source file, for example 'pages/Store.tsx' ('' when it is not there)."""
    p = SRC / rel
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def source() -> str:
    """Every .ts and .tsx file of the panel (not the type declarations), one after the other."""
    if not SRC.is_dir():
        return ""
    parts = []
    for p in sorted(SRC.rglob("*.ts*")):
        if p.suffix in (".ts", ".tsx") and "types" not in p.relative_to(SRC).parts[:1]:
            parts.append(f"// ==== {p.relative_to(SRC).as_posix()}\n" + p.read_text(encoding="utf-8"))
    return "\n".join(parts)


def ascii_only() -> bool:
    return all(all(ord(ch) < 128 for ch in p.read_text(encoding="utf-8")) for p in SRC.rglob("*") if p.is_file())
