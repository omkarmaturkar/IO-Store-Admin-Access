"""PostgreSQL for the IO Store server (since 5.0.0-rc.25, Step 8).

The server's queries are written once, in the SQL SQLite and PostgreSQL share. The few places where SQLite's
words differ are turned into PostgreSQL's here, once per query (and kept):
    ?  placeholders                -> %s (and a literal % -> %%)
    INSERT OR IGNORE INTO ...      -> INSERT INTO ... ON CONFLICT DO NOTHING
    json_extract(x, '$.a.b')       -> (x::jsonb #>> '{a,b}')        (text; NULL when missing, like SQLite)
    json_type(x, '$.a')            -> jsonb_typeof(x::jsonb #> '{a}')
    LIKE                           -> ILIKE ... ESCAPE ''           (SQLite's LIKE ignores capital letters and
                                                                      has no escape character unless one is named)
    x COLLATE NOCASE               -> lower(x)                      (in ORDER BY)
    MIN(a, b) / MAX(a, b)          -> LEAST(a, b) / GREATEST(a, b)  (the two-value forms, not the aggregates)
    x IS ? / x IS NOT ?            -> IS NOT DISTINCT FROM / IS DISTINCT FROM  (SQLite's IS compares NULL too)
    SUM(a = b) (a condition)       -> SUM(CASE WHEN a = b THEN 1 ELSE 0 END)  (SQLite counts true as 1)
    ORDER BY x [ASC] / x DESC      -> x NULLS FIRST / x DESC NULLS LAST  (SQLite's order of empty values: a laptop
                                      that never reported stays at the end of "last report, newest first")
    INSERT INTO <table with a number given out by the database> -> ... RETURNING id, so cursor.lastrowid works

Values go to PostgreSQL as text of an unknown type (numbers and True/False too), so PostgreSQL reads each one as
the column it is compared with or stored in, as SQLite does. NUMERIC results (SUM, AVG) come back as int or float.
Rows can be read by position or by name (any capital letters), as sqlite3.Row.

A write transaction (Database.tx) holds one lock for the whole database, as SQLite's BEGIN IMMEDIATE does: writes
happen one after the other, so the activity log's chain and every "check, then write" stay as they were.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import logging
import os
import re
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

log = logging.getLogger("iostore.pg")

try:                                                       # the server needs it only for PostgreSQL
    import psycopg
    from psycopg import pq
    from psycopg.adapt import Dumper, Loader
except ImportError:                                        # pragma: no cover - SQLite only
    psycopg = None
    pq = None
    Dumper = Loader = object

WRITE_LOCK_KEY = 5_000_000_825          # pg_advisory_xact_lock: the server's one write lock (any number, fixed)
POOL_MAX = 16                           # connections kept open
CHECK_IDLE_SECONDS = 2                  # a connection unused this long is checked before it is used again (a
                                        # restart of PostgreSQL, a security update, closes them: never a failed page)
SESSION_SETTINGS = (
    "SET lock_timeout = '15s'",                         # as SQLite's busy_timeout: wait 15 s, then fail
    "SET idle_in_transaction_session_timeout = '120s'",
    "SET statement_timeout = '300s'",
    "SET TIME ZONE 'UTC'",
)


class PgError(Exception):
    pass


def available() -> bool:
    return psycopg is not None


# --------------------------------------------------------------------------- where the database is
class PgTarget:
    """A PostgreSQL database: its address (postgresql://user@host:port/name, no password) and the password (from
    secrets.json, or none: on the VM the server signs in with its Linux account through the local socket)."""

    def __init__(self, url: str, password: str = ""):
        url = str(url or "").strip()
        parts = urlsplit(url)
        if parts.scheme not in ("postgresql", "postgres") or not parts.path.strip("/"):
            raise PgError("The database address must look like postgresql://user@host:5432/name")
        if parts.password:
            raise PgError("Put the database password in secrets.json (db_password), not in the address")
        self.url = url
        self.password = password or ""
        self.dbname = parts.path.strip("/")

    @property
    def label(self) -> str:
        return self.url

    def conninfo(self, dbname: str | None = None) -> str:
        url = self.url
        if dbname:
            p = urlsplit(url)
            url = urlunsplit((p.scheme, p.netloc, "/" + dbname, p.query, p.fragment))
        return url

    def connect(self, dbname: str | None = None, autocommit: bool = True):
        if psycopg is None:
            raise PgError("The PostgreSQL driver (psycopg) is not installed in this Python")
        kw = {"autocommit": autocommit, "connect_timeout": 10, "application_name": "iostore"}
        if self.password:
            kw["password"] = self.password
        conn = psycopg.connect(self.conninfo(dbname), **kw)
        _adapt(conn)
        for s in SESSION_SETTINGS:
            conn.execute(s)
        return conn


# --------------------------------------------------------------------------- values in and out
if psycopg is not None:
    class _UnknownInt(Dumper):
        oid = 0                                    # unknown: PostgreSQL reads it as the column's type

        def dump(self, obj):
            return str(int(obj)).encode()

    class _UnknownBool(Dumper):
        oid = 0

        def dump(self, obj):
            return b"1" if obj else b"0"           # SQLite keeps True and False as 1 and 0

    class _UnknownFloat(Dumper):
        oid = 0

        def dump(self, obj):
            return repr(float(obj)).encode()

    class _NumericLoader(Loader):
        def load(self, data):
            s = bytes(data).decode()
            if any(ch in s for ch in ".eEnN"):
                return float(s)
            return int(s)


def _adapt(conn) -> None:
    a = conn.adapters
    a.register_dumper(int, _UnknownInt)
    a.register_dumper(bool, _UnknownBool)
    a.register_dumper(float, _UnknownFloat)
    a.register_loader("numeric", _NumericLoader)


class Row:
    """A row as sqlite3.Row: by position, by name (any capital letters), keys(), dict(row), unpacking."""
    __slots__ = ("_v", "_names", "_index")

    def __init__(self, values: tuple, names: list[str], index: dict):
        self._v = values
        self._names = names
        self._index = index

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._v[key]
        try:
            return self._v[self._index[key.lower()]]
        except KeyError:
            raise IndexError(f"No item with that key: {key}") from None

    def keys(self) -> list[str]:
        return list(self._names)

    def __iter__(self):
        return iter(self._v)

    def __len__(self) -> int:
        return len(self._v)

    def __eq__(self, other):
        if isinstance(other, Row):
            return self._v == other._v and self._names == other._names
        return NotImplemented

    def __hash__(self):
        return hash(self._v)

    def __repr__(self) -> str:
        return f"Row({dict(zip(self._names, self._v))!r})"


def _row_factory(cursor):
    desc = cursor.description or []
    names = [d.name for d in desc]
    index: dict = {}
    for i, n in enumerate(names):
        index.setdefault(n.lower(), i)

    def make(values):
        return Row(tuple(values), names, index)
    return make


# --------------------------------------------------------------------------- SQLite's words -> PostgreSQL's
IDENTITY_TABLES: dict[str, str] = {}      # filled from pgschema (table -> column the database numbers)

_QUOTED = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"")
_JSON_EXTRACT = re.compile(r"json_extract\(\s*([A-Za-z_][\w.]*)\s*,\s*'\$\.([A-Za-z0-9_.]+)'\s*\)", re.IGNORECASE)
_JSON_TYPE = re.compile(r"json_type\(\s*([A-Za-z_][\w.]*)\s*,\s*'\$\.([A-Za-z0-9_.]+)'\s*\)", re.IGNORECASE)
_LIKE = re.compile(r"\bLIKE\s+(\?|'(?:[^']|'')*')(\s+ESCAPE\s+'(?:[^']|'')*')?", re.IGNORECASE)
_NOCASE = re.compile(r"([A-Za-z_][\w.]*)\s+COLLATE\s+NOCASE", re.IGNORECASE)
_MINMAX2 = re.compile(r"\b(MIN|MAX)\(\s*([^(),]+?)\s*,\s*([^(),]+?)\s*\)", re.IGNORECASE)
_OR_IGNORE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)
_INSERT_INTO = re.compile(r"^\s*INSERT\s+INTO\s+\"?([A-Za-z_]\w*)\"?", re.IGNORECASE)


def _path(p: str) -> str:
    return "{" + ",".join(p.split(".")) + "}"


def _outside_quotes(sql: str, fn) -> str:
    """Apply fn to the parts of sql that are not inside quotes."""
    out, pos = [], 0
    for m in _QUOTED.finditer(sql):
        out.append(fn(sql[pos:m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(fn(sql[pos:]))
    return "".join(out)


_SUM_COND = re.compile(r"\bSUM\(((?:[^()']|'(?:[^']|'')*')*?(?:=|<|>|\bIS\b|\bLIKE\b|\bIN\b)(?:[^()']|'(?:[^']|'')*')*)\)",
                       re.IGNORECASE)
_IS_PARAM = re.compile(r"\bIS\s+(NOT\s+)?\?", re.IGNORECASE)


def _rewrite(part: str) -> str:
    part = _IS_PARAM.sub(lambda m: "IS DISTINCT FROM ?" if m.group(1) else "IS NOT DISTINCT FROM ?", part)
    part = _NOCASE.sub(r"lower(\1)", part)
    part = _MINMAX2.sub(lambda m: f"{'LEAST' if m.group(1).upper() == 'MIN' else 'GREATEST'}({m.group(2)}, {m.group(3)})",
                        part)
    return part


_END_OF_ORDER = re.compile(r"\b(LIMIT|OFFSET|UNION|EXCEPT|INTERSECT|FOR|RETURNING)\b", re.IGNORECASE)


def _order_nulls(s: str) -> str:
    """Add NULLS FIRST / NULLS LAST to each ORDER BY item, as SQLite orders empty values."""
    out, i, n = [], 0, len(s)
    upper = s.upper()
    while True:
        j = _find_outside_quotes(s, upper, "ORDER BY", i)
        if j < 0:
            out.append(s[i:])
            return "".join(out)
        k = j + len("ORDER BY")
        out.append(s[i:k])
        depth, pos, items, start = 0, k, [], k
        while pos < n:
            ch = s[pos]
            if ch == "'":
                end = s.find("'", pos + 1)
                while end != -1 and end + 1 < n and s[end + 1] == "'":
                    end = s.find("'", end + 2)
                pos = (end if end != -1 else n - 1) + 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                items.append(s[start:pos])
                start = pos + 1
            elif depth == 0 and _END_OF_ORDER.match(s, pos) and (pos == 0 or not (s[pos - 1].isalnum() or s[pos - 1] == "_")):
                break
            pos += 1
        items.append(s[start:pos])
        fixed = []
        for item in items:
            core = item.rstrip()
            tail = item[len(core):]
            if re.search(r"\bNULLS\s+(FIRST|LAST)\b", core, re.IGNORECASE) or not core.strip():
                fixed.append(item)
            elif re.search(r"\bDESC$", core, re.IGNORECASE):
                fixed.append(core + " NULLS LAST" + tail)
            else:
                fixed.append(core + " NULLS FIRST" + tail)
        out.append(",".join(fixed))
        i = pos


def _find_outside_quotes(s: str, upper: str, word: str, start: int) -> int:
    pos = start
    while True:
        j = upper.find(word, pos)
        if j < 0:
            return -1
        if s.count("'", 0, j) % 2 == 0:
            return j
        pos = j + len(word)


@functools.lru_cache(maxsize=4096)
def translate(sql: str) -> tuple[str, str | None]:
    """SQLite's SQL as PostgreSQL's. Returns (sql, the column whose new number RETURNING gives, or None)."""
    s = sql
    s = _JSON_EXTRACT.sub(lambda m: f"({m.group(1)}::jsonb #>> '{_path(m.group(2))}')", s)
    s = _JSON_TYPE.sub(lambda m: f"jsonb_typeof({m.group(1)}::jsonb #> '{_path(m.group(2))}')", s)

    def like(m):
        esc = m.group(2) if m.group(2) else " ESCAPE ''"
        return f"ILIKE {m.group(1)}{esc}"
    s = _LIKE.sub(like, s)
    s = _SUM_COND.sub(lambda m: m.group(0) if m.group(1).strip().upper().startswith("CASE ")
                      else f"SUM(CASE WHEN {m.group(1)} THEN 1 ELSE 0 END)", s)
    ignore = bool(_OR_IGNORE.match(s))
    if ignore:
        s = _OR_IGNORE.sub("INSERT INTO", s, count=1)
    s = _outside_quotes(s, _rewrite)
    s = _order_nulls(s)
    s = s.rstrip().rstrip(";")
    if ignore:
        s += " ON CONFLICT DO NOTHING"
    returning = None
    m = _INSERT_INTO.match(s)
    if m and m.group(1).lower() in IDENTITY_TABLES and not re.search(r"\bRETURNING\b", s, re.IGNORECASE):
        returning = IDENTITY_TABLES[m.group(1).lower()]
        s += f" RETURNING {returning}"

    # placeholders last: ? -> %s outside quotes, every % -> %% (psycopg reads % as the start of a placeholder)
    out, pos = [], 0
    for q in _QUOTED.finditer(s):
        out.append(s[pos:q.start()].replace("%", "%%").replace("?", "%s"))
        out.append(q.group(0).replace("%", "%%"))
        pos = q.end()
    out.append(s[pos:].replace("%", "%%").replace("?", "%s"))
    return "".join(out), returning


# --------------------------------------------------------------------------- cursors and connections
class Cursor:
    """What the server reads from a query: fetchone, fetchall, iteration, rowcount, lastrowid."""

    def __init__(self, cur, lastrowid=None):
        self._cur = cur
        self.lastrowid = lastrowid
        self.rowcount = cur.rowcount
        self.description = cur.description

    def fetchone(self):
        return self._cur.fetchone() if self._cur.description is not None else None

    def fetchall(self):
        return self._cur.fetchall() if self._cur.description is not None else []

    def fetchmany(self, size: int = 100):
        return self._cur.fetchmany(size) if self._cur.description is not None else []

    def __iter__(self):
        if self._cur.description is None:
            return iter(())
        return iter(self._cur)

    def close(self) -> None:
        self._cur.close()


class Conn:
    """A PostgreSQL connection that takes the server's SQLite-style queries."""

    def __init__(self, raw):
        self.raw = raw

    def execute(self, sql: str, params=()):
        q, returning = translate(sql)
        cur = self.raw.cursor(row_factory=_row_factory)
        cur.execute(q, tuple(params) if isinstance(params, list) else params)
        lastrowid = None
        if returning:
            row = cur.fetchone()
            lastrowid = row[0] if row else None
        return Cursor(cur, lastrowid)

    def executemany(self, sql: str, seq):
        q, _returning = translate(sql)
        q = re.sub(r"\s+RETURNING\s+\w+$", "", q) if _returning else q
        cur = self.raw.cursor()
        cur.executemany(q, [tuple(p) for p in seq])
        return Cursor(cur)

    def commit(self) -> None:          # every statement outside a transaction is saved at once (autocommit)
        pass

    def close(self) -> None:
        pass


class Pool:
    """A few open connections, given out one per piece of work (as SQLite's short-lived connections)."""

    def __init__(self, target: PgTarget):
        self.target = target
        self._idle: list = []
        self._lock = threading.Lock()

    def _get(self):
        while True:
            with self._lock:
                item = self._idle.pop() if self._idle else None
            if item is None:
                return self.target.connect()
            raw, since = item
            if raw.closed or raw.broken:
                continue
            if time.monotonic() - since > CHECK_IDLE_SECONDS:
                try:
                    raw.execute("SELECT 1")
                except Exception:  # noqa: BLE001 - the server restarted, or the network: a new connection
                    with contextlib.suppress(Exception):
                        raw.close()
                    continue
            return raw

    def _put(self, raw) -> None:
        ok = not raw.closed and not raw.broken and raw.info.transaction_status == pq.TransactionStatus.IDLE
        with self._lock:
            if ok and len(self._idle) < POOL_MAX:
                self._idle.append((raw, time.monotonic()))
                return
        with contextlib.suppress(Exception):
            raw.close()

    @contextlib.contextmanager
    def conn(self):
        raw = self._get()
        try:
            yield Conn(raw)
        finally:
            self._put(raw)

    @contextlib.contextmanager
    def tx(self):
        raw = self._get()
        try:
            with raw.transaction():
                raw.execute("SELECT pg_advisory_xact_lock(%s)", (WRITE_LOCK_KEY,))
                yield Conn(raw)
        finally:
            self._put(raw)

    def close(self) -> None:
        with self._lock:
            idle, self._idle = self._idle, []
        for raw, _ in idle:
            with contextlib.suppress(Exception):
                raw.close()


# --------------------------------------------------------------------------- databases on a PostgreSQL server
def database_exists(target: PgTarget) -> bool:
    with target.connect(dbname="postgres") as c:
        return c.execute("SELECT 1 FROM pg_database WHERE datname=%s", (target.dbname,)).fetchone() is not None


def create_database(target: PgTarget) -> bool:
    """Make the database when it is not there (its owner: the account in the address). True when made."""
    if database_exists(target):
        return False
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", target.dbname):
        raise PgError("A database name may have only small letters, digits and _")
    with target.connect(dbname="postgres") as c:
        # C: text is compared and sorted byte by byte, and only A-Z have small letters, exactly as in SQLite
        c.execute(f'CREATE DATABASE "{target.dbname}" ENCODING \'UTF8\' LC_COLLATE \'C\' LC_CTYPE \'C\' '
                  'TEMPLATE template0')
    return True


def rename_database(c, old: str, new: str, tries: int = 120) -> None:
    """Rename a database (c: an autocommit connection to the postgres database). Its other connections are ended
    first; pg_terminate_backend does not wait for them to close, so a rename that finds one still closing
    (55006, "being accessed by other users") is tried again, for up to about 30 seconds. While it is renamed no
    new connection is let in (ALLOW_CONNECTIONS false, when the account may set it): a program that connects again
    at once, or PostgreSQL's own autovacuum, can't keep it busy (rc.46: fresh-start failed once on the build PC)."""
    import time
    closed = False
    try:
        c.execute(f'ALTER DATABASE "{old}" WITH ALLOW_CONNECTIONS false')
        closed = True
    except Exception:  # noqa: BLE001 - not allowed for this account: renamed as before
        pass
    name = old
    try:
        for i in range(tries):
            c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s AND pid <> pg_backend_pid()",
                      (old,))
            try:
                c.execute(f'ALTER DATABASE "{old}" RENAME TO "{new}"')
                name = new
                return
            except Exception as exc:  # noqa: BLE001 - only "in use" is waited for
                if getattr(exc, "sqlstate", "") != "55006" or i == tries - 1:
                    raise
                time.sleep(0.25)
    finally:
        if closed:
            try:
                c.execute(f'ALTER DATABASE "{name}" WITH ALLOW_CONNECTIONS true')
            except Exception:  # noqa: BLE001
                log.warning("Could not let connections into %s again", name)


def drop_database(target: PgTarget) -> None:
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", target.dbname) or target.dbname in ("postgres", "template0",
                                                                                         "template1"):
        raise PgError("Not a database the IO Store made")
    # rc.50: PostgreSQL's own clean-up (autovacuum) may be working in that database for a moment; an account that
    # is not a superuser may not end it (PostgreSQL 17: pg_signal_autovacuum_worker), so WITH (FORCE) is refused
    # ("permission denied to terminate process"). New connections are kept out first (autovacuum leaves a database
    # that allows none), then the drop is tried again for up to about 30 seconds.
    import time
    with target.connect(dbname="postgres") as c:
        try:
            c.execute(f'ALTER DATABASE "{target.dbname}" WITH ALLOW_CONNECTIONS false')
        except Exception:  # noqa: BLE001 - not there, or not ours to change: the drop says
            pass
        for i in range(60):
            try:
                c.execute(f'DROP DATABASE IF EXISTS "{target.dbname}" WITH (FORCE)')
                return
            except Exception as exc:  # noqa: BLE001 - only "cannot end a connection" and "in use" are waited for
                if getattr(exc, "sqlstate", "") not in ("42501", "55006") or i == 59:
                    raise
                time.sleep(0.5)


def auto_name(data_dir: Path) -> str:
    """The database of a data folder made while testing (IOSTORE_PG set, no database named in config.json)."""
    return "iostore_auto_" + hashlib.sha1(str(Path(data_dir).resolve()).lower().encode()).hexdigest()[:16]


def auto_target(data_dir: Path) -> PgTarget | None:
    base = os.environ.get("IOSTORE_PG", "").strip()
    if not base:
        return None
    p = urlsplit(base)
    url = urlunsplit((p.scheme, p.netloc, "/" + auto_name(data_dir), p.query, ""))
    return PgTarget(url, os.environ.get("IOSTORE_PG_PASSWORD", ""))


def find_tool(name: str, folder: str = "") -> str | None:
    """pg_dump or pg_restore: in the folder set in config.json (pg_bin), on PATH, or where PostgreSQL installs."""
    import shutil
    exe = name + (".exe" if os.name == "nt" else "")
    if folder and (Path(folder) / exe).is_file():
        return str(Path(folder) / exe)
    found = shutil.which(name)
    if found:
        return found
    roots = []
    if os.name == "nt":
        roots = sorted(Path(os.environ.get("ProgramFiles", r"C:\Program Files"), "PostgreSQL").glob("*/bin"),
                       reverse=True)
    else:
        roots = sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True)
    for r in roots:
        if (r / exe).is_file():
            return str(r / exe)
    return None


def tool_env(target: PgTarget) -> dict:
    env = dict(os.environ)
    if target.password:
        env["PGPASSWORD"] = target.password
    return env
