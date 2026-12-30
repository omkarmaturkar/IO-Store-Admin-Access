"""The database: opening it, and creating or upgrading its tables.

Since 5.0.0-rc.25 (Step 8) the real server keeps its data in PostgreSQL (pg.py, pgschema.py); config.json names
the database ("database": "postgresql://..."). A data folder without one keeps SQLite (iostore.db): the data of
servers from before Step 8, until it is copied to PostgreSQL (`iostore_server move-to-postgres`).

Every change to the tables is a numbered migration; the database remembers the last one it applied, so an update
only adds what is new. Up to number 17 PostgreSQL gets the whole schema at once (pgschema.BASE); a later number is
written for both engines.
"""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import pg, pgschema

ISO = "%Y-%m-%dT%H:%M:%SZ"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime(ISO)


def utc_in(**delta) -> str:
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime(ISO)


def parse_utc(text: str | None) -> datetime | None:
    if not text:
        return None
    return datetime.strptime(text, ISO).replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- migrations
# Never change a migration that has already been shipped: add a new number instead.
MIGRATIONS: dict[int, list[str]] = {
    1: [
        # IT people who sign in to the admin panel
        """CREATE TABLE it_users (
            id              INTEGER PRIMARY KEY,
            username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name    TEXT NOT NULL,
            role            TEXT NOT NULL CHECK (role IN ('owner','approver','viewer')),
            pw_hash         TEXT NOT NULL,
            active          INTEGER NOT NULL DEFAULT 1,
            failed_count    INTEGER NOT NULL DEFAULT 0,
            locked_until    TEXT,
            created_utc     TEXT NOT NULL,
            last_login_utc  TEXT,
            pw_changed_utc  TEXT NOT NULL
        )""",
        # signed-in browser sessions (only a hash of the cookie is stored)
        """CREATE TABLE sessions (
            token_hash      TEXT PRIMARY KEY,
            user_id         INTEGER NOT NULL REFERENCES it_users(id) ON DELETE CASCADE,
            csrf            TEXT NOT NULL,
            created_utc     TEXT NOT NULL,
            last_seen_utc   TEXT NOT NULL,
            expires_utc     TEXT NOT NULL,
            ip              TEXT,
            user_agent      TEXT
        )""",
        "CREATE INDEX ix_sessions_user ON sessions(user_id)",
        # employees (filled in when their laptop reports who signs in)
        """CREATE TABLE people (
            id                  INTEGER PRIMARY KEY,
            upn                 TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name        TEXT NOT NULL,
            department          TEXT,
            admin_time_allowed  INTEGER NOT NULL DEFAULT 1,
            created_utc         TEXT NOT NULL,
            updated_utc         TEXT NOT NULL
        )""",
        # laptops with the agent
        """CREATE TABLE devices (
            id              INTEGER PRIMARY KEY,
            name            TEXT NOT NULL UNIQUE COLLATE NOCASE,
            serial          TEXT,
            model           TEXT,
            os_version      TEXT,
            agent_version   TEXT,
            public_key      TEXT NOT NULL,
            person_id       INTEGER REFERENCES people(id),
            registered_utc  TEXT NOT NULL,
            last_seen_utc   TEXT,
            last_ip         TEXT,
            health_json     TEXT,
            status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired','blocked'))
        )""",
        "CREATE INDEX ix_devices_person ON devices(person_id)",
        # one-time codes that let a new laptop register
        """CREATE TABLE enroll_codes (
            id              INTEGER PRIMARY KEY,
            code_hash       TEXT NOT NULL UNIQUE,
            label           TEXT,
            created_utc     TEXT NOT NULL,
            expires_utc     TEXT NOT NULL,
            uses_left       INTEGER NOT NULL,
            created_by      INTEGER REFERENCES it_users(id)
        )""",
        # the activity log: every row is chained to the one before it (see audit.py)
        """CREATE TABLE events (
            seq         INTEGER PRIMARY KEY,
            ts_utc      TEXT NOT NULL,
            type        TEXT NOT NULL,
            severity    TEXT NOT NULL CHECK (severity IN ('info','warn','alert')),
            actor       TEXT NOT NULL,
            device_id   INTEGER,
            person_id   INTEGER,
            summary     TEXT NOT NULL,
            details     TEXT NOT NULL DEFAULT '{}',
            prev_hash   TEXT NOT NULL,
            hash        TEXT NOT NULL
        )""",
        "CREATE INDEX ix_events_device ON events(device_id, seq)",
        "CREATE INDEX ix_events_person ON events(person_id, seq)",
        "CREATE INDEX ix_events_type ON events(type, seq)",
        """CREATE TRIGGER events_no_update BEFORE UPDATE ON events
           BEGIN SELECT RAISE(ABORT, 'the activity log cannot be changed'); END""",
        """CREATE TRIGGER events_no_delete BEFORE DELETE ON events
           BEGIN SELECT RAISE(ABORT, 'the activity log cannot be deleted'); END""",
        # Teams messages waiting to be sent (kept until Teams accepts them)
        """CREATE TABLE alerts_outbox (
            id            INTEGER PRIMARY KEY,
            created_utc   TEXT NOT NULL,
            event_seq     INTEGER,
            title         TEXT NOT NULL,
            payload       TEXT NOT NULL,
            tries         INTEGER NOT NULL DEFAULT 0,
            next_try_utc  TEXT NOT NULL,
            sent_utc      TEXT,
            last_error    TEXT,
            gave_up       INTEGER NOT NULL DEFAULT 0
        )""",
        "CREATE INDEX ix_outbox_due ON alerts_outbox(sent_utc, gave_up, next_try_utc)",
        # small settings that IT can change in the panel
        """CREATE TABLE settings (
            key          TEXT PRIMARY KEY,
            value        TEXT NOT NULL,
            updated_utc  TEXT NOT NULL,
            updated_by   TEXT
        )""",
    ],
    2: [
        # the apps installed on each laptop (the agent sends the full list)
        """CREATE TABLE device_apps (
            device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            app_key         TEXT NOT NULL,
            name            TEXT NOT NULL,
            version         TEXT,
            publisher       TEXT,
            install_date    TEXT,
            scope           TEXT,
            source          TEXT NOT NULL DEFAULT 'unknown',
            first_seen_utc  TEXT NOT NULL,
            last_seen_utc   TEXT NOT NULL,
            PRIMARY KEY (device_id, app_key)
        )""",
        "CREATE INDEX ix_device_apps_name ON device_apps(name)",
        # what employees ask IT for: an app that needs admin rights, admin time, or a new store app
        """CREATE TABLE requests (
            id              INTEGER PRIMARY KEY,
            kind            TEXT NOT NULL CHECK (kind IN ('app','admin_time','suggestion')),
            person_id       INTEGER REFERENCES people(id),
            device_id       INTEGER REFERENCES devices(id),
            store_app_id    INTEGER,
            app_name        TEXT,
            minutes_asked   INTEGER,
            reason          TEXT NOT NULL DEFAULT '',
            status          TEXT NOT NULL CHECK (status IN ('waiting','approved','denied','cancelled','expired','done')),
            created_utc     TEXT NOT NULL,
            decided_utc     TEXT,
            decided_by      TEXT,
            decision_note   TEXT,
            minutes_given   INTEGER,
            result          TEXT
        )""",
        "CREATE INDEX ix_requests_status ON requests(status, created_utc)",
        "CREATE INDEX ix_requests_person ON requests(person_id, created_utc)",
        # admin time: from when to when a laptop had admin rights
        """CREATE TABLE admin_sessions (
            id              INTEGER PRIMARY KEY,
            request_id      INTEGER REFERENCES requests(id),
            device_id       INTEGER NOT NULL REFERENCES devices(id),
            person_id       INTEGER REFERENCES people(id),
            started_utc     TEXT NOT NULL,
            ends_utc        TEXT NOT NULL,
            ended_utc       TEXT,
            end_reason      TEXT,
            changes_count   INTEGER NOT NULL DEFAULT 0
        )""",
        "CREATE INDEX ix_admin_sessions_open ON admin_sessions(ended_utc, ends_utc)",
        "CREATE INDEX ix_admin_sessions_person ON admin_sessions(person_id, started_utc)",
    ],
    3: [
        # what each laptop looked like when it first reported (Administrators members, local accounts)
        "ALTER TABLE devices ADD COLUMN baseline_json TEXT",
        # events the agents already sent, so a resend after a network error is not saved twice
        """CREATE TABLE agent_event_ids (
            device_id   INTEGER NOT NULL,
            uid         TEXT NOT NULL,
            seen_utc    TEXT NOT NULL,
            PRIMARY KEY (device_id, uid)
        )""",
        "CREATE INDEX ix_agent_event_ids_seen ON agent_event_ids(seen_utc)",
    ],
    4: [
        # the company's laptops as Intune knows them (read from Microsoft Graph), matched to agent laptops
        """CREATE TABLE intune_devices (
            id               INTEGER PRIMARY KEY,
            intune_id        TEXT NOT NULL UNIQUE,
            entra_device_id  TEXT,
            name             TEXT NOT NULL,
            serial           TEXT,
            manufacturer     TEXT,
            model            TEXT,
            os_version       TEXT,
            upn              TEXT,
            user_name        TEXT,
            compliance       TEXT,
            ownership        TEXT,
            enrolled_utc     TEXT,
            last_sync_utc    TEXT,
            encrypted        INTEGER,
            storage_total_gb INTEGER,
            storage_free_gb  INTEGER,
            device_id        INTEGER REFERENCES devices(id),
            person_id        INTEGER REFERENCES people(id),
            seen_utc         TEXT NOT NULL,
            gone_utc         TEXT
        )""",
        "CREATE INDEX ix_intune_devices_serial ON intune_devices(serial)",
        "CREATE INDEX ix_intune_devices_device ON intune_devices(device_id)",
        "CREATE INDEX ix_intune_devices_person ON intune_devices(person_id)",
        # details of each person from Entra ID
        "ALTER TABLE people ADD COLUMN job_title TEXT",
        "ALTER TABLE people ADD COLUMN office TEXT",
        "ALTER TABLE people ADD COLUMN entra_id TEXT",
        "ALTER TABLE people ADD COLUMN account_enabled INTEGER",
    ],
    5: [
        # IT accounts belong to the organization: a work email (for Microsoft sign-in), the linked
        # Entra ID object, and whether the account may also sign in with a password
        "ALTER TABLE it_users ADD COLUMN email TEXT",
        "ALTER TABLE it_users ADD COLUMN entra_oid TEXT",
        "ALTER TABLE it_users ADD COLUMN password_login INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE it_users ADD COLUMN updated_utc TEXT",
        "CREATE UNIQUE INDEX ux_it_users_email ON it_users(lower(email)) WHERE email IS NOT NULL AND email <> ''",
        "ALTER TABLE sessions ADD COLUMN method TEXT NOT NULL DEFAULT 'password'",
    ],
    6: [
        # the IO Store catalog: apps IT has added (from winget, or an installer file IT uploaded)
        """CREATE TABLE store_apps (
            id              INTEGER PRIMARY KEY,
            name            TEXT NOT NULL,
            publisher       TEXT NOT NULL DEFAULT '',
            description     TEXT NOT NULL DEFAULT '',
            category        TEXT NOT NULL DEFAULT 'Other',
            source          TEXT NOT NULL CHECK (source IN ('winget','file')),
            winget_id       TEXT,
            file_sha256     TEXT,
            install_args    TEXT NOT NULL DEFAULT '',
            version         TEXT NOT NULL DEFAULT '',
            needs_approval  INTEGER NOT NULL DEFAULT 1,
            active          INTEGER NOT NULL DEFAULT 1,
            created_utc     TEXT NOT NULL,
            created_by      TEXT,
            updated_utc     TEXT NOT NULL,
            updated_by      TEXT
        )""",
        "CREATE UNIQUE INDEX ux_store_apps_name ON store_apps(lower(name))",
        # installer files uploaded by IT (kept in <data>/store/<sha256>)
        """CREATE TABLE store_files (
            sha256          TEXT PRIMARY KEY,
            file_name       TEXT NOT NULL,
            size            INTEGER NOT NULL,
            uploaded_utc    TEXT NOT NULL,
            uploaded_by     TEXT
        )""",
        # work for a laptop's agent: install an app, start or end admin time
        """CREATE TABLE jobs (
            id                INTEGER PRIMARY KEY,
            device_id         INTEGER NOT NULL REFERENCES devices(id),
            kind              TEXT NOT NULL CHECK (kind IN ('install','admin_on','admin_off','check')),
            request_id        INTEGER REFERENCES requests(id),
            admin_session_id  INTEGER REFERENCES admin_sessions(id),
            payload           TEXT NOT NULL DEFAULT '{}',
            status            TEXT NOT NULL CHECK (status IN ('queued','sent','done','failed','cancelled')),
            created_utc       TEXT NOT NULL,
            created_by        TEXT,
            valid_until_utc   TEXT NOT NULL,
            sent_utc          TEXT,
            finished_utc      TEXT,
            result            TEXT,
            exit_code         INTEGER
        )""",
        "CREATE INDEX ix_jobs_device ON jobs(device_id, status, id)",
        "CREATE INDEX ix_jobs_request ON jobs(request_id)",
        # requests: the outcome and the Windows account of the person who asked
        "ALTER TABLE requests ADD COLUMN ok INTEGER",
        "ALTER TABLE requests ADD COLUMN job_id INTEGER",
        "ALTER TABLE requests ADD COLUMN user_sid TEXT",
        "ALTER TABLE requests ADD COLUMN user_account TEXT",
        # admin time: whose account got the rights, who approved, and what the clean-up did at the end
        "ALTER TABLE admin_sessions ADD COLUMN user_sid TEXT",
        "ALTER TABLE admin_sessions ADD COLUMN account TEXT",
        "ALTER TABLE admin_sessions ADD COLUMN already_admin INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE admin_sessions ADD COLUMN approved_by TEXT",
        "ALTER TABLE admin_sessions ADD COLUMN cleanup_json TEXT",
    ],
    7: [
        # an icon for each IO Store app (a small picture IT uploads; kept in the database, so backups have it)
        """CREATE TABLE store_icons (
            sha256          TEXT PRIMARY KEY,
            mime            TEXT NOT NULL,
            data            BLOB NOT NULL,
            size            INTEGER NOT NULL,
            width           INTEGER,
            height          INTEGER,
            uploaded_utc    TEXT NOT NULL,
            uploaded_by     TEXT
        )""",
        "ALTER TABLE store_apps ADD COLUMN icon_sha256 TEXT",
    ],
    8: [
        # self-tests on a laptop (the runner's part B tests): red alerts from that laptop while a test runs
        # are marked "self-test" in the activity log, are not counted as alerts, and are not sent to Teams
        """CREATE TABLE selftests (
            id              INTEGER PRIMARY KEY,
            device_id       INTEGER NOT NULL REFERENCES devices(id),
            name            TEXT NOT NULL,
            started_utc     TEXT NOT NULL,
            until_utc       TEXT NOT NULL,
            ended_utc       TEXT
        )""",
        "CREATE INDEX selftests_device ON selftests(device_id, started_utc)",
    ],
    9: [
        # how many times a day a person may ask for admin time; NULL = the standard number (approvals.py)
        "ALTER TABLE people ADD COLUMN admin_requests_per_day INTEGER",
        "CREATE INDEX requests_person_kind ON requests(person_id, kind, created_utc)",
    ],
    10: [
        # commands the agent runs as SYSTEM right after a successful install (one per line; empty = none),
        # for example to set up a local database service, so nobody needs admin time for it
        "ALTER TABLE store_apps ADD COLUMN setup_commands TEXT NOT NULL DEFAULT ''",
        # uninstall from the IO Store (also run as SYSTEM, so nobody needs admin rights for it):
        #   cleanup_commands     run first, for example to stop and remove a service the setup made
        #   uninstall_commands   used instead of the automatic way (winget, or the app's own silent uninstaller)
        #   user_can_uninstall   0 = only IT can uninstall it (for example a VPN client everybody must keep)
        "ALTER TABLE store_apps ADD COLUMN cleanup_commands TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE store_apps ADD COLUMN uninstall_commands TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE store_apps ADD COLUMN user_can_uninstall INTEGER NOT NULL DEFAULT 1",
        # the IO Store apps the laptop's agent says are installed (a JSON list), for the panel's laptop page
        "ALTER TABLE devices ADD COLUMN store_installed_json TEXT",
        "ALTER TABLE devices ADD COLUMN store_installed_utc TEXT",
        # jobs get a new kind, uninstall. SQLite cannot change a CHECK rule, so the table is made again
        # with the same columns and rows (nothing refers to the jobs table).
        """CREATE TABLE jobs_new (
            id                INTEGER PRIMARY KEY,
            device_id         INTEGER NOT NULL REFERENCES devices(id),
            kind              TEXT NOT NULL CHECK (kind IN ('install','uninstall','admin_on','admin_off','check')),
            request_id        INTEGER REFERENCES requests(id),
            admin_session_id  INTEGER REFERENCES admin_sessions(id),
            payload           TEXT NOT NULL DEFAULT '{}',
            status            TEXT NOT NULL CHECK (status IN ('queued','sent','done','failed','cancelled')),
            created_utc       TEXT NOT NULL,
            created_by        TEXT,
            valid_until_utc   TEXT NOT NULL,
            sent_utc          TEXT,
            finished_utc      TEXT,
            result            TEXT,
            exit_code         INTEGER
        )""",
        "INSERT INTO jobs_new(id, device_id, kind, request_id, admin_session_id, payload, status, created_utc, "
        "created_by, valid_until_utc, sent_utc, finished_utc, result, exit_code) SELECT id, device_id, kind, "
        "request_id, admin_session_id, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
        "finished_utc, result, exit_code FROM jobs",
        "DROP TABLE jobs",
        "ALTER TABLE jobs_new RENAME TO jobs",
        "CREATE INDEX ix_jobs_device ON jobs(device_id, status, id)",
        "CREATE INDEX ix_jobs_request ON jobs(request_id)",
    ],
    11: [
        # hidden events (Windows' own changes, marked inside the signed log): counted fast for "Show hidden"
        "CREATE INDEX ix_events_hidden ON events(device_id, person_id) WHERE json_extract(details,'$.hidden') IS NOT NULL",
        # the Activity page asks for periods (today, the last 7 days ...) over every laptop
        "CREATE INDEX ix_events_ts ON events(ts_utc)",
        # The alert queue: one row per problem per laptop (for example "Defender is off" on LAPTOP-1). A repeat
        # adds to its count instead of a new row; IT acknowledges and resolves it; some resolve by themselves
        # (Defender on again, the extra account removed). The events themselves stay in the signed activity log.
        """CREATE TABLE alerts (
            id            INTEGER PRIMARY KEY,
            akey          TEXT NOT NULL,
            kind          TEXT NOT NULL,
            device_id     INTEGER REFERENCES devices(id),
            person_id     INTEGER REFERENCES people(id),
            title         TEXT NOT NULL,
            status        TEXT NOT NULL CHECK (status IN ('open','acknowledged','resolved')),
            first_seq     INTEGER NOT NULL,
            last_seq      INTEGER NOT NULL,
            first_utc     TEXT NOT NULL,
            last_utc      TEXT NOT NULL,
            count         INTEGER NOT NULL DEFAULT 1,
            ack_by        TEXT,
            ack_utc       TEXT,
            resolved_by   TEXT,
            resolved_utc  TEXT,
            resolved_how  TEXT CHECK (resolved_how IN ('it','auto','old')),
            note          TEXT
        )""",
        "CREATE INDEX ix_alerts_status ON alerts(status, last_utc)",
        "CREATE INDEX ix_alerts_key ON alerts(akey, device_id, status)",
        "CREATE INDEX ix_alerts_device ON alerts(device_id, status)",
        "CREATE INDEX ix_alerts_person ON alerts(person_id, status)",
        """CREATE TABLE alert_events (
            alert_id  INTEGER NOT NULL REFERENCES alerts(id),
            seq       INTEGER NOT NULL,
            PRIMARY KEY (alert_id, seq)
        )""",
        "CREATE INDEX ix_alert_events_seq ON alert_events(seq)",
        # the alerts from before the queue existed are put in it once (audit.fill_alerts, run after migrating)
        "INSERT OR REPLACE INTO meta(key, value) VALUES('alerts_filled', '0')",
    ],
    12: [
        # IO Store apps are tried first: a new app is "testing" (only test laptops see it) until IT publishes it
        # ("live"). Apps already in the store stay live. stage_note says why an app went back to testing (for
        # example the laptop found that its winget ID does not exist). install_changed_utc: when how it installs
        # last changed (a test install counts only after it).
        "ALTER TABLE store_apps ADD COLUMN stage TEXT NOT NULL DEFAULT 'live' CHECK (stage IN ('testing','live'))",
        "ALTER TABLE store_apps ADD COLUMN stage_note TEXT",
        "ALTER TABLE store_apps ADD COLUMN stage_utc TEXT",
        "ALTER TABLE store_apps ADD COLUMN stage_by TEXT",
        "ALTER TABLE store_apps ADD COLUMN install_changed_utc TEXT",
        "UPDATE store_apps SET install_changed_utc=COALESCE(updated_utc, created_utc)",
        # laptops IT uses to try new IO Store apps first (IT's own laptops)
        "ALTER TABLE devices ADD COLUMN store_tester INTEGER NOT NULL DEFAULT 0",
        # jobs get a new kind, admin_change (IT sets the time left on running admin time): the table is made
        # again with the same columns and rows, as in migration 10
        """CREATE TABLE jobs_new (
            id                INTEGER PRIMARY KEY,
            device_id         INTEGER NOT NULL REFERENCES devices(id),
            kind              TEXT NOT NULL CHECK (kind IN ('install','uninstall','admin_on','admin_off',
                                                            'admin_change','check')),
            request_id        INTEGER REFERENCES requests(id),
            admin_session_id  INTEGER REFERENCES admin_sessions(id),
            payload           TEXT NOT NULL DEFAULT '{}',
            status            TEXT NOT NULL CHECK (status IN ('queued','sent','done','failed','cancelled')),
            created_utc       TEXT NOT NULL,
            created_by        TEXT,
            valid_until_utc   TEXT NOT NULL,
            sent_utc          TEXT,
            finished_utc      TEXT,
            result            TEXT,
            exit_code         INTEGER
        )""",
        "INSERT INTO jobs_new(id, device_id, kind, request_id, admin_session_id, payload, status, created_utc, "
        "created_by, valid_until_utc, sent_utc, finished_utc, result, exit_code) SELECT id, device_id, kind, "
        "request_id, admin_session_id, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
        "finished_utc, result, exit_code FROM jobs",
        "DROP TABLE jobs",
        "ALTER TABLE jobs_new RENAME TO jobs",
        "CREATE INDEX ix_jobs_device ON jobs(device_id, status, id)",
        "CREATE INDEX ix_jobs_request ON jobs(request_id)",
        "CREATE INDEX ix_jobs_session ON jobs(admin_session_id, kind, status)",
        # requests get a new kind, uninstall: a person asks IT to uninstall an app that is not from the IO Store
        # (installed for all users, so it needs admin rights); entry_key is its installed-apps entry on the
        # laptop. The table is made again with the same columns and rows; other tables refer to it, so this
        # migration runs with foreign key checks off and checks them before it is saved (see NO_FK_CHECK).
        """CREATE TABLE requests_new (
            id              INTEGER PRIMARY KEY,
            kind            TEXT NOT NULL CHECK (kind IN ('app','admin_time','suggestion','uninstall')),
            person_id       INTEGER REFERENCES people(id),
            device_id       INTEGER REFERENCES devices(id),
            store_app_id    INTEGER,
            app_name        TEXT,
            minutes_asked   INTEGER,
            reason          TEXT NOT NULL DEFAULT '',
            status          TEXT NOT NULL CHECK (status IN ('waiting','approved','denied','cancelled','expired','done')),
            created_utc     TEXT NOT NULL,
            decided_utc     TEXT,
            decided_by      TEXT,
            decision_note   TEXT,
            minutes_given   INTEGER,
            result          TEXT,
            ok              INTEGER,
            job_id          INTEGER,
            user_sid        TEXT,
            user_account    TEXT,
            entry_key       TEXT
        )""",
        "INSERT INTO requests_new(id, kind, person_id, device_id, store_app_id, app_name, minutes_asked, reason, status, "
        "created_utc, decided_utc, decided_by, decision_note, minutes_given, result, ok, job_id, user_sid, user_account) "
        "SELECT id, kind, person_id, device_id, store_app_id, app_name, minutes_asked, reason, status, created_utc, "
        "decided_utc, decided_by, decision_note, minutes_given, result, ok, job_id, user_sid, user_account FROM requests",
        "DROP TABLE requests",
        "ALTER TABLE requests_new RENAME TO requests",
        "CREATE INDEX ix_requests_status ON requests(status, created_utc)",
        "CREATE INDEX ix_requests_person ON requests(person_id, created_utc)",
        "CREATE INDEX requests_person_kind ON requests(person_id, kind, created_utc)",
        # how Windows lists a store app in its installed apps (one name per line), so the IO Store also knows it
        # when it was installed another way (for example "Google Chrome" for the store app "Chrome Setup")
        "ALTER TABLE store_apps ADD COLUMN detect_names TEXT NOT NULL DEFAULT ''",
    ],
    13: [
        # who started a request: 'person' (from the IO Store app) or 'it' (admin time given by IT in the panel,
        # without a request; it does not count in the person's asks a day)
        "ALTER TABLE requests ADD COLUMN source TEXT NOT NULL DEFAULT 'person'",
        # the helpdesk ticket number the person wrote (Settings > Requests > Ticket number)
        "ALTER TABLE requests ADD COLUMN ticket TEXT NOT NULL DEFAULT ''",
        # marks for IT, comma separated: outside_hours (sent outside office hours), health (the laptop had a
        # security problem when it was sent)
        "ALTER TABLE requests ADD COLUMN flags TEXT NOT NULL DEFAULT ''",
        # 1 = the server found how Windows lists the app by itself (from the laptops' installed apps, or after
        # an install from the IO Store); 0 = IT typed it (or nothing yet)
        "ALTER TABLE store_apps ADD COLUMN detect_auto INTEGER NOT NULL DEFAULT 0",
        # the product name inside an uploaded .exe installer (its version information), used to find how
        # Windows lists the app; NULL = not read yet
        "ALTER TABLE store_files ADD COLUMN product_name TEXT",
    ],
    14: [
        # what is new in the version IT put in the IO Store, in IT's words (the IO Store app's Updates page)
        "ALTER TABLE store_apps ADD COLUMN whats_new TEXT NOT NULL DEFAULT ''",
        # who an app installs for: 'machine' (everyone on the laptop, by the agent as SYSTEM) or 'user' (only the
        # person who asks, into their own profile, by their IO Store app as them: apps like Postman)
        "ALTER TABLE store_apps ADD COLUMN scope TEXT NOT NULL DEFAULT 'machine'",
        # jobs get a new kind, winget_check (IT checks a winget ID on a laptop before the app goes in the IO
        # Store), and details: what the laptop said besides its message (JSON: how long each step took, winget's
        # own output, the kind of problem), for the panel's install history. The table is made again with the
        # same columns and rows, as in migration 12 (nothing refers to the jobs table).
        """CREATE TABLE jobs_new (
            id                INTEGER PRIMARY KEY,
            device_id         INTEGER NOT NULL REFERENCES devices(id),
            kind              TEXT NOT NULL CHECK (kind IN ('install','uninstall','admin_on','admin_off',
                                                            'admin_change','check','winget_check')),
            request_id        INTEGER REFERENCES requests(id),
            admin_session_id  INTEGER REFERENCES admin_sessions(id),
            payload           TEXT NOT NULL DEFAULT '{}',
            status            TEXT NOT NULL CHECK (status IN ('queued','sent','done','failed','cancelled')),
            created_utc       TEXT NOT NULL,
            created_by        TEXT,
            valid_until_utc   TEXT NOT NULL,
            sent_utc          TEXT,
            finished_utc      TEXT,
            result            TEXT,
            exit_code         INTEGER,
            details           TEXT
        )""",
        "INSERT INTO jobs_new(id, device_id, kind, request_id, admin_session_id, payload, status, created_utc, "
        "created_by, valid_until_utc, sent_utc, finished_utc, result, exit_code) SELECT id, device_id, kind, "
        "request_id, admin_session_id, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
        "finished_utc, result, exit_code FROM jobs",
        "DROP TABLE jobs",
        "ALTER TABLE jobs_new RENAME TO jobs",
        "CREATE INDEX ix_jobs_device ON jobs(device_id, status, id)",
        "CREATE INDEX ix_jobs_request ON jobs(request_id)",
        "CREATE INDEX ix_jobs_session ON jobs(admin_session_id, kind, status)",
    ],
    15: [
        # how an IO Store app is updated when winget (or IT, for an installer file) has a newer version (updates.py):
        # 'auto' the laptops update it by themselves, test laptops first, the others after the days set in Settings;
        # 'person' the person clicks Update in the IO Store app; 'hold' it stays at the version installed;
        # 'self' the app updates itself (Chrome, Edge, Zoom ...), so the IO Store leaves it alone
        "ALTER TABLE store_apps ADD COLUMN update_rule TEXT NOT NULL DEFAULT 'auto' "
        "CHECK (update_rule IN ('auto','person','hold','self'))",
        # what each laptop's last update check found: one row per IO Store app with a newer version. user_sid '' =
        # installed for everyone on the laptop; otherwise only in that person's own profile
        """CREATE TABLE app_updates (
            device_id          INTEGER NOT NULL REFERENCES devices(id),
            store_app_id       INTEGER NOT NULL REFERENCES store_apps(id),
            user_sid           TEXT NOT NULL DEFAULT '',
            installed_version  TEXT NOT NULL DEFAULT '',
            available_version  TEXT NOT NULL,
            found_utc          TEXT NOT NULL,
            PRIMARY KEY (device_id, store_app_id, user_sid)
        )""",
        "CREATE INDEX ix_app_updates_app ON app_updates(store_app_id)",
        # each new version the laptops found, and its way out: test laptops get it at once, the others the days
        # set in Settings after first_seen_utc, or at released_utc when IT gave it to everyone sooner.
        # stopped_utc: it failed on a test laptop, so the others do not get it until IT gives it to them
        """CREATE TABLE update_versions (
            store_app_id    INTEGER NOT NULL REFERENCES store_apps(id),
            version         TEXT NOT NULL,
            first_seen_utc  TEXT NOT NULL,
            released_utc    TEXT,
            released_by     TEXT,
            stopped_utc     TEXT,
            stopped_note    TEXT,
            PRIMARY KEY (store_app_id, version)
        )""",
        # when the laptop last checked for updates, and what went wrong with that check ('' = nothing)
        "ALTER TABLE devices ADD COLUMN updates_checked_utc TEXT",
        "ALTER TABLE devices ADD COLUMN updates_note TEXT",
    ],
    16: [
        # updates of the apps that are not in the IO Store (otherupdates.py): what each laptop's update check found
        # for every other app winget knows there. wkey: the winget ID in lower case (winget_id as winget writes
        # it); user_sid '' = installed for everyone on the laptop, otherwise only in that person's own profile
        """CREATE TABLE other_updates (
            device_id          INTEGER NOT NULL REFERENCES devices(id),
            wkey               TEXT NOT NULL,
            winget_id          TEXT NOT NULL,
            user_sid           TEXT NOT NULL DEFAULT '',
            name               TEXT NOT NULL DEFAULT '',
            installed_version  TEXT NOT NULL DEFAULT '',
            available_version  TEXT NOT NULL,
            found_utc          TEXT NOT NULL,
            PRIMARY KEY (device_id, wkey, user_sid)
        )""",
        "CREATE INDEX ix_other_updates_key ON other_updates(wkey)",
        # each new version of an other app the laptops found, and its way out with the automatic rule (as
        # update_versions for IO Store apps)
        """CREATE TABLE other_update_versions (
            wkey            TEXT NOT NULL,
            version         TEXT NOT NULL,
            first_seen_utc  TEXT NOT NULL,
            released_utc    TEXT,
            released_by     TEXT,
            stopped_utc     TEXT,
            stopped_note    TEXT,
            PRIMARY KEY (wkey, version)
        )""",
        # jobs get a new kind, other_update (winget upgrade of an app that is not in the IO Store). The table is
        # made again with the same columns and rows, as in migration 14 (nothing refers to the jobs table)
        """CREATE TABLE jobs_new (
            id                INTEGER PRIMARY KEY,
            device_id         INTEGER NOT NULL REFERENCES devices(id),
            kind              TEXT NOT NULL CHECK (kind IN ('install','uninstall','admin_on','admin_off',
                                                            'admin_change','check','winget_check','other_update')),
            request_id        INTEGER REFERENCES requests(id),
            admin_session_id  INTEGER REFERENCES admin_sessions(id),
            payload           TEXT NOT NULL DEFAULT '{}',
            status            TEXT NOT NULL CHECK (status IN ('queued','sent','done','failed','cancelled')),
            created_utc       TEXT NOT NULL,
            created_by        TEXT,
            valid_until_utc   TEXT NOT NULL,
            sent_utc          TEXT,
            finished_utc      TEXT,
            result            TEXT,
            exit_code         INTEGER,
            details           TEXT
        )""",
        "INSERT INTO jobs_new(id, device_id, kind, request_id, admin_session_id, payload, status, created_utc, "
        "created_by, valid_until_utc, sent_utc, finished_utc, result, exit_code, details) SELECT id, device_id, kind, "
        "request_id, admin_session_id, payload, status, created_utc, created_by, valid_until_utc, sent_utc, "
        "finished_utc, result, exit_code, details FROM jobs",
        "DROP TABLE jobs",
        "ALTER TABLE jobs_new RENAME TO jobs",
        "CREATE INDEX ix_jobs_device ON jobs(device_id, status, id)",
        "CREATE INDEX ix_jobs_request ON jobs(request_id)",
        "CREATE INDEX ix_jobs_session ON jobs(admin_session_id, kind, status)",
    ],
    17: [
        # the icon of each app as Windows shows it on the laptops (the agent reads it and sends it once, when the
        # server has none for that app name): the panel shows it in its lists of apps (a laptop's installed apps,
        # other apps with a newer version, requests to uninstall). The picture is kept with the IO Store icons.
        # nkey: the app's name as Windows lists it, in lower case
        """CREATE TABLE app_icons (
            nkey        TEXT PRIMARY KEY,
            sha256      TEXT NOT NULL,
            found_utc   TEXT NOT NULL,
            device_id   INTEGER
        )""",
    ],
    18: [
        # email alerts next to the Teams alerts: the same outbox, one row per message and channel
        "ALTER TABLE alerts_outbox ADD COLUMN channel TEXT NOT NULL DEFAULT 'teams'",
    ],
    19: [
        # admin time watched by the server (adminwatch.py): when a silent laptop or an end not confirmed was
        # alerted, and when what admin time left was looked at; IO Store apps: how many licences were bought
        "ALTER TABLE admin_sessions ADD COLUMN watch_utc TEXT",
        "ALTER TABLE admin_sessions ADD COLUMN review_utc TEXT",
        "UPDATE admin_sessions SET review_utc=ended_utc WHERE ended_utc IS NOT NULL",
        "ALTER TABLE store_apps ADD COLUMN licences INTEGER",
    ],
    20: [
        # what the person chose in the IO Store app's Settings for the whole laptop (laptopprefs.py): automatic
        # updates on or off, waiting on a metered connection, and whether the laptop is on one now (JSON)
        "ALTER TABLE devices ADD COLUMN prefs_json TEXT",
        # where an IO Store app's icon came from (store.better_icons): it (a file IT chose: never replaced), website
        # (Check found no laptop with the app: often the company's logo), laptop (as Windows shows the installed app)
        "ALTER TABLE store_apps ADD COLUMN icon_from TEXT",
    ],
    21: [
        # laptops join without a code (joining.py): a laptop that could not prove with its Windows device
        # certificate that it belongs to the company waits here until IT allows or refuses it
        """CREATE TABLE join_requests (
            id              INTEGER PRIMARY KEY,
            name            TEXT NOT NULL,
            serial          TEXT NOT NULL DEFAULT '',
            model           TEXT NOT NULL DEFAULT '',
            os_version      TEXT NOT NULL DEFAULT '',
            agent_version   TEXT NOT NULL DEFAULT '',
            public_key      TEXT NOT NULL UNIQUE,
            person          TEXT NOT NULL DEFAULT '',
            entra_device_id TEXT NOT NULL DEFAULT '',
            address         TEXT NOT NULL DEFAULT '',
            why             TEXT NOT NULL DEFAULT '',
            status          TEXT NOT NULL DEFAULT 'waiting',
            created_utc     TEXT NOT NULL,
            seen_utc        TEXT NOT NULL,
            tries           INTEGER NOT NULL DEFAULT 1,
            decided_utc     TEXT,
            decided_by      TEXT,
            device_id       INTEGER REFERENCES devices(id)
        )""",
        "CREATE INDEX ix_join_requests_status ON join_requests(status, seen_utc)",
    ],
    22: [
        # how a laptop left the list (agentapi.retire, rc.50): when, and how: it (Remove this laptop in the panel),
        # script (Remove-IOStore.ps1 told the server before it deleted IO Store), uninstall (the laptop package's
        # uninstall; the laptop's key is kept, so a new install comes back by itself), uninstall_data (its key too)
        "ALTER TABLE devices ADD COLUMN removed_utc TEXT",
        "ALTER TABLE devices ADD COLUMN removed_how TEXT",
    ],
    23: [
        # rc.51: a laptop removed in the panel whose IO Store still tries to report (signed with its own key): the
        # last time it tried (the panel offers Bring back)
        "ALTER TABLE devices ADD COLUMN knock_utc TEXT",
        # rc.51: IO Store updates itself from the server (selfupdate.py): which version each laptop was offered and
        # what its last try said
        "ALTER TABLE devices ADD COLUMN update_json TEXT",
    ],
}

# migrations that make a table again that other tables refer to: run with foreign key checks off (SQLite's own
# procedure for changing a table), then every reference is checked before the migration is saved
NO_FK_CHECK = {12}

SCHEMA_VERSION = max(MIGRATIONS)
# PostgreSQL has the same numbers: the base schema is migration 17, later ones are written for both engines
assert SCHEMA_VERSION == max([pgschema.BASE_VERSION, *pgschema.MIGRATIONS]), "a migration is missing for PostgreSQL"
pg.IDENTITY_TABLES.update(pgschema.IDENTITY)

_POOLS: dict = {}
_POOLS_LOCK = threading.Lock()


def _pool(target: "pg.PgTarget") -> "pg.Pool":
    key = (target.url, target.password)
    with _POOLS_LOCK:
        pool = _POOLS.get(key)
        if pool is None:
            pool = _POOLS[key] = pg.Pool(target)
        return pool


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database. isolation_level=None: we start transactions ourselves."""
    conn = sqlite3.connect(str(path), timeout=15, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def forget_pool(target: "pg.PgTarget") -> None:
    """Close the open connections to a PostgreSQL database (before it is dropped and made again)."""
    with _POOLS_LOCK:
        pool = _POOLS.pop((target.url, target.password), None)
    if pool is not None:
        pool.close()


class Database:
    """Gives out short-lived connections, one per piece of work.

    Database(cfg) opens the database a data folder's config.json names (PostgreSQL), else its iostore.db (SQLite);
    Database(path) opens an SQLite file; Database(pg.PgTarget) a PostgreSQL database."""

    def __init__(self, where):
        if hasattr(where, "db_target"):
            where = where.db_target()
        self._migrate_lock = threading.Lock()
        if isinstance(where, pg.PgTarget):
            self.engine = "postgresql"
            self.target = where
            self.path = None
            self._pool = _pool(where)
        else:
            self.engine = "sqlite"
            self.target = None
            self.path = Path(where)
            self._pool = None

    @property
    def is_pg(self) -> bool:
        return self.engine == "postgresql"

    @property
    def label(self) -> str:
        """Where the data is, for messages (never a password)."""
        return self.target.label if self.is_pg else str(self.path)

    @contextlib.contextmanager
    def conn(self):
        if self.is_pg:
            with self._pool.conn() as c:
                yield c
            return
        c = connect(self.path)
        try:
            yield c
        finally:
            c.close()

    @contextlib.contextmanager
    def tx(self, foreign_keys: bool = True):
        """A write transaction: everything inside is saved together, or not at all. foreign_keys=False only for
        a migration that makes a table again (NO_FK_CHECK, SQLite)."""
        if self.is_pg:
            with self._pool.tx() as c:
                yield c
            return
        c = connect(self.path)
        try:
            if not foreign_keys:
                c.execute("PRAGMA foreign_keys = OFF")    # must be set outside a transaction
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")
        finally:
            c.close()

    def schema_version(self) -> int:
        if self.is_pg:
            with self.conn() as c:
                if c.execute("SELECT to_regclass('public.meta') AS t").fetchone()["t"] is None:
                    return 0
                row = c.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
                return int(row["value"]) if row else 0
        with self.conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            row = c.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            return int(row["value"]) if row else 0

    def migrate(self) -> list[int]:
        """Apply every migration the database does not have yet. Returns the numbers applied."""
        if self.is_pg:
            return self._migrate_pg()
        applied: list[int] = []
        with self._migrate_lock:
            current = self.schema_version()
            if current > SCHEMA_VERSION:
                raise RuntimeError(
                    f"The database is version {current}, newer than this server ({SCHEMA_VERSION}). "
                    "Install the newer server, or restore a backup."
                )
            for number in sorted(n for n in MIGRATIONS if n > current):
                with self.tx(foreign_keys=number not in NO_FK_CHECK) as c:
                    for statement in MIGRATIONS[number]:
                        c.execute(statement)
                    if number in NO_FK_CHECK:
                        bad = c.execute("PRAGMA foreign_key_check").fetchall()
                        if bad:
                            raise RuntimeError(f"Database update {number} would break {len(bad)} references; "
                                               "nothing was changed.")
                    c.execute(
                        "INSERT INTO meta(key, value) VALUES('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (str(number),),
                    )
                    c.execute(
                        "INSERT INTO meta(key, value) VALUES('schema_updated_utc', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (now_utc(),),
                    )
                applied.append(number)
        return applied

    def _migrate_pg(self) -> list[int]:
        applied: list[int] = []
        with self._migrate_lock:
            current = self.schema_version()
            if current > SCHEMA_VERSION:
                raise RuntimeError(
                    f"The database is version {current}, newer than this server ({SCHEMA_VERSION}). "
                    "Install the newer server, or restore a backup."
                )
            steps: list[tuple[int, list[str]]] = []
            if current == 0:
                with self.conn() as c:
                    coll = c.execute("SELECT datcollate, datctype FROM pg_database "
                                     "WHERE datname=current_database()").fetchone()
                if tuple(coll or ()) != ("C", "C"):
                    raise RuntimeError(f"The PostgreSQL database {self.label} compares text by language; the IO Store "
                                       "needs one made with LC_COLLATE 'C' and LC_CTYPE 'C' (as SQLite compares text).")
                steps.append((pgschema.BASE_VERSION, pgschema.BASE))
            steps += [(n, pgschema.MIGRATIONS[n]) for n in sorted(pgschema.MIGRATIONS) if n > max(current,
                                                                                              pgschema.BASE_VERSION)]
            for number, statements in steps:
                with self.tx() as c:
                    for statement in statements:
                        c.raw.execute(statement)          # DDL as written for PostgreSQL (not translated)
                    for key, value in (("schema_version", str(number)), ("schema_updated_utc", now_utc())):
                        c.execute("INSERT INTO meta(key, value) VALUES(?, ?) "
                                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
                applied.append(number)
        return applied

    # what the tables look like (the self-tests check a database update with these) ----------
    def tables(self) -> set[str]:
        with self.conn() as c:
            if self.is_pg:
                return {r[0] for r in c.execute("SELECT tablename FROM pg_tables WHERE schemaname='public'")}
            return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def columns(self, table: str) -> set[str]:
        with self.conn() as c:
            if self.is_pg:
                return {r[0] for r in c.execute("SELECT column_name FROM information_schema.columns "
                                                "WHERE table_schema='public' AND table_name=?", (table,))}
            return {r[1] for r in c.execute(f'PRAGMA table_info("{table}")')}

    def table_sql(self, table: str) -> str:
        """SQLite: the table's CREATE statement. PostgreSQL: its columns and checks, as text."""
        with self.conn() as c:
            if self.is_pg:
                cols = ", ".join(sorted(self.columns(table)))
                checks = " ".join(r[0] for r in c.execute(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = to_regclass(?)", (table,)))
                return f"{table} ({cols}) {checks}"
            row = c.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()
            return row[0] if row else ""

    def integrity_ok(self) -> bool:
        if self.is_pg:
            with self.conn() as c:
                return c.execute("SELECT count(*) AS n FROM meta").fetchone() is not None
        with self.conn() as c:
            return c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # small settings table -------------------------------------------------
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.conn() as c:
            row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str, by: str | None = None) -> None:
        with self.tx() as c:
            c.execute(
                "INSERT INTO settings(key, value, updated_utc, updated_by) VALUES(?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_utc=excluded.updated_utc, "
                "updated_by=excluded.updated_by",
                (key, value, now_utc(), by),
            )
