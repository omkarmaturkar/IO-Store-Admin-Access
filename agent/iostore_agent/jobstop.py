"""Cancel: the person stops an install or an update that runs now (the Cancel button of the IO Store app, rc.39).

The agent runs IT's jobs one at a time in its job thread (work.py). That thread gets an event of its own here; the
programs it starts (winget, an installer, a command as SYSTEM) are watched every second, and when the event is set
the program and everything it started are ended, and JobCancelled goes up to the job, which answers the server
"cancelled". Other threads (the update check, Check, the icons) have no event, so nothing of theirs is ever stopped.

JobCancelled is a BaseException on purpose: the steps of a job catch Exception to report a failure, and a cancel
must not be reported as one.
"""

from __future__ import annotations

import contextlib
import threading

_here = threading.local()


class JobCancelled(BaseException):
    """The person pressed Cancel: the job stops where it is."""


def use(event: threading.Event | None) -> None:
    """The job thread's own event (None: this thread's programs are never stopped)."""
    _here.event = event


def asked() -> bool:
    """Is the job of this thread being cancelled?"""
    ev = getattr(_here, "event", None)
    return bool(ev is not None and ev.is_set())


def check() -> None:
    """Stop here when the job of this thread is being cancelled."""
    if asked():
        raise JobCancelled()


@contextlib.contextmanager
def shielded():
    """Clean-up after a cancel (removing a one-time task): its programs are not stopped by the same cancel."""
    ev = getattr(_here, "event", None)
    _here.event = None
    try:
        yield
    finally:
        _here.event = ev
