"""Telling laptops and the panel at once when something changes, instead of them asking every minute.

A laptop's agent (and the panel page) keeps one request open: "tell me when something changes after
version N". The server answers it the moment something changes, or after about 25 seconds with
"nothing new", and the caller asks again at once. So an approval, a new job, a change in the IO Store or
a new event reaches the laptop and the panel within a second, without asking all the time.

    device changes   a request decided, a job for the laptop, admin time started or ended (per laptop)
    store changes    an app added or changed in the IO Store (all laptops)
    event changes    anything written to the activity log (the panel)

Versions live in memory. After a server restart the "epoch" is new, and callers simply start again.
All counters can be bumped from any thread; waiting happens in the server's event loop.
"""

from __future__ import annotations

import asyncio
import secrets
import threading

WAIT_SECONDS = 25.0


class Live:
    def __init__(self):
        self.epoch = secrets.token_hex(6)
        self.lock = threading.Lock()
        self.counter = 0
        self.devices: dict[int, int] = {}
        self.store = 0
        self.events = 0
        self.loop: asyncio.AbstractEventLoop | None = None
        self._event: asyncio.Event | None = None

    def attach(self, loop: asyncio.AbstractEventLoop) -> None:
        """Called once the server's event loop runs; before that, bumps only count."""
        self.loop = loop
        self._event = asyncio.Event()

    def _wake(self) -> None:
        loop = self.loop
        if loop is None:
            return

        def fire():
            ev, self._event = self._event, asyncio.Event()
            if ev is not None:
                ev.set()
        try:
            loop.call_soon_threadsafe(fire)
        except RuntimeError:          # the loop has closed (server stopping)
            pass

    # ------------------------------------------------------------------ something changed
    def device(self, *device_ids) -> None:
        with self.lock:
            for did in device_ids:
                if did:
                    self.counter += 1
                    self.devices[int(did)] = self.counter
        self._wake()

    def store_changed(self) -> None:
        with self.lock:
            self.counter += 1
            self.store = self.counter
        self._wake()

    def event_recorded(self) -> None:
        with self.lock:
            self.counter += 1
            self.events = self.counter
        self._wake()

    # ------------------------------------------------------------------ waiting
    def _device_now(self, device_id: int) -> tuple[int, int]:
        with self.lock:
            return max(self.devices.get(device_id, 0), self.store), self.store

    def _events_now(self) -> tuple[int, int]:
        with self.lock:
            return self.events, self.store

    async def _wait(self, read, since: int, epoch: str, seconds: float) -> dict:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.5, min(float(seconds), WAIT_SECONDS))
        while True:
            ev = self._event             # taken before reading, so a change in between still wakes us
            version, store = read()
            if epoch != self.epoch or version > since:
                return {"ok": True, "epoch": self.epoch, "version": version, "store": store, "changed": True}
            left = deadline - loop.time()
            if left <= 0 or ev is None:
                if ev is None:
                    await asyncio.sleep(max(0.0, min(left, 1.0)))
                    if left > 1.0:
                        continue
                return {"ok": True, "epoch": self.epoch, "version": version, "store": store, "changed": False}
            try:
                await asyncio.wait_for(ev.wait(), left)
            except asyncio.TimeoutError:
                pass

    async def wait_device(self, device_id: int, since: int, epoch: str, seconds: float = WAIT_SECONDS) -> dict:
        return await self._wait(lambda: self._device_now(device_id), since, epoch, seconds)

    async def wait_events(self, since: int, epoch: str, seconds: float = WAIT_SECONDS) -> dict:
        return await self._wait(self._events_now, since, epoch, seconds)


LIVE = Live()
