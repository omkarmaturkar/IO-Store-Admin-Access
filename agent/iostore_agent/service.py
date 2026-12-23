"""The agent as a Windows service ("IO Store Agent", runs as SYSTEM). Only used by the laptop package.

The service is registered by install.ps1 with this command line:

    "C:\\Program Files\\IO Store\\python\\IOStoreAgent.exe" -B -m iostore_agent service

IOStoreAgent.exe is IO Store's own copy of the package's python.exe (its name, version and icon: Task Manager shows
"IO Store Agent", rc.39; package/exebrand.py). A package from before rc.39 used python.exe itself.

Windows starts that process; it hands itself to the Service Control Manager here. Stop and shut-down set the stop
flag, so the agent ends cleanly (run.json "clean"). If the agent ends in any other way, the process ends with an
error and Windows starts it again (install.ps1 sets: restart after 5 s, 30 s, 60 s). The agent's self-care may
end the process on purpose for the same restart (stuck, too much memory).
"""

from __future__ import annotations

import logging
import os
import threading
import time

SERVICE_NAME = "IOStoreAgent"
DISPLAY_NAME = "IO Store Agent"
DESCRIPTION = ("Info Origin IO Store: reports this laptop's health to IT, installs apps from the IO Store and gives "
               "admin time approved by IT. Repairs itself; the IO Store watchdog checks it every 5 minutes.")
STOP_SECONDS = 25            # how long a stop may take before the service ends anyway (Windows waits 30)
CRASH_EXIT_CODE = 71         # the service could not start the agent: Windows starts it again


def run_as_service(data_dir: str) -> int:
    import servicemanager
    import win32service
    import win32serviceutil

    class AgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = DISPLAY_NAME
        _svc_description_ = DESCRIPTION

        def __init__(self, args):
            super().__init__(args)
            self.stop = threading.Event()
            self.care = None

        def _stopping(self, why: str) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
            if self.care is not None:
                self.care.mark_stopping(why)
            self.stop.set()

        def SvcStop(self):  # noqa: N802 - the name Windows' service framework calls
            self._stopping("the service was stopped")

        def SvcShutdown(self):  # noqa: N802
            self._stopping("Windows shut down")

        def SvcDoRun(self):  # noqa: N802
            log = logging.getLogger("iostore.service")
            try:
                from .agent import Agent, setup_logging
                from .local import AgentFiles
                from .selfcare import Care

                started = time.time()
                files = AgentFiles(data_dir).ensure()
                setup_logging(files, console=False)
                log.info("Windows service %s starting (process %d)", SERVICE_NAME, os.getpid())
                if files.clear_old_stop(started):
                    log.info("Removed a stop-now left from an earlier agent (it was not for this one)")
                servicemanager.LogInfoMsg(f"{DISPLAY_NAME} starting")
                self.care = Care(files, self_restart=True)
                agent = Agent(files, self.care)
                worker = threading.Thread(target=agent.run, args=(self.stop,), name="agent", daemon=True)
                worker.start()
            except Exception as exc:  # noqa: BLE001 - Windows starts the service again
                log.exception("The service could not start the agent")
                servicemanager.LogErrorMsg(f"{DISPLAY_NAME} could not start the agent: {exc!r}")
                logging.shutdown()
                os._exit(CRASH_EXIT_CODE)
            stopping_since = None
            while worker.is_alive():
                worker.join(1)
                if self.stop.is_set():
                    stopping_since = stopping_since or time.monotonic()
                    if time.monotonic() - stopping_since > STOP_SECONDS:
                        log.warning("The agent did not finish within %d seconds of the stop; ending anyway",
                                    STOP_SECONDS)
                        break
            if not self.stop.is_set():
                # the agent ended by itself: end the process with an error so Windows starts it again
                log.error("The agent's main loop ended by itself; the service ends so Windows starts it again")
                logging.shutdown()
                os._exit(70)
            log.info("Windows service %s stopped", SERVICE_NAME)
            servicemanager.LogInfoMsg(f"{DISPLAY_NAME} stopped")

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(AgentService)
    servicemanager.StartServiceCtrlDispatcher()
    # the service has stopped: end the process at once, whatever thread is still waiting (the pipe for the app),
    # so a new start never finds an old process holding the app's connection
    logging.shutdown()
    os._exit(0)
