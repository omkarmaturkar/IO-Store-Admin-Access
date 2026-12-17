"""Starting the IO Store app.

    IOStore.pyw            (Start menu and desktop icon) the small icon next to the clock, and the window
    IOStore.pyw --tray     (at sign-in) only the small icon
    IOStore.pyw --window   only the window (the small icon starts it this way)
    IOStore.pyw --page admin|requests|suggest|store   open the window on that page
    IOStore.pyw --page-uri iostore:updates            the same, from a click on a Windows notification
    IOStore.pyw --check    open the window, wait until the page has loaded, report, and close (self-test)
    IOStore.pyw --quit     close the small icon and the window (before an update)

Each part runs once per person: starting it again brings the open window to the front.
"""

from __future__ import annotations

import sys
import time


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--tray" in args:
        from . import tray
        return tray.main()
    if "--window" in args:
        from . import window
        return window.main()
    if "--quit" in args:
        from . import winbits
        return winbits.quit_all()
    if "--check" in args:
        from . import window
        return window.main(check=True)

    from . import winbits
    winbits.set_app_id()
    page = ""
    if "--page" in args:
        i = args.index("--page")
        page = args[i + 1] if i + 1 < len(args) else ""
    elif "--page-uri" in args:            # iostore:updates (a click on a notification): known pages only
        i = args.index("--page-uri")
        from .toast import page_of
        page = page_of(args[i + 1] if i + 1 < len(args) else "")
    if page:
        from .window import PAGES
        if page in PAGES:
            winbits.write_json(winbits.app_dir() / "open-page.json", {"page": page, "at": time.time()})
    if not winbits.Single.running(winbits.TRAY_MUTEX):
        winbits.start_part("--tray")
    winbits.open_window()
    return 0
