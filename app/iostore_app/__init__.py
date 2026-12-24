"""IO Store: the Info Origin app on each laptop where people install apps and ask IT for admin time.

It runs as the person signed in, without admin rights, and has two parts:

    the window        the store, admin time, your requests, and suggesting an app
    the small icon    next to the clock: reminders (an app installed, IT decided, admin time ending)
                      and a click opens the window

Everything goes through the IO Store agent on the same laptop (a local pipe, see pipeclient.py). The app
holds no keys and never talks to the server itself.
"""

VERSION = "5.0.0-rc.43"
PRODUCT = "IO Store"
APP_ID = "InfoOrigin.IOStore"      # Windows groups the window, the icon and the notifications under this name
