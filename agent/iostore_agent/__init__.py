"""IO Store + Admin Access agent for Info Origin laptops.

Runs in the background on each laptop. It registers the laptop with the server
once (with a laptop code), then reports who is signed in, the laptop's health,
the installed apps, and changes such as new local accounts or new members of
the Administrators group. Typed commands and personal files are never read.
"""

VERSION = "5.0.0-rc.42"
PRODUCT = "IO Store + Admin Access agent"
