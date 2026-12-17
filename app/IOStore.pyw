"""IO Store (Info Origin). Started from the Start menu, the desktop icon, and at sign-in (with --tray).

This file only starts the app in the iostore_app folder next to it; see iostore_app/main.py.
"""
import sys

from iostore_app.main import main

sys.exit(main())
