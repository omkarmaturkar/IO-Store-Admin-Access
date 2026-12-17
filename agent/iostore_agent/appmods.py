"""The IO Store app's own modules that the agent uses too (appicons.py, apppackages.py): on the laptop both packages
are on the path; in a source copy the app folder is next to the agent's."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path


def app_module(name: str):
    try:
        return importlib.import_module("iostore_app." + name)
    except ImportError:
        folder = str(Path(__file__).resolve().parents[2] / "app")
        if folder not in sys.path:
            sys.path.append(folder)
        return importlib.import_module("iostore_app." + name)
