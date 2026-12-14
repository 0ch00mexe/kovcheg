#!/usr/bin/env python3
"""PyInstaller-compatible launcher for Kovcheg (v4.0.0).

All application logic lives inside the modular `kovcheg/` package.
"""

from __future__ import annotations

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from kovcheg.main import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
