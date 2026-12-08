# SPDX-License-Identifier: MIT
"""Module entry point enabling `python3 -m leakspec`."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
