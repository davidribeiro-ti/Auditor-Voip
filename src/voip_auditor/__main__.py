"""Permite executar o auditor via `python -m voip_auditor`."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
