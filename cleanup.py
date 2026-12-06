#!/usr/bin/env python3
"""Safe local cleanup CLI (see protected.py)."""
import sys

from protected import _main

if __name__ == "__main__":
    sys.exit(_main())
