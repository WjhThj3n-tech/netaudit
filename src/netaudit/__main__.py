"""Allow running netaudit with `python -m netaudit`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
