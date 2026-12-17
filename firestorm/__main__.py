"""Allow ``python -m firestorm``."""

import sys

from .cli import main

sys.exit(main())
