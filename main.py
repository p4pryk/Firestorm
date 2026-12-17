"""Checkout launcher: ``python main.py`` behaves exactly like the ``firestorm`` command.

The names below are re-exported for scripts written against earlier versions.
"""

import sys

from firestorm.cli import (
    BODY_LIMIT,
    FIELDS,
    RESULTS,
    ProbeClient,
    detect_blocked,
    main,
    parse_args,
    print_report,
    send_payload,
    validate_target,
)

__all__ = [
    "BODY_LIMIT",
    "FIELDS",
    "RESULTS",
    "ProbeClient",
    "detect_blocked",
    "main",
    "parse_args",
    "print_report",
    "send_payload",
    "validate_target",
]

if __name__ == "__main__":
    sys.exit(main())
