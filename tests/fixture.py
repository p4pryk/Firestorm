"""Compatibility entry point: the fixture now ships as ``firestorm.fixture``."""

from firestorm.fixture import Handler, fixture, main

__all__ = ["Handler", "fixture", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
