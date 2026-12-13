"""Allow `python -m safari_auditor` as an entry point."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
