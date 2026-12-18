"""Allow running cspgap via python3 -m cspgap."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
