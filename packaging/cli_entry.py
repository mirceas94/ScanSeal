"""Standalone console entry point for scanseal-cli.exe.

Supports both `scanseal-cli scan --source .` and `scanseal-cli --source .` (as well as `--help`).
"""
import os
import sys

if not getattr(sys, "frozen", False):
    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _root not in sys.path:
        sys.path.insert(0, _root)


def main() -> int:
    argv = sys.argv[1:]
    if argv[:1] == ["scan"]:
        argv = argv[1:]
    from backend.cli import main as cli_main
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
