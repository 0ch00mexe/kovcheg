"""Unified entrypoint for Kovcheg: launches GUI when called without arguments, CLI otherwise."""

from __future__ import annotations

import sys

from .cli import run_cli


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        return run_cli(args)

    from .ui.app import launch_gui

    return launch_gui()


if __name__ == "__main__":
    raise SystemExit(main())
