#!/usr/bin/env python3
"""Write a `project.yml` copy with the TunnelExtension blocks removed.

XcodeGen has no conditional targets, so free-ID builds (which cannot use the
Network Extension entitlement) strip the marked target/dependency before
generating the Xcode project. Usage:

    strip_tunnel.py project.yml .project.free.yml
"""

from __future__ import annotations

import sys
from pathlib import Path

BEGIN_DEPENDENCY = "# <tunnel-extension-dependency>"
END_DEPENDENCY = "# </tunnel-extension-dependency>"
BEGIN_TARGET = "# <tunnel-extension-target>"
END_TARGET = "# </tunnel-extension-target>"


def strip_block(lines: list[str], begin: str, end: str) -> list[str]:
    kept: list[str] = []
    skipping = False
    for line in lines:
        marker = line.strip()
        if marker == begin:
            skipping = True
            continue
        if marker == end:
            skipping = False
            continue
        if not skipping:
            kept.append(line)
    return kept


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2

    source = Path(sys.argv[1])
    destination = Path(sys.argv[2])
    lines = source.read_text(encoding="utf-8").splitlines(keepends=True)
    lines = strip_block(lines, BEGIN_DEPENDENCY, END_DEPENDENCY)
    lines = strip_block(lines, BEGIN_TARGET, END_TARGET)
    destination.write_text("".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
