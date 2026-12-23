#!/usr/bin/env python3
"""1.15.0 -- record where each installed add-on came from (ADR 0049).

From this release on an upgrade or a rollback does not move an add-on to another source, and
a confirmed add-on starts only with the content that was confirmed. Both need a record of the
add-ons that are already installed. None of them is asked for a confirmation here.

Re-runnable: an add-on that has a record keeps it. An add-on that cannot be recorded is left
out and named; it is recorded by its next `addon upgrade`. Nothing here stops the upgrade.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from lib import addon_names


def main() -> int:
    config_dir = Path(os.environ["PAPAIA_CONFIG_DIR"])
    repo_root = Path(os.environ["PAPAIA_REPO_ROOT"])
    try:
        recorded, skipped = addon_names.record_installed(config_dir, repo_root)
    except addon_names.NamesError as exc:
        print(f"WARNING: the source of the installed add-ons is not recorded: {exc}",
              file=sys.stderr)
        return 0
    for name in recorded:
        print(f"Recorded the source of add-on {name}.")
    for name, why in skipped:
        print(f"WARNING: the source of add-on {name} is not recorded: {why}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
