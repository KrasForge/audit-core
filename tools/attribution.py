#!/usr/bin/env python3
"""``audit-core attribution`` without installing the console script.

    python tools/attribution.py <audit-output directory or a folder of them> ...
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.argv[1:1] = ["attribution"]
    main()
