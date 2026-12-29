#!/usr/bin/env python3
"""Print the description of a release: its CHANGELOG.md section and how to install it."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    version = sys.argv[1]
    changelog = (ROOT / "CHANGELOG.md").read_text("utf-8")
    section = re.search(rf"^## {re.escape(version)} .*?\n(.*?)(?=^## |\Z)", changelog, re.M | re.S)
    if not section:
        sys.exit(f"CHANGELOG.md has no section for {version}")
    install = (ROOT / ".github/release-install.md").read_text("utf-8").replace("{version}", version)
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print(section[1].strip() + "\n\n" + install.strip())


if __name__ == "__main__":
    main()
