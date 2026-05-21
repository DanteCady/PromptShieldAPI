#!/usr/bin/env python3
"""Bump rules_version after threat-intel / detector pack updates."""

import re
import sys
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / "app" / "core" / "config.py"
CHANGELOG = Path(__file__).resolve().parent.parent / "docs" / "rules-changelog.md"


def bump_patch(version: str) -> str:
    parts = version.split(".")
    if len(parts) == 3 and parts[-1].isdigit():
        parts[-1] = str(int(parts[-1]) + 1)
        return ".".join(parts)
    return version


def main() -> int:
    text = CONFIG.read_text(encoding="utf-8")
    match = re.search(r'rules_version: str = "([^"]+)"', text)
    if not match:
        print("rules_version not found in config.py", file=sys.stderr)
        return 1
    old = match.group(1)
    new = bump_patch(old)
    text = text.replace(f'rules_version: str = "{old}"', f'rules_version: str = "{new}"', 1)
    CONFIG.write_text(text, encoding="utf-8")
    entry = f"\n## {new}\n\n- Threat intel / detector pack update (automated bump).\n"
    if CHANGELOG.exists():
        CHANGELOG.write_text(CHANGELOG.read_text(encoding="utf-8") + entry, encoding="utf-8")
    else:
        CHANGELOG.write_text(f"# Rules changelog\n{entry}", encoding="utf-8")
    print(f"Bumped rules_version: {old} -> {new}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
