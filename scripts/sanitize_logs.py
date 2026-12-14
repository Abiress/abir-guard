#!/usr/bin/env python3
"""Sanitize local filesystem paths out of committed SECURITY_TEST_LOGS files."""

from __future__ import annotations

from pathlib import Path


def sanitize_directory(logs_dir: Path, repo_root: Path, home_dir: Path) -> int:
    changed = 0
    repo_str = str(repo_root.resolve())
    home_str = str(home_dir.resolve())
    for path in sorted(logs_dir.glob("*.log")):
        orig = path.read_text(encoding="utf-8", errors="replace")
        cleaned = orig.replace(repo_str, "<REPO_ROOT>").replace(home_str, "<HOME>")
        if cleaned != orig:
            path.write_text(cleaned, encoding="utf-8")
            changed += 1
    return changed


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    updated = sanitize_directory(root / "SECURITY_TEST_LOGS", root, Path.home())
    print(f"Sanitized {updated} log file(s) in SECURITY_TEST_LOGS/")
