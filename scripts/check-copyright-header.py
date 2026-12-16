#!/usr/bin/env python3
# Copyright 2026 Circle Internet Group, Inc. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Verify Circle's Apache-2.0 copyright header on .sol, .py, and .sh files."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
EXCLUDED_DIRS = {".git", ".github", "build", "cache", "lib", "node_modules", "out"}
BODY = [
    "Copyright YYYY Circle Internet Group, Inc. All rights reserved.",
    "",
    "SPDX-License-Identifier: Apache-2.0",
    "",
    'Licensed under the Apache License, Version 2.0 (the "License");',
    "you may not use this file except in compliance with the License.",
    "You may obtain a copy of the License at",
    "",
    "    http://www.apache.org/licenses/LICENSE-2.0",
    "",
    "Unless required by applicable law or agreed to in writing, software",
    'distributed under the License is distributed on an "AS IS" BASIS,',
    "WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.",
    "See the License for the specific language governing permissions and",
    "limitations under the License.",
]
EXPECTED = {
    ".sol": ["/**"] + [f" * {line}".rstrip() for line in BODY] + [" */"],
    ".py": [f"# {line}".rstrip() for line in BODY],
    ".sh": [f"# {line}".rstrip() for line in BODY],
}
YEAR_RE = re.compile(
    r"^( \* |# )Copyright \d{4}(?:-\d{4})? (Circle Internet Group, Inc\. All rights reserved\.)$"
)
CONFIDENTIAL = "Circle Internet Group, Inc. " + "CONFIDENTIAL"


def is_excluded(path: Path) -> bool:
    try:
        rel = path.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return False
    return bool(rel.parts) and rel.parts[0] in EXCLUDED_DIRS


def check_file(path: Path) -> str | None:
    if path.suffix not in EXPECTED or is_excluded(path):
        return None
    if not path.is_file():
        return f"file not found: {path}"
    text = path.read_text(encoding="utf-8")
    if CONFIDENTIAL in text:
        return f"proprietary CONFIDENTIAL header found: {path}"
    lines = text.splitlines()
    start = 1 if path.suffix != ".sol" and lines[:1] and lines[0].startswith("#!") else 0
    expected = EXPECTED[path.suffix]
    actual = [YEAR_RE.sub(r"\1Copyright YYYY \2", line) for line in lines[start : start + len(expected)]]
    if actual != expected:
        return f"missing or non-standard Apache-2.0 copyright header: {path}"
    return None


def iter_repo_files() -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "--", "*.sol", "*.py", "*.sh"],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        proc = None
    if proc is not None and proc.returncode == 0:
        return [REPO_ROOT / line for line in proc.stdout.splitlines() if line]
    paths: list[Path] = []
    for root, dirs, filenames in os.walk(REPO_ROOT):
        root_path = Path(root)
        if root_path == REPO_ROOT:
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        else:
            dirs.sort()
        for name in sorted(filenames):
            path = root_path / name
            if path.suffix in EXPECTED:
                paths.append(path)
    return paths


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Circle's Apache-2.0 copyright header on .sol, .py, and .sh files."
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Files to check (defaults to all tracked .sol, .py, and .sh files).",
    )
    args = parser.parse_args(argv)
    paths = [Path(f) for f in args.files] if args.files else iter_repo_files()

    errors = [err for path in paths if (err := check_file(path)) is not None]
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
