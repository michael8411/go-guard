"""
GoGuard Project Scaffolder
===========================
Creates the full project directory structure with empty files.

    python scaffold_goguard.py

Run this in the directory where you want the goguard/ folder created.
"""

import os

PROJECT = "goguard"

FILES = [
    "cmd/goguard/main.go",
    "internal/engine/engine.go",
    "internal/engine/detector.go",
    "internal/engine/engine_test.go",
    "internal/signature/signatures.go",
    "internal/signature/matcher.go",
    "internal/signature/matcher_test.go",
    "internal/heuristics/heuristics.go",
    "internal/heuristics/heuristics_test.go",
    "internal/yara/yara.go",
    "internal/yara/rules/.gitkeep",
    "internal/yara/yara_test.go",
    "internal/fileutil/hash.go",
    "internal/fileutil/walk.go",
    "internal/fileutil/fileutil_test.go",
    "internal/quarantine/quarantine.go",
    "internal/report/report.go",
    "config/config.go",
    "go.mod",
    "Makefile",
    ".gitignore",
]


def main():
    for filepath in FILES:
        full_path = os.path.join(PROJECT, filepath)
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        open(full_path, "w").close()
        print(f"  created  {full_path}")

    print(f"\nDone. {len(FILES)} files created in {PROJECT}/")


if __name__ == "__main__":
    main()
