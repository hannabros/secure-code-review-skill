#!/usr/bin/env python3
"""Git-aware source inventory helpers for secure-code-review."""

from __future__ import annotations

import subprocess
from pathlib import Path


LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".pyi": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".m": "objective-c",
    ".mm": "objective-c",
    ".swift": "swift",
    ".rb": "ruby",
    ".php": "php",
    ".scala": "scala",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".sql": "sql",
    ".html": "markup",
    ".htm": "markup",
    ".vue": "vue",
    ".svelte": "svelte",
    ".yaml": "configuration",
    ".yml": "configuration",
    ".json": "configuration",
    ".toml": "configuration",
    ".xml": "configuration",
    ".ini": "configuration",
    ".cfg": "configuration",
    ".conf": "configuration",
    ".properties": "configuration",
    ".md": "documentation",
    ".txt": "documentation",
}

LANGUAGE_BY_NAME = {
    "Dockerfile": "container",
    "Containerfile": "container",
    "Makefile": "build",
    "Pipfile": "configuration",
    "Gemfile": "configuration",
    "Procfile": "configuration",
    ".env": "configuration",
    "requirements.txt": "configuration",
    "pyproject.toml": "configuration",
    "package.json": "configuration",
    "package-lock.json": "configuration",
    "go.mod": "configuration",
    "Cargo.toml": "configuration",
}


def language_for_path(path: Path | str) -> str:
    value = Path(path)
    return LANGUAGE_BY_NAME.get(value.name, LANGUAGE_BY_SUFFIX.get(value.suffix.lower(), "other"))


def git_root(path: Path) -> Path | None:
    anchor = path if path.is_dir() else path.parent
    try:
        result = subprocess.run(
            ["git", "-C", str(anchor), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    root = Path(result.stdout.strip()).resolve()
    return root if root.is_dir() else None


def git_reviewable_files(root: Path) -> set[Path] | None:
    try:
        result = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return {
        root / item.decode("utf-8", errors="surrogateescape")
        for item in result.stdout.split(b"\0")
        if item
    }


def is_within(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def reviewable_files(paths) -> list[Path]:
    git_files_by_root: dict[Path, set[Path] | None] = {}
    selected_files: set[Path] = set()
    for raw in paths:
        supplied = Path(raw)
        if supplied.is_symlink():
            continue
        path = supplied.resolve()
        root = git_root(path)
        if root is not None and root not in git_files_by_root:
            git_files_by_root[root] = git_reviewable_files(root)

        if root is not None and git_files_by_root[root] is not None:
            candidates = git_files_by_root[root]
            if path.is_file():
                scoped = [path] if path in candidates else []
            elif path.is_dir():
                scoped = (candidate for candidate in candidates if is_within(candidate, path))
            else:
                scoped = []
        elif path.is_file():
            scoped = [path]
        elif path.is_dir():
            scoped = path.rglob("*")
        else:
            scoped = []

        for candidate in scoped:
            if candidate.is_file() and not candidate.is_symlink() and ".git" not in candidate.parts:
                selected_files.add(candidate)
    return sorted(selected_files)


def language_inventory(paths) -> dict[str, list[Path]]:
    inventory: dict[str, list[Path]] = {}
    for path in reviewable_files(paths):
        language = language_for_path(path)
        inventory.setdefault(language, []).append(path)
    return inventory
