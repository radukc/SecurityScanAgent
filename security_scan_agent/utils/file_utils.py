from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from ..models.enums import Language

EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    "site-packages",
    ".idea",
    ".vscode",
    ".tox",
    "coverage",
    ".coverage",
}

EXTENSION_TO_LANGUAGE = {
    ".py": Language.PYTHON,
    ".js": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".java": Language.JAVA,
}

DEPENDENCY_MANIFESTS = {
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-test.txt",
    "requirements-prod.txt",
    "package.json",
    "pom.xml",
    "setup.py",
    "Pipfile",
    "pyproject.toml",
}


def discover_files(root: Path) -> Tuple[List[Path], List[Path]]:
    """Walk *root* and return (source_files, manifest_files).

    Skips EXCLUDED_DIRS entirely for efficiency.
    """
    source_files: List[Path] = []
    manifest_files: List[Path] = []

    for path in _walk(root):
        if path.name in DEPENDENCY_MANIFESTS:
            manifest_files.append(path)
        elif path.suffix.lower() in EXTENSION_TO_LANGUAGE:
            source_files.append(path)

    return source_files, manifest_files


def _walk(root: Path):
    """Yield all files under root, skipping excluded directories."""
    for item in root.iterdir():
        if item.is_dir():
            if item.name in EXCLUDED_DIRS:
                continue
            yield from _walk(item)
        elif item.is_file():
            yield item


def detect_language(file_path: Path) -> Language:
    return EXTENSION_TO_LANGUAGE.get(file_path.suffix.lower(), Language.UNKNOWN)
