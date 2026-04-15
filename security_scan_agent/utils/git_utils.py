from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

_GITHUB_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/[\w\-\.]+/[\w\-\.]+(?:\.git)?/?$",
    re.IGNORECASE,
)

_GIT_URL_RE = re.compile(
    r"^(?:https?://|git@|ssh://git@)",
    re.IGNORECASE,
)


def is_remote_url(target: str) -> bool:
    return bool(_GIT_URL_RE.match(target.strip()))


def is_github_url(target: str) -> bool:
    return bool(_GITHUB_URL_RE.match(target.strip()))


def clone_repo(url: str, timeout: int = 120) -> Path:
    """Clone *url* with --depth=1 into a temporary directory.

    Returns the path to the cloned repository root.
    The caller is responsible for calling ``cleanup_clone`` when finished.

    Raises RuntimeError on failure.
    """
    tmp_parent = Path(tempfile.mkdtemp(prefix="security_scan_"))
    repo_dir = tmp_parent / "repo"

    try:
        subprocess.run(
            ["git", "clone", "--depth=1", "--single-branch", url, str(repo_dir)],
            check=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp_parent, ignore_errors=True)
        raise RuntimeError(f"git clone timed out after {timeout}s for: {url}")
    except subprocess.CalledProcessError as exc:
        shutil.rmtree(tmp_parent, ignore_errors=True)
        stderr = exc.stderr.decode(errors="replace") if exc.stderr else ""
        raise RuntimeError(f"git clone failed: {stderr}")
    except FileNotFoundError:
        shutil.rmtree(tmp_parent, ignore_errors=True)
        raise RuntimeError(
            "git executable not found. Please install Git and ensure it is on your PATH."
        )

    return repo_dir


def cleanup_clone(repo_dir: Path) -> None:
    """Remove the temporary directory created by clone_repo."""
    parent = repo_dir.parent
    shutil.rmtree(parent, ignore_errors=True)
