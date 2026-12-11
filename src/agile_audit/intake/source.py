"""Fetch client code into a job workspace and pin it to an exact commit.

Nothing here executes project code. Dependencies are fetched with install scripts disabled;
compiling and running tests happens only inside the sandbox.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

IGNORED_DIRS = {".git", "node_modules", "out", "cache", "artifacts", "cache_forge", "broadcast"}

# forge-std is needed to write exploit tests; projects that do not vendor it get this pinned copy.
FORGE_STD_REPO = "https://github.com/foundry-rs/forge-std"
FORGE_STD_TAG = "v1.9.7"


class IntakeError(Exception):
    """The submission cannot be audited as given (clear message for the client)."""


def _git(*args: str, cwd: Path | None = None, timeout: int = 600) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    if res.returncode != 0:
        raise IntakeError(f"git {' '.join(args[:2])} failed: {res.stderr.strip()[-500:]}")
    return res.stdout.strip()


def parse_spec(spec: str) -> tuple[str, str | None]:
    """'https://github.com/o/r@abc123' -> (url, 'abc123'); local paths pass through."""
    if "://" in spec or spec.startswith("git@"):
        at = spec.rfind("@")
        if at > spec.rfind("/"):
            return spec[:at], spec[at + 1 :]
    return spec, None


def fetch(spec: str, dest: Path) -> str | None:
    """Copy or clone the code into dest. Returns the commit hash when it came from git."""
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    url, ref = parse_spec(spec)
    local = Path(url)
    if local.exists():
        shutil.copytree(
            local,
            dest,
            symlinks=False,
            ignore=shutil.ignore_patterns(*(IGNORED_DIRS - {".git"})),
        )
        if (dest / ".git").exists():
            try:
                return _git("rev-parse", "HEAD", cwd=dest)
            except IntakeError:
                return None
        return None

    _git("clone", "--quiet", "--no-checkout", "--filter=blob:none", url, str(dest))
    _git("checkout", "--quiet", ref or "HEAD", cwd=dest)
    commit = _git("rev-parse", "HEAD", cwd=dest)
    if (dest / ".gitmodules").exists():
        _git("submodule", "update", "--init", "--recursive", "--depth", "1", cwd=dest, timeout=1200)
    return commit


def _uses_modern_yarn(root: Path) -> bool:
    if (root / ".yarnrc.yml").exists():
        return True
    try:
        pm = json.loads((root / "package.json").read_text()).get("packageManager", "")
    except (OSError, ValueError):
        return False
    return pm.startswith("yarn@") and not pm.startswith("yarn@1")


def install_js_dependencies(root: Path) -> str | None:
    """Install node packages with lifecycle scripts disabled. Returns the command used.

    Tries the project's own package manager first, then falls back to plain npm, since
    only the Solidity sources in node_modules matter here.
    """
    if not (root / "package.json").exists() or (root / "node_modules").exists():
        return None
    attempts: list[list[str]] = []
    with tempfile.TemporaryDirectory() as cache:
        if (root / "yarn.lock").exists() and not _uses_modern_yarn(root) and shutil.which("yarn"):
            attempts.append(
                [
                    "yarn",
                    "install",
                    "--frozen-lockfile",
                    "--ignore-scripts",
                    "--non-interactive",
                    "--cache-folder",
                    cache,
                ]
            )
        elif (root / "pnpm-lock.yaml").exists() and shutil.which("pnpm"):
            attempts.append(["pnpm", "install", "--frozen-lockfile", "--ignore-scripts"])
        elif (root / "package-lock.json").exists():
            attempts.append(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"])
        attempts.append(
            [
                "npm",
                "install",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--legacy-peer-deps",
                "--cache",
                cache,
            ]
        )
        if shutil.which("npm") is None:
            raise IntakeError("npm is needed to install this project's dependencies")
        errors = []
        for cmd in attempts:
            res = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=1500)
            if res.returncode == 0:
                return " ".join(cmd[:2])
            errors.append(f"{' '.join(cmd[:2])}: {(res.stderr or res.stdout).strip()[-400:]}")
            shutil.rmtree(root / "node_modules", ignore_errors=True)
    raise IntakeError("dependency install failed: " + " | ".join(errors))


def forge_std_cache() -> Path:
    cache = Path.home() / ".cache" / "agile-audit" / f"forge-std-{FORGE_STD_TAG}"
    if not (cache / "src" / "Test.sol").exists():
        if cache.exists():
            shutil.rmtree(cache)
        cache.parent.mkdir(parents=True, exist_ok=True)
        _git(
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--branch",
            FORGE_STD_TAG,
            FORGE_STD_REPO,
            str(cache),
        )
        shutil.rmtree(cache / ".git", ignore_errors=True)
    return cache


def ensure_forge_std(root: Path) -> Path:
    """Make sure forge-std is importable from the project; returns its directory."""
    for candidate in [root / "lib" / "forge-std", root / "node_modules" / "forge-std"]:
        if (candidate / "src" / "Test.sol").exists():
            return candidate
    target = root / "lib" / "forge-std"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(forge_std_cache(), target)
    return target
