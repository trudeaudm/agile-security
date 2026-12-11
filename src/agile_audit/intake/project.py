"""Understand a fetched project: framework, sources, scope, size and a content hash."""

from __future__ import annotations

import fnmatch
import hashlib
import tomllib
from pathlib import Path

from ..models import ProjectInfo
from .nsloc import count_nsloc, solc_pragmas
from .source import IGNORED_DIRS, IntakeError

EXCLUDED_PARTS = {"test", "tests", "mock", "mocks", "script", "scripts", "lib", "node_modules"}
POC_DIR = "test/agile-poc"


def _foundry_profile(root: Path) -> dict:
    try:
        with (root / "foundry.toml").open("rb") as f:
            return tomllib.load(f).get("profile", {}).get("default", {})
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def detect_framework(root: Path) -> str:
    if (root / "foundry.toml").exists():
        return "foundry"
    if any((root / f"hardhat.config.{ext}").exists() for ext in ("js", "ts", "cjs", "mjs")):
        return "hardhat"
    return "plain"


def source_dirs(root: Path, framework: str) -> list[str]:
    if framework == "foundry":
        src = _foundry_profile(root).get("src", "src")
        return [src] if (root / src).is_dir() else ["."]
    if framework == "hardhat" and (root / "contracts").is_dir():
        return ["contracts"]
    for d in ("src", "contracts"):
        if (root / d).is_dir():
            return [d]
    return ["."]


def _walk_sol(root: Path, start: Path):
    for path in sorted(start.rglob("*.sol")):
        rel = path.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        yield rel


def default_scope(root: Path, dirs: list[str]) -> list[str]:
    files: list[str] = []
    for d in dirs:
        for rel in _walk_sol(root, root / d):
            parts = {p.lower() for p in rel.parts[:-1]}
            name = rel.name
            if parts & EXCLUDED_PARTS or name.endswith((".t.sol", ".s.sol")):
                continue
            if name.lower().startswith("mock") or "Mock" in name:
                continue
            files.append(rel.as_posix())
    return files


def read_scope_file(root: Path) -> list[str] | None:
    """Contest repos often list in-scope files in scope.txt; honour it when present."""
    path = root / "scope.txt"
    if not path.exists():
        return None
    out = []
    for line in path.read_text().splitlines():
        line = line.strip().lstrip("./")
        if line and not line.startswith("#") and line.endswith(".sol"):
            out.append(line)
    return out or None


def resolve_scope(root: Path, dirs: list[str], patterns: list[str] | None) -> list[str]:
    if not patterns:
        patterns = read_scope_file(root)
    if not patterns:
        return default_scope(root, dirs)
    all_files = [rel.as_posix() for rel in _walk_sol(root, root)]
    picked = []
    for f in all_files:
        if any(
            f == p or fnmatch.fnmatch(f, p) or f.startswith(p.rstrip("/") + "/") for p in patterns
        ):
            picked.append(f)
    missing = [p for p in patterns if not any("*" in p or f.startswith(p) for f in picked)]
    if missing:
        raise IntakeError(f"scope entries not found in the code: {', '.join(missing[:5])}")
    return picked


def code_hash(root: Path) -> str:
    """Hash of every file the job could read (dependencies included, build output excluded)."""
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if not path.is_file() or any(p in IGNORED_DIRS for p in rel.parts):
            continue
        if rel.as_posix().startswith(POC_DIR):
            continue
        h.update(rel.as_posix().encode() + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def scope_hash(root: Path, files: list[str]) -> str:
    h = hashlib.sha256()
    for rel in files:
        h.update(rel.encode() + b"\0" + hashlib.sha256((root / rel).read_bytes()).digest())
    return h.hexdigest()


def analyze(
    root: Path,
    scope: list[str] | None = None,
    commit: str | None = None,
    origin: str | None = None,
) -> ProjectInfo:
    root = Path(root).resolve()
    if not root.is_dir():
        raise IntakeError(f"{root} is not a directory")
    framework = detect_framework(root)
    dirs = source_dirs(root, framework)
    in_scope = resolve_scope(root, dirs, scope)
    if not in_scope:
        raise IntakeError("no Solidity files found in scope")
    by_file: dict[str, int] = {}
    pragmas: set[str] = set()
    for rel in in_scope:
        text = (root / rel).read_text(errors="replace")
        by_file[rel] = count_nsloc(text)
        pragmas.update(solc_pragmas(text))
    has_tests = (
        any(root.glob("test/**/*.t.sol"))
        or any(root.glob("test/**/*.js"))
        or any(root.glob("test/**/*.ts"))
    )
    return ProjectInfo(
        root=str(root),
        framework=framework,
        source_dirs=dirs,
        in_scope=in_scope,
        nsloc=sum(by_file.values()),
        nsloc_by_file=by_file,
        code_hash=code_hash(root),
        scope_hash=scope_hash(root, in_scope),
        solc_versions=sorted(pragmas),
        has_tests=has_tests,
        commit=commit,
        origin=origin,
    )


FOUNDRY_OVERLAY = """\
# Written by Agile Security so exploit tests can run with Foundry on a {framework} project.
[profile.default]
src = "{src}"
test = "test"
out = "out-agile"
cache_path = "cache-agile"
libs = ["node_modules", "lib"]
ffi = false
"""


def prepare_for_foundry(root: Path, info: ProjectInfo) -> bool:
    """Give a non-Foundry project a foundry.toml so PoCs can run. Returns True if written."""
    if info.framework == "foundry":
        return False
    (root / "foundry.toml").write_text(
        FOUNDRY_OVERLAY.format(framework=info.framework, src=info.source_dirs[0])
    )
    return True
