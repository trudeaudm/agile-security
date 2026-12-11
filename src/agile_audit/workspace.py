"""Copies of the prepared project, so parallel and independent runs never share files."""

from __future__ import annotations

import shutil
from pathlib import Path

POC_DIR = "test/agile-poc"
_SKIP = {".agile", ".git"}


def clone_workspace(src: Path, dst: Path) -> Path:
    """Full copy (no hard links: code running in one copy must not be able to touch another).

    Build caches are copied too, so the clone does not recompile from scratch.
    """
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)

    def ignore(directory: str, names: list[str]) -> set[str]:
        rel = Path(directory).relative_to(src)
        skip = {n for n in names if n in _SKIP and rel == Path(".")}
        if rel.as_posix() == POC_DIR.split("/")[0]:
            skip |= {n for n in names if n == POC_DIR.split("/")[1]}
        return skip

    shutil.copytree(src, dst, symlinks=True, ignore=ignore)
    return dst
