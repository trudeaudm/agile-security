"""Code intake: fetch, pin, size and scope the code before any paid work happens."""

from __future__ import annotations

from pathlib import Path

from ..models import ProjectInfo
from ..tiers import Tier, smallest_tier_for
from .project import analyze, prepare_for_foundry
from .source import IntakeError, ensure_forge_std, fetch, install_js_dependencies

__all__ = ["IntakeError", "TierMismatch", "intake", "check_tier"]


class TierMismatch(IntakeError):
    def __init__(self, nsloc: int, tier: Tier, suggestion: Tier | None):
        self.nsloc, self.tier, self.suggestion = nsloc, tier, suggestion
        if suggestion:
            msg = (
                f"{nsloc} nSLOC is over the {tier.display_name} cap of {tier.max_nsloc}; "
                f"the {suggestion.display_name} tier fits"
            )
        else:
            msg = f"{nsloc} nSLOC is over every tier's cap; this needs a custom quote"
        super().__init__(msg)


def check_tier(info: ProjectInfo, tier: Tier) -> None:
    if info.nsloc > tier.max_nsloc:
        raise TierMismatch(info.nsloc, tier, smallest_tier_for(info.nsloc))


def intake(
    spec: str,
    workspace: Path,
    scope: list[str] | None = None,
    install_deps: bool = True,
    subdir: str | None = None,
) -> ProjectInfo:
    """Fetch the code into workspace and describe it. Executes no project code.

    subdir: the project root inside the repository, for monorepos.
    """
    commit = fetch(spec, Path(workspace))
    workspace = Path(workspace) / subdir if subdir else Path(workspace)
    if not workspace.is_dir():
        raise IntakeError(f"{subdir} is not a folder in the repository")
    if install_deps:
        install_js_dependencies(workspace)
    info = analyze(workspace, scope=scope, commit=commit, origin=spec)
    prepare_for_foundry(workspace, info)
    ensure_forge_std(workspace)
    return info
