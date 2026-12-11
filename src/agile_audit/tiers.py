"""Tier configuration: one TOML file per tier in config/tiers/.

The tier sets how much work each stage may do. The pipeline code is identical for every tier.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel

from .models import Severity

TIER_ORDER = ["starter", "standard", "deep"]


class Models(BaseModel):
    context: str
    hunter: str
    triage: str
    poc: str
    # Used when the poc model declines a turn and the API's own fallback did not take over.
    poc_fallback: str | None = None
    critic: str
    report: str


class Hunters(BaseModel):
    lenses: list[str]
    passes: int = 1
    max_turns: int = 30
    effort: str = "high"


class Poc(BaseModel):
    threshold: Severity
    max_attempts: int = 3
    max_candidates: int = 10


class Fuzzing(BaseModel):
    enabled: bool = False
    duration_minutes: int = 0


class Critic(BaseModel):
    enabled: bool = True


class Tier(BaseModel):
    name: str
    display_name: str
    price_usd: int
    turnaround_hours: float
    max_nsloc: int
    spend_cap_usd: float
    models: Models
    hunters: Hunters
    poc: Poc
    fuzzing: Fuzzing = Fuzzing()
    critic: Critic = Critic()


def config_dir() -> Path:
    env = os.environ.get("AGILE_CONFIG_DIR")
    if env:
        return Path(env) / "tiers"
    return Path(__file__).resolve().parents[2] / "config" / "tiers"


def load_tier(name: str) -> Tier:
    path = config_dir() / f"{name}.toml"
    if not path.exists():
        raise ValueError(f"unknown tier {name!r}; expected one of {', '.join(TIER_ORDER)}")
    with path.open("rb") as f:
        return Tier.model_validate(tomllib.load(f))


def all_tiers() -> list[Tier]:
    return [load_tier(n) for n in TIER_ORDER]


def smallest_tier_for(nsloc: int) -> Tier | None:
    """The cheapest tier whose size cap fits the code, or None if it needs a custom quote."""
    for tier in all_tiers():
        if nsloc <= tier.max_nsloc:
            return tier
    return None
