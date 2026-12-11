"""Per-job AI spend cap. Every model call is charged here; stages stop when it runs out."""

from __future__ import annotations

import threading
from collections import defaultdict
from contextlib import contextmanager


class StageLimit(Exception):
    """A stage must stop starting new work (out of money or out of time)."""


class BudgetExceeded(StageLimit):
    pass


class TimeUp(StageLimit):
    pass


class Budget:
    def __init__(self, cap_usd: float):
        self.cap_usd = cap_usd
        self.spent_usd = 0.0
        self.by_tag: dict[str, float] = defaultdict(float)
        self._lock = threading.Lock()
        self.floor_usd = 0.0  # money held back for later stages

    @property
    def remaining(self) -> float:
        return max(0.0, self.cap_usd - self.spent_usd)

    def charge(self, cost: float, tag: str = "") -> None:
        with self._lock:
            self.spent_usd += cost
            self.by_tag[tag.split(":")[0] or "other"] += cost

    def ensure(self, reserve_usd: float = 0.0, what: str = "model call") -> None:
        """Raise before starting work that the remaining budget cannot cover."""
        if self.remaining <= max(reserve_usd, self.floor_usd):
            raise BudgetExceeded(
                f"spend cap ${self.cap_usd:.2f} reached (${self.spent_usd:.2f} spent, "
                f"${self.floor_usd:.2f} held for later stages) before {what}"
            )

    @contextmanager
    def hold_back(self, fraction_of_cap: float):
        """Within this block, stop once only `fraction_of_cap` of the cap is left."""
        prev = self.floor_usd
        self.floor_usd = self.cap_usd * fraction_of_cap
        try:
            yield
        finally:
            self.floor_usd = prev

    def summary(self) -> dict:
        return {
            "cap_usd": self.cap_usd,
            "spent_usd": round(self.spent_usd, 4),
            "by_stage": {k: round(v, 4) for k, v in sorted(self.by_tag.items())},
        }
