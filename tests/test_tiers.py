from agile_audit.models import Severity
from agile_audit.tiers import all_tiers, load_tier, smallest_tier_for


def test_tiers_load_and_match_decisions():
    starter, standard, deep = all_tiers()
    assert (starter.price_usd, starter.turnaround_hours, starter.max_nsloc) == (99, 2, 1000)
    assert (standard.price_usd, standard.turnaround_hours, standard.max_nsloc) == (499, 24, 4000)
    assert (deep.price_usd, deep.turnaround_hours, deep.max_nsloc) == (2499, 72, 12000)
    assert starter.spend_cap_usd == 25
    assert not starter.fuzzing.enabled
    assert starter.poc.threshold == Severity.HIGH
    assert "sonnet" in starter.models.hunter


def test_smallest_tier():
    assert smallest_tier_for(900).name == "starter"
    assert smallest_tier_for(4000).name == "standard"
    assert smallest_tier_for(12001) is None


def test_load_unknown_tier():
    import pytest

    with pytest.raises(ValueError):
        load_tier("platinum")
