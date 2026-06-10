"""Tests for CostGuard."""
import pytest

from hellhound.guards.cost import BudgetExceeded, CostGuard


def test_initial_state() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    assert g.spent_usd == 0.0
    assert g.remaining_usd == 10.0


def test_record_increments_spent() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    # Sonnet 4.6: $3/MTok in, $15/MTok out (spec figures)
    g.record(input_tokens=1_000_000, output_tokens=0)
    assert g.spent_usd == pytest.approx(3.0)
    g.record(input_tokens=0, output_tokens=1_000_000)
    assert g.spent_usd == pytest.approx(18.0)


def test_record_with_cached_tokens_cheaper() -> None:
    g = CostGuard(budget_usd=100.0, model="claude-sonnet-4-6")
    g.record(input_tokens=1_000_000, output_tokens=0, cached_input_tokens=900_000)
    # 100k uncached @ $3 + 900k cached @ $0.30 = $0.30 + $0.27 = $0.57
    assert g.spent_usd == pytest.approx(0.57, abs=0.01)


def test_check_under_budget_silent() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    g.record(input_tokens=100, output_tokens=100)
    g.check()  # no exception


def test_check_over_budget_raises() -> None:
    g = CostGuard(budget_usd=0.01, model="claude-sonnet-4-6")
    g.record(input_tokens=1_000_000, output_tokens=0)
    with pytest.raises(BudgetExceeded):
        g.check()


def test_unknown_model_raises() -> None:
    with pytest.raises(KeyError, match="unknown model"):
        CostGuard(budget_usd=10.0, model="claude-omega-99").record(1, 1)


def test_negative_tokens_rejected() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    with pytest.raises(ValueError, match="non-negative"):
        g.record(input_tokens=-1, output_tokens=0)
    with pytest.raises(ValueError, match="non-negative"):
        g.record(input_tokens=0, output_tokens=-1)
    with pytest.raises(ValueError, match="non-negative"):
        g.record(input_tokens=10, output_tokens=0, cached_input_tokens=-1)


def test_will_exceed_false_when_under_budget() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    # 100k in + 50k out under sonnet 4.6 = $0.30 + $0.75 = $1.05
    assert g.will_exceed(input_tokens=100_000, output_tokens=50_000) is False
    assert g.spent_usd == 0.0  # pure function — no mutation


def test_will_exceed_true_when_projected_over() -> None:
    g = CostGuard(budget_usd=1.00, model="claude-sonnet-4-6")
    # 1M in @ $3 = $3 — would exceed $1 budget
    assert g.will_exceed(input_tokens=1_000_000, output_tokens=0) is True
    assert g.spent_usd == 0.0


def test_will_exceed_accounts_for_already_spent() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    g.record(input_tokens=3_000_000, output_tokens=0)  # $9 spent
    # +500k in @ $3 = $1.50 — total $10.50, exceeds
    assert g.will_exceed(input_tokens=500_000, output_tokens=0) is True
    # +200k in @ $3 = $0.60 — total $9.60, OK
    assert g.will_exceed(input_tokens=200_000, output_tokens=0) is False


def test_will_exceed_negative_tokens_rejected() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    with pytest.raises(ValueError, match="non-negative"):
        g.will_exceed(input_tokens=-1, output_tokens=0)


def test_will_exceed_unknown_model_raises() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-omega-99")
    with pytest.raises(KeyError, match="unknown model"):
        g.will_exceed(input_tokens=1, output_tokens=1)


def test_record_cache_write_costs_125_percent_of_normal_input() -> None:
    """Anthropic charges ~1.25x normal input price for cache-creation tokens."""
    g = CostGuard(budget_usd=100.0, model="claude-sonnet-4-6")
    # 1M input, all of which is cache-write. Sonnet input = $3/MTok → write = $3.75
    g.record(
        input_tokens=1_000_000,
        output_tokens=0,
        cache_write_input_tokens=1_000_000,
    )
    assert g.spent_usd == pytest.approx(3.75, abs=0.01)


def test_record_mixed_input_cached_and_cache_write() -> None:
    """1M input split 100k normal + 800k cached + 100k cache-write.
    Sonnet 4.6: $3/MTok in, $0.30/MTok cached, $3.75/MTok cache-write.
    Cost = 100k*$3 + 800k*$0.30 + 100k*$3.75 = $0.30 + $0.24 + $0.375 = $0.915
    """
    g = CostGuard(budget_usd=100.0, model="claude-sonnet-4-6")
    g.record(
        input_tokens=1_000_000,
        output_tokens=0,
        cached_input_tokens=800_000,
        cache_write_input_tokens=100_000,
    )
    assert g.spent_usd == pytest.approx(0.915, abs=0.01)


def test_will_exceed_includes_cache_write() -> None:
    g = CostGuard(budget_usd=1.0, model="claude-sonnet-4-6")
    # 300k cache-write @ $3.75/MTok = $1.125 → exceeds $1 budget
    assert g.will_exceed(
        input_tokens=300_000,
        output_tokens=0,
        cache_write_input_tokens=300_000,
    ) is True


def test_record_negative_cache_write_rejected() -> None:
    g = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    with pytest.raises(ValueError, match="non-negative"):
        g.record(input_tokens=10, output_tokens=0, cache_write_input_tokens=-1)


# --- raise_budget (post-run chat REPL) ---------------------------------


def test_raise_budget_increases_cap() -> None:
    g = CostGuard(budget_usd=5.0, model="claude-sonnet-4-6")
    g.raise_budget(2.5)
    assert g.budget_usd == pytest.approx(7.5)


def test_raise_budget_rejects_zero_or_negative() -> None:
    g = CostGuard(budget_usd=5.0, model="claude-sonnet-4-6")
    with pytest.raises(ValueError, match="positive"):
        g.raise_budget(0.0)
    with pytest.raises(ValueError, match="positive"):
        g.raise_budget(-1.5)
    # Original budget unchanged
    assert g.budget_usd == 5.0


def test_raise_budget_does_not_reset_spent() -> None:
    g = CostGuard(budget_usd=5.0, model="claude-sonnet-4-6")
    g.record(input_tokens=1_000_000, output_tokens=0)  # $3 spent
    spent_before = g.spent_usd
    g.raise_budget(2.0)
    assert g.spent_usd == spent_before
    assert g.budget_usd == pytest.approx(7.0)
