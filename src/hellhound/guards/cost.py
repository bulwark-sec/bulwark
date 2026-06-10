"""CostGuard: token accounting and hard budget cap."""
from dataclasses import dataclass, field

# Prices per 1M tokens (early 2026 reference; update as providers change).
# Tuple is (input, output, cached_input). Cached input is ~10% of input for
# Anthropic. Cache writes (5-min ephemeral) cost ~1.25x normal input across
# Anthropic models — see _CACHE_WRITE_MULTIPLIER below.
PRICING_USD_PER_MTOK: dict[str, tuple[float, float, float]] = {
    "claude-sonnet-4-6": (3.0, 15.0, 0.30),
    "claude-sonnet-4-7": (3.0, 15.0, 0.30),
    "claude-opus-4-7": (15.0, 75.0, 1.50),
    "claude-opus-4-8": (15.0, 75.0, 1.50),
    "claude-haiku-4-5": (1.0, 5.0, 0.10),
    # DeepSeek V4 split into two SKUs in 2026. Pro is the smarter model
    # (RS-class tool calling); Flash is the budget tier (~10x cheaper).
    # Pricing here is FULL TARIFF — DeepSeek runs a -75% promo on Pro
    # which is not encoded so the budget guard stays conservative when
    # the promo ends.
    "deepseek-v4-pro": (1.74, 3.48, 0.0145),
    "deepseek-v4-flash": (0.14, 0.28, 0.0028),
    # Legacy alias kept for backward-compat — points at the Pro pricing.
    # New engagements should select pro/flash explicitly.
    "deepseek-v4": (1.74, 3.48, 0.0145),
    "glm-5.1": (0.50, 1.50, 0.05),
    "kimi-k2.6": (0.50, 2.00, 0.10),
    # Kimi for Coding alias — points at the latest underlying model.
    # Same pricing tier as kimi-k2.6 in early 2026; update when Moonshot
    # publishes a separate price sheet.
    "kimi-for-coding": (0.50, 2.00, 0.10),
}

# Anthropic charges ~1.25x normal input price for the FIRST call that writes
# a prompt-caching block (5-minute ephemeral TTL). Non-Anthropic providers
# may differ; this is a defensible default and matches the cache-write tier
# documented in the claude-api skill (shared/prompt-caching.md).
_CACHE_WRITE_MULTIPLIER = 1.25


class BudgetExceeded(Exception):  # noqa: N818
    """Raised when cumulative spend exceeds the configured budget."""


@dataclass
class CostGuard:
    budget_usd: float
    model: str
    spent_usd: float = field(default=0.0, init=False)

    @property
    def remaining_usd(self) -> float:
        return max(0.0, self.budget_usd - self.spent_usd)

    def _cost_of(
        self,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int,
        cache_write_input_tokens: int,
    ) -> float:
        """USD cost of one call. ``input_tokens`` is the GRAND TOTAL (all input
        the model saw, incl. cache reads + writes); the cache portions are
        netted out and re-priced at their own tiers. Single source of truth for
        both record() and will_exceed() so the two can never drift apart.
        """
        if (
            input_tokens < 0
            or output_tokens < 0
            or cached_input_tokens < 0
            or cache_write_input_tokens < 0
        ):
            raise ValueError("token counts must be non-negative")
        if self.model not in PRICING_USD_PER_MTOK:
            raise KeyError(f"unknown model: {self.model}")
        in_price, out_price, cache_price = PRICING_USD_PER_MTOK[self.model]
        # Tokens billed at normal input price = total minus what's been
        # accounted for elsewhere (cached reads + cache writes).
        uncached = max(0, input_tokens - cached_input_tokens - cache_write_input_tokens)
        return (
            uncached * in_price / 1_000_000
            + cached_input_tokens * cache_price / 1_000_000
            + cache_write_input_tokens * in_price * _CACHE_WRITE_MULTIPLIER / 1_000_000
            + output_tokens * out_price / 1_000_000
        )

    def record(
        self,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
        cache_write_input_tokens: int = 0,
    ) -> None:
        """Accumulate cost for one LLM call into spent_usd.

        ``input_tokens`` is the grand total of all input the model saw.
        ``cached_input_tokens`` are bytes served FROM cache (~0.1x).
        ``cache_write_input_tokens`` are bytes WRITTEN to cache on this call
        (~1.25x normal input). Both are netted out of the input count and
        re-priced; the remainder is charged at normal input price.
        """
        self.spent_usd += self._cost_of(
            input_tokens, output_tokens, cached_input_tokens, cache_write_input_tokens
        )

    def check(self) -> None:
        """Raise BudgetExceeded if cumulative spend has reached the cap.

        Note: this is a POST-spend gate. The AgentLoop typically calls
        record() then check() — meaning one call always lands AFTER the
        budget is breached. For a pre-call gate, use will_exceed() which
        does not mutate spent_usd.
        """
        if self.spent_usd >= self.budget_usd:
            raise BudgetExceeded(
                f"budget {self.budget_usd:.2f} USD exceeded (spent {self.spent_usd:.2f})"
            )

    def raise_budget(self, extra: float) -> None:
        """Increase the budget cap by ``extra`` USD.

        Used by the post-run chat REPL to grant the agent a few more
        dollars without resetting accumulated spend. Reject zero or
        negative — the caller should be explicit about how much more
        they're willing to spend.
        """
        if extra <= 0:
            raise ValueError(f"extra budget must be positive, got {extra}")
        self.budget_usd += extra

    def will_exceed(
        self,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
        cache_write_input_tokens: int = 0,
    ) -> bool:
        """Return True if recording these tokens WOULD exceed the budget.

        Pure function — does not mutate spent_usd. Lets the AgentLoop pre-flight
        a hypothetical call: if guard.will_exceed(est_in, est_out): skip + finalize.
        """
        projected = self.spent_usd + self._cost_of(
            input_tokens, output_tokens, cached_input_tokens, cache_write_input_tokens
        )
        return projected >= self.budget_usd
