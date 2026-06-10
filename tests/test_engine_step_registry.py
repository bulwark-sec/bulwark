"""Tests for the @register_step decorator + REGISTRY."""
import pytest

from hellhound.agent.engine_steps import EngineStepDef, register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult


def test_register_step_adds_function_to_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A registered step is retrievable by name with its definition."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(
        name="confirm_cmd_injection",
        description="Cascade through 4 confirmation methods",
        input_schema={"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]},
    )
    def _confirm_step(ctx: StepContext) -> StepResult:
        return StepResult(passed=False)

    assert "confirm_cmd_injection" in es._REGISTRY
    entry = es._REGISTRY["confirm_cmd_injection"]
    assert isinstance(entry, EngineStepDef)
    assert entry.name == "confirm_cmd_injection"
    assert entry.description.startswith("Cascade through")
    assert entry.fn is _confirm_step
    assert entry.default_timeout_s == 60  # default


def test_register_step_supports_custom_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """A step that legitimately needs longer can declare it at registration."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(
        name="slow_brute_cascade",
        description="100-element brute",
        input_schema={"type": "object"},
        default_timeout_s=300,
    )
    def _slow(ctx: StepContext) -> StepResult:
        return StepResult(passed=False)

    assert es._REGISTRY["slow_brute_cascade"].default_timeout_s == 300


def test_register_step_rejects_duplicate_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two steps with the same name is a developer error — fail loud."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(name="dup", description="x", input_schema={})
    def _a(ctx: StepContext) -> StepResult:
        return StepResult(passed=False)

    with pytest.raises(ValueError, match="already registered"):
        @register_step(name="dup", description="y", input_schema={})
        def _b(ctx: StepContext) -> StepResult:
            return StepResult(passed=False)
