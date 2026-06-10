"""Engine-step registry + decorator.

Engine-steps are smart tools that cascade through multiple methods in
code — no LLM cost per variant. Each step is registered once at import
time; tool dispatch picks them up by name.
"""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult

EngineStepFn = Callable[[StepContext], StepResult]


@dataclass(frozen=True)
class EngineStepDef:
    """Registry entry — name + schema + the function that runs the cascade."""

    name: str
    description: str
    input_schema: dict[str, Any]
    fn: EngineStepFn
    default_timeout_s: int = 60


_REGISTRY: dict[str, EngineStepDef] = {}


def register_step(
    *,
    name: str,
    description: str,
    input_schema: dict[str, Any],
    default_timeout_s: int = 60,
) -> Callable[[EngineStepFn], EngineStepFn]:
    """Decorator: register an engine-step in the global registry.

    The function MUST take a single StepContext argument and return a
    StepResult. The schema is the LLM-facing JSON-schema for arg
    validation (matches existing ToolSchema.input_schema shape).
    """
    def _decorator(fn: EngineStepFn) -> EngineStepFn:
        if name in _REGISTRY:
            raise ValueError(
                f"engine-step name '{name}' already registered "
                f"(by {_REGISTRY[name].fn.__module__})"
            )
        _REGISTRY[name] = EngineStepDef(
            name=name,
            description=description,
            input_schema=input_schema,
            fn=fn,
            default_timeout_s=default_timeout_s,
        )
        return fn

    return _decorator


__all__ = [
    "_REGISTRY",
    "EngineStepDef",
    "EngineStepFn",
    "StepContext",
    "StepResult",
    "register_step",
]


def _register_all_steps() -> None:
    """Import every engine-step submodule so their @register_step decorators fire.

    Without this, the registry would be empty in any process that hasn't
    explicitly imported each step file. Sprint B shipped 11 engine-steps
    but `tool_schemas()` was returning 0 of them in production — discovered
    while wiring the v3.9 ad_anonymous_enum_cascade. Explicit imports keep
    the load order deterministic.
    """
    from hellhound.agent.engine_steps import (  # noqa: F401  (side-effect imports)
        acl_abuse_cascade,
        ad_anonymous_enum_cascade,
        api_schema_discover,
        asreproast_cascade,
        censys_lookup,
        cloud_bucket_hunt,
        confirm_cmd_injection,
        crawl,
        creds_extract_pcap,
        default_creds_cascade,
        dns_deep,
        esc8_relay_chain,
        exploit_search,
        graphql_batching_probe,
        graphql_introspection_probe,
        idor_cascade,
        jar_decompile_extract,
        js_recon_extract,
        jwt_audit_cascade,
        jwt_replay_cascade,
        kerberoast_cascade,
        lfi_payload_cascade,
        mass_assignment_cascade,
        nuclei_run,
        oauth_audit_cascade,
        osint_leak_hunt,
        param_mining_cascade,
        recon_sweep,
        rest_header_injection,
        rest_verb_tampering,
        saml_xsw_cascade,
        scan_low_hanging_files,
        securitytrails_lookup,
        shodan_lookup,
        ssrf_probe_cascade,
        ssti_engine_id_cascade,
        virustotal_lookup,
        waf_bypass_cascade,
        wpscan_cascade,
        xxe_oob_cascade,
    )


_register_all_steps()

# Fail loud at import if a cascade file was deleted or left out of
# _register_all_steps() — better than the LLM discovering a missing tool
# mid-run. The floor sits below the current count so adding steps never trips
# it; a sharp drop means something didn't import.
_MIN_EXPECTED_STEPS = 35
if len(_REGISTRY) < _MIN_EXPECTED_STEPS:
    raise RuntimeError(
        f"engine-step registry has only {len(_REGISTRY)} entries "
        f"(expected >= {_MIN_EXPECTED_STEPS}) — a cascade failed to import or "
        "was dropped from _register_all_steps()."
    )
