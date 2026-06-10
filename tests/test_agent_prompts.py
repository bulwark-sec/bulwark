"""Tests for the system prompt loader."""
from pathlib import Path

import hellhound
from hellhound.agent.prompts import (
    SYSTEM_PROMPT_PATH,
    load_system_prompt,
)


def test_system_prompt_exists() -> None:
    assert SYSTEM_PROMPT_PATH.exists(), (
        f"prompts/system.md must exist at {SYSTEM_PROMPT_PATH}"
    )


def test_system_prompt_ships_inside_the_package() -> None:
    """The prompt must live inside the installed `hellhound` package so a
    wheel — or a frozen single-file binary — can find it. Resolving it
    relative to the repo root breaks both."""
    package_root = Path(hellhound.__file__).resolve().parent
    assert SYSTEM_PROMPT_PATH.resolve().is_relative_to(package_root)


def test_system_prompt_loads_with_content() -> None:
    text = load_system_prompt()
    assert len(text) > 1000, "system prompt is suspiciously short"


def test_system_prompt_mentions_hellhound() -> None:
    text = load_system_prompt()
    assert "BULWARK" in text


def test_system_prompt_mentions_three_phases() -> None:
    """The methodology section must enumerate the three V0 phases."""
    text = load_system_prompt()
    assert "Reconnaissance" in text
    assert "Vulnerability assessment" in text or "Vuln" in text
    assert "Low-hanging exploits" in text or "low-hanging exploits" in text.lower()


def test_system_prompt_mentions_authorization() -> None:
    """Ethical contract: agent must know it operates under signed authorization."""
    text = load_system_prompt()
    assert "authorization" in text.lower()
    assert "scope" in text.lower()


def test_system_prompt_mentions_vault_discipline() -> None:
    """Vault is source of truth; the prompt must enforce write-as-you-go."""
    text = load_system_prompt()
    assert "vault" in text.lower()
    assert "write_note" in text


def test_system_prompt_mentions_stealth_profiles() -> None:
    """Profile-aware behavior must be documented."""
    text = load_system_prompt()
    for profile in ("loud", "normal", "stealth", "paranoid"):
        assert profile in text.lower(), f"profile '{profile}' not mentioned"


def test_system_prompt_lists_all_tools() -> None:
    """Every tool from agent.tools.TOOL_SCHEMAS must appear in the prompt."""
    from hellhound.agent.tools import TOOL_SCHEMAS

    text = load_system_prompt()
    for schema in TOOL_SCHEMAS:
        assert schema.name in text, f"tool '{schema.name}' missing from system prompt"


def test_system_prompt_lists_finding_status_lifecycle() -> None:
    """The 4 status values must be documented so the LLM uses them correctly."""
    text = load_system_prompt()
    for status in ("candidate", "confirmed", "not_exploitable", "false_positive"):
        assert status in text, f"finding status '{status}' missing from prompt"


def test_load_system_prompt_is_cached() -> None:
    """Re-loading must not hit the filesystem twice."""
    a = load_system_prompt()
    b = load_system_prompt()
    assert a is b  # `lru_cache` returns the same object


def test_system_prompt_no_volatile_content() -> None:
    """The prompt must NOT contain timestamps, UUIDs, or per-session data
    (would invalidate Anthropic prompt caching on every load)."""
    import re

    text = load_system_prompt()
    # Crude check for ISO-8601 timestamps
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", text)
    # Crude check for UUIDs
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text)


def test_system_prompt_documents_jwt_inspect() -> None:
    prompt = load_system_prompt()
    assert "jwt_inspect" in prompt


def test_system_prompt_documents_jwt_forge() -> None:
    prompt = load_system_prompt()
    assert "jwt_forge" in prompt


def test_system_prompt_includes_jwt_worked_example() -> None:
    prompt = load_system_prompt()
    idx_inspect = prompt.find("jwt_inspect")
    idx_forge = prompt.find("jwt_forge")
    assert idx_inspect >= 0 and idx_forge >= 0
    # Check they appear within ~500 chars of each other (a coherent block)
    # Use ANY occurrence — both tools may appear multiple times in the prompt.
    # Find a co-occurrence within 500 chars.
    # Use regex finditer for robustness:
    import re
    inspect_positions = [m.start() for m in re.finditer(r"jwt_inspect", prompt)]
    forge_positions = [m.start() for m in re.finditer(r"jwt_forge", prompt)]
    found_pair = False
    for ip in inspect_positions:
        for fp in forge_positions:
            if abs(ip - fp) < 500:
                found_pair = True
                break
        if found_pair:
            break
    assert found_pair, "jwt_inspect and jwt_forge should appear within 500 chars (a worked example block)"


def test_system_prompt_documents_crack_hash() -> None:
    prompt = load_system_prompt()
    assert "crack_hash" in prompt


def test_system_prompt_includes_hash_crack_worked_example() -> None:
    prompt = load_system_prompt()
    assert "rockyou-mini" in prompt or "/tmp/hellhound/wordlists" in prompt


def test_system_prompt_documents_upload_file() -> None:
    prompt = load_system_prompt()
    assert "upload_file" in prompt
    assert "image_polyglot" in prompt or "null_byte" in prompt


def test_system_prompt_documents_lfi_playbook() -> None:
    prompt = load_system_prompt()
    assert "lfi_exploit" in prompt
    assert "log poisoning" in prompt.lower() or "log poison" in prompt.lower()


def test_system_prompt_documents_post_foothold_pattern() -> None:
    """Post-foothold escalation chain is documented (post v4.5 the section
    was slimmed from a numbered tutorial into a 1-paragraph orchestration
    hint — the tool/playbook names still appear so the agent can follow it)."""
    prompt = load_system_prompt()
    assert "reverse_listener" in prompt
    assert "target_shell" in prompt
    assert "target_enum" in prompt
    assert "creds_harvest" in prompt


def test_system_prompt_documents_exploitation_chain_pattern() -> None:
    prompt = load_system_prompt()
    assert "exploitation_chain" in prompt
    assert "evidence_ref" in prompt


# --- v3.6.2: decision discipline + anti-patterns ----------------------


def test_system_prompt_documents_decision_discipline() -> None:
    """Operator-validated recurring failure: agent does breadth not depth.
    Need explicit decision-discipline guidance pushing drill-down on
    strongest signal before lateral exploration."""
    prompt = load_system_prompt()
    assert "Decision discipline" in prompt or "depth before breadth" in prompt.lower()


def test_system_prompt_documents_anti_patterns() -> None:
    """system.md must explicitly list anti-patterns the agent should refuse."""
    prompt = load_system_prompt()
    lower = prompt.lower()
    assert "anti-pattern" in lower
    assert "parameter names" in lower or "param names" in lower
    assert "302" in prompt or "without positive output" in lower
    assert "vault_summary" in prompt


def test_system_prompt_param_payloads_anti_pattern_explicit() -> None:
    """The most common failure: agent tests `?cmd= ?exec= ?run=` (param names)
    instead of `;id $(id) backticks` (payloads in the SAME param)."""
    prompt = load_system_prompt()
    assert "$(id)" in prompt or "${id}" in prompt or "shell metacharacter" in prompt.lower()


def test_system_prompt_documents_revisit_vault_summary() -> None:
    """Agent currently calls vault_summary once at session start. Must be
    nudged to re-read findings periodically to drive next-action decisions."""
    prompt = load_system_prompt()
    lower = prompt.lower()
    assert ("re-read" in lower or "re-call" in lower or "best lead" in lower
            or "best current lead" in lower)


def test_system_prompt_confirm_command_injection_playbook_referenced() -> None:
    """The confirm_command_injection playbook (added in this sprint) should be
    referenced in the prompt so the agent knows when to invoke it."""
    prompt = load_system_prompt()
    assert "confirm_command_injection" in prompt


def test_system_prompt_includes_engine_step_discipline_addendum() -> None:
    """The prompt MUST instruct the agent to prefer engine-steps over manual cascades."""
    from hellhound.agent.prompts import load_system_prompt
    text = load_system_prompt()
    text_lower = text.lower()
    # The addendum must reference engine-steps and the [ENGINE] label
    assert "engine-step" in text_lower or "[engine]" in text_lower
    assert "cascade" in text_lower
    # And explain the contract: passed=True means Finding written, next_hint exists
    assert "passed" in text_lower or "finding_id" in text_lower


def test_system_prompt_documents_vault_pulse_section() -> None:
    """v3.10: agent must know what [vault: ...] and [VAULT CONTEXT ...] mean."""
    from hellhound.agent.prompts import load_system_prompt

    prompt = load_system_prompt()
    # Section heading present
    assert "Vault state in your context" in prompt
    # Mentions the suffix format
    assert "[vault: " in prompt
    # Mentions the per-tool context header
    assert "[VAULT CONTEXT for" in prompt
    # Mentions tried/ failures
    assert "tried/" in prompt or "Prior tried" in prompt


def test_system_prompt_documents_bundled_wordlists() -> None:
    """Agent must know the paths to bundled AD wordlists for hydra_brute spray."""
    from hellhound.agent.prompts import load_system_prompt

    prompt = load_system_prompt()
    assert "usernames-ad.txt" in prompt
    assert "passwords-windows.txt" in prompt
    assert "/tmp/hellhound/wordlists/" in prompt
