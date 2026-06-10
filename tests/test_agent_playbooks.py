"""Tests for hellhound.agent.playbooks — playbook catalog + rendering."""
import pytest

from hellhound.agent.playbooks import (
    EngineStep,
    LLMStep,
    Playbook,
    PlaybookStep,
    get_playbook,
    list_playbooks,
)

# --- catalog ----------------------------------------------------------


def test_list_playbooks_returns_all_twelve() -> None:
    names = list_playbooks()
    expected = {
        "web_app_unauth", "web_app_authed", "api_rest_audit",
        "graphql_audit", "low_hanging_files", "lfi_exploit",
        "target_enum", "creds_harvest", "confirm_command_injection",
        # v5.7 — S2 AD depth sprint added the orchestrator playbook.
        "ad_compromise",
        # EXPLOIT-2 — CVE-chain weaponizing playbooks for real stacks.
        "nextjs_middleware_bypass", "ml_pickle_rce",
    }
    assert set(names) == expected


def test_get_playbook_returns_playbook_instance() -> None:
    pb = get_playbook("web_app_unauth")
    assert isinstance(pb, Playbook)
    assert pb.name == "web_app_unauth"
    assert len(pb.steps) > 0


def test_get_playbook_unknown_raises_keyerror_with_known_list() -> None:
    with pytest.raises(KeyError) as exc:
        get_playbook("made-up-playbook")
    msg = str(exc.value)
    assert "made-up-playbook" in msg
    # Suggests all 5 known names
    assert "web_app_unauth" in msg


# --- rendering --------------------------------------------------------


def test_render_substitutes_target_into_descriptions() -> None:
    pb = get_playbook("web_app_unauth")
    rendered = pb.render("http://172.18.0.2:3000")
    assert "http://172.18.0.2:3000" in rendered
    # No literal `{target}` placeholder left over
    assert "{target}" not in rendered


def test_render_includes_section_headers() -> None:
    pb = get_playbook("low_hanging_files")
    md = pb.render("acme.com")
    assert "# Playbook: low_hanging_files" in md
    assert "## Steps" in md
    assert "## Done?" in md


def test_render_lists_each_step_with_tool_hint() -> None:
    pb = get_playbook("low_hanging_files")
    md = pb.render("acme.com")
    # Every step has a Tool: line because we set tool_hint everywhere
    for step in pb.steps:
        if isinstance(step, LLMStep) and step.tool_hint:
            assert f"`{step.tool_hint}`" in md


def test_render_includes_smoking_gun_signal_lines() -> None:
    pb = get_playbook("web_app_unauth")
    md = pb.render("acme.com")
    # at least one "Smoking gun" line per Playbook (we set on_signal on most)
    assert "Smoking gun:" in md


# --- specific playbook content checks --------------------------------


def test_low_hanging_files_covers_classics() -> None:
    pb = get_playbook("low_hanging_files")
    md = pb.render("acme.com")
    for path in ("robots.txt", ".git/HEAD", ".env", ".DS_Store",
                 "backup", "phpinfo"):
        assert path in md, f"low_hanging_files missing {path!r}"


def test_web_app_authed_requires_login_step() -> None:
    pb = get_playbook("web_app_authed")
    md = pb.render("acme.com")
    # The first step should mention login()
    assert "login" in md.lower()
    # And mention IDOR explicitly (the bug class this playbook lives for)
    assert "idor" in md.lower() or "IDOR" in md


def test_api_rest_audit_covers_bola_jwt_rate_limit() -> None:
    pb = get_playbook("api_rest_audit")
    md = pb.render("acme.com")
    assert "bola" in md.lower() or "BOLA" in md
    assert "JWT" in md or "jwt" in md.lower()
    # "Rate-limit" (hyphenated) or "rate limit" — both forms acceptable
    assert "rate" in md.lower() and ("limit" in md.lower() or "429" in md)


def test_graphql_audit_covers_introspection_and_mutations() -> None:
    pb = get_playbook("graphql_audit")
    md = pb.render("acme.com/graphql")
    assert "introspection" in md.lower()
    assert "mutation" in md.lower()


def test_step_count_reasonable() -> None:
    """Each playbook has at least 2 steps and at most 12 — keeps the
    LLM context budget sane while giving real coverage.

    Note: low_hanging_files is intentionally terse (1 EngineStep + 1 LLMStep)
    because the engine handles all path-probing in code. The minimum is 2,
    not 4, after the Task 19 migration.
    """
    for name in list_playbooks():
        pb = get_playbook(name)
        n = len(pb.steps)
        assert 2 <= n <= 12, f"{name} has {n} steps (target 2-12)"


# --- step model -------------------------------------------------------


def test_playbook_step_dataclass_is_frozen() -> None:
    """Frozen dataclass: assignment raises FrozenInstanceError (subclass
    of AttributeError in dataclasses). LLMStep is the concrete frozen type."""
    step = LLMStep(description="x")
    with pytest.raises(AttributeError):
        step.description = "y"  # type: ignore[misc]


def test_lfi_exploit_playbook_is_listed() -> None:
    assert "lfi_exploit" in list_playbooks()


def test_lfi_exploit_playbook_render_contains_traversal() -> None:
    pb = get_playbook("lfi_exploit")
    rendered = pb.render(target="http://target.test/page.php?file=foo")
    assert "../../" in rendered or "%2e%2e" in rendered
    assert "etc/passwd" in rendered


def test_lfi_exploit_playbook_includes_log_poisoning_step() -> None:
    pb = get_playbook("lfi_exploit")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "log" in descriptions and ("poison" in descriptions or "user-agent" in descriptions)


def test_lfi_exploit_playbook_includes_php_filter_step() -> None:
    pb = get_playbook("lfi_exploit")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "php://filter" in descriptions or "convert.base64-encode" in descriptions


def test_target_enum_playbook_listed() -> None:
    assert "target_enum" in list_playbooks()


def test_target_enum_playbook_includes_id_and_uname() -> None:
    pb = get_playbook("target_enum")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "id" in descriptions
    assert "uname" in descriptions


def test_target_enum_playbook_includes_sudo_l() -> None:
    pb = get_playbook("target_enum")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "sudo -l" in descriptions or "sudo privileges" in descriptions


def test_target_enum_playbook_includes_suid_scan() -> None:
    pb = get_playbook("target_enum")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "suid" in descriptions or "perm -u=s" in descriptions


def test_target_enum_playbook_includes_cron_check() -> None:
    pb = get_playbook("target_enum")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "cron" in descriptions


def test_creds_harvest_playbook_listed() -> None:
    assert "creds_harvest" in list_playbooks()


def test_creds_harvest_includes_shadow() -> None:
    pb = get_playbook("creds_harvest")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "/etc/shadow" in descriptions


def test_creds_harvest_includes_kdbx() -> None:
    pb = get_playbook("creds_harvest")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "kdbx" in descriptions or "keepass" in descriptions


def test_creds_harvest_includes_ssh_key_search() -> None:
    pb = get_playbook("creds_harvest")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "id_rsa" in descriptions or "ssh" in descriptions


def test_creds_harvest_includes_grep_secrets() -> None:
    pb = get_playbook("creds_harvest")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "grep" in descriptions and ("secret" in descriptions or "password" in descriptions)


# --- v3.6.2: confirm_command_injection ----------------------


def test_confirm_command_injection_playbook_listed() -> None:
    """Sprint v3.6.2: precision discipline — agent should invoke this when it
    has a candidate command-injection signal."""
    assert "confirm_command_injection" in list_playbooks()


def test_confirm_command_injection_includes_time_delay_probe() -> None:
    """Step 1: time-delay (sleep N) — most reliable confirmation when no other
    output is reflected back."""
    pb = get_playbook("confirm_command_injection")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "sleep" in descriptions
    assert "time" in descriptions or "delay" in descriptions


def test_confirm_command_injection_includes_oob_callback() -> None:
    """Step 2: out-of-band probe via reverse_listener — captures callbacks even
    when output isn't reflected."""
    pb = get_playbook("confirm_command_injection")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert ("out-of-band" in descriptions or "oob" in descriptions
            or "callback" in descriptions or "reverse_listener" in descriptions
            or ("curl" in descriptions and "listener" in descriptions))


def test_confirm_command_injection_includes_output_reflection() -> None:
    """Step 3: command output reflected in response/file/PCAP. The `id` command
    output ('uid=') is the canonical probe."""
    pb = get_playbook("confirm_command_injection")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "uid=" in descriptions or ("output" in descriptions and "id" in descriptions)


def test_confirm_command_injection_includes_metacharacters() -> None:
    """Probes must use shell metacharacters in the SAME parameter, not pivot
    to alternative parameter names. Anti-pattern enforcement."""
    pb = get_playbook("confirm_command_injection")
    descriptions = " ".join(s.description or "" for s in pb.steps)
    # At least one of: ;, &&, $(), backticks, |
    metas = [";", "&&", "$(", "`", "|"]
    assert any(m in descriptions for m in metas), (
        f"playbook should reference shell metacharacter probes, found: {descriptions[:200]}"
    )


def test_confirm_command_injection_includes_finding_write() -> None:
    """Final step: write Finding with status=confirmed only after positive
    proof (NOT 302 alone)."""
    pb = get_playbook("confirm_command_injection")
    descriptions = " ".join((s.description or "").lower() for s in pb.steps)
    assert "write_note" in descriptions or "finding" in descriptions
    # And explicit reference to 'confirmed' status discipline
    assert "confirmed" in descriptions or "candidate" in descriptions


# --- Sprint B Task 17: LLMStep | EngineStep discriminated union --------


def test_llm_step_replaces_old_playbook_step_shape() -> None:
    """LLMStep is the renamed PlaybookStep with the same fields."""
    s = LLMStep(description="check robots.txt", tool_hint="http",
                rationale="cheap signal", on_signal="200 OK")
    assert s.description == "check robots.txt"
    assert s.tool_hint == "http"
    assert s.rationale == "cheap signal"
    assert s.on_signal == "200 OK"


def test_engine_step_references_registered_step_by_name() -> None:
    """EngineStep stores the step name + required args; the function lives in _REGISTRY."""
    s = EngineStep(name="confirm_cmd_injection", required_args=("target", "vector"),
                   description="cascade through 5 confirmation methods")
    assert s.name == "confirm_cmd_injection"
    assert tuple(s.required_args) == ("target", "vector")
    assert s.description == "cascade through 5 confirmation methods"


def test_engine_step_required_args_default_is_empty() -> None:
    s = EngineStep(name="probe_demo")
    assert tuple(s.required_args) == ()


def test_playbook_accepts_mixed_step_union() -> None:
    """A Playbook can hold a mix of LLM + Engine steps in any order."""
    pb = Playbook(
        name="demo", description="d", when_to_use="w",
        steps=(
            LLMStep(description="recon"),
            EngineStep(name="scan_low_hanging_files", required_args=("target",)),
            LLMStep(description="interpret"),
        ),
    )
    assert len(pb.steps) == 3
    assert isinstance(pb.steps[0], LLMStep)
    assert isinstance(pb.steps[1], EngineStep)
    assert isinstance(pb.steps[2], LLMStep)


def test_playbook_step_is_union_alias() -> None:
    """PlaybookStep is a type alias accepting either LLMStep or EngineStep."""
    # Just verify the alias is importable and resolves to either side.
    s1: PlaybookStep = LLMStep(description="x")
    s2: PlaybookStep = EngineStep(name="probe_demo")
    assert isinstance(s1, LLMStep)
    assert isinstance(s2, EngineStep)


# --- Sprint B Task 18: render labels + call hints --------


def test_render_marks_llm_step_with_llm_label() -> None:
    pb = Playbook(name="x", description="d", when_to_use="w",
                  steps=(LLMStep(description="manual probe", tool_hint="http"),))
    rendered = pb.render(target="http://x")
    assert "[LLM]" in rendered
    assert "manual probe" in rendered
    assert "http" in rendered  # tool_hint still rendered


def test_render_marks_engine_step_with_engine_label_and_call_hint() -> None:
    pb = Playbook(name="x", description="d", when_to_use="w",
                  steps=(
                      LLMStep(description="manual", tool_hint="http"),
                      EngineStep(name="confirm_cmd_injection",
                                 required_args=("target", "vector"),
                                 description="cascade through 5 confirmation methods"),
                  ))
    rendered = pb.render(target="http://x")
    # Both labels present
    assert "[LLM]" in rendered
    assert "[ENGINE]" in rendered
    # Engine-step call hint present
    assert "Call:" in rendered
    assert "confirm_cmd_injection(" in rendered
    # Required args visible to the LLM
    assert "target=" in rendered
    assert "vector=" in rendered
    # The engine description renders
    assert "cascade through 5 confirmation methods" in rendered
    # The "Returns:" hint appears for engine steps
    assert "Returns:" in rendered or "returns:" in rendered.lower()


def test_render_engine_step_with_no_args() -> None:
    """If required_args is empty, the call signature is just `name()`."""
    pb = Playbook(name="x", description="d", when_to_use="w",
                  steps=(EngineStep(name="standalone_probe"),))
    rendered = pb.render(target="http://x")
    assert "Call:" in rendered
    assert "standalone_probe()" in rendered


def test_render_engine_step_default_description_when_none() -> None:
    """An EngineStep with description=None still produces a step heading."""
    pb = Playbook(name="x", description="d", when_to_use="w",
                  steps=(EngineStep(name="probe_demo"),))
    rendered = pb.render(target="http://x")
    # Should NOT crash; should emit some heading text + the [ENGINE] label
    assert "[ENGINE]" in rendered


# --- Sprint B Task 19: migration coverage -----------------------------------


def test_all_9_playbooks_use_engine_steps_where_spec_requires() -> None:
    """Migration coverage: every playbook the spec assigned engine-steps to
    actually contains those engine-steps in its step tuple."""
    from hellhound.agent.playbooks import _PLAYBOOKS, EngineStep

    expected_engine_step_names_per_playbook: dict[str, set[str]] = {
        "confirm_command_injection": {"confirm_cmd_injection"},
        "low_hanging_files": {"scan_low_hanging_files"},
        "lfi_exploit": {"lfi_payload_cascade"},
        "creds_harvest": {"creds_extract_pcap", "default_creds_cascade"},
        "web_app_authed": {"idor_cascade", "mass_assignment_cascade"},
        "api_rest_audit": {"rest_verb_tampering", "rest_header_injection"},
        "graphql_audit": {"graphql_introspection_probe", "graphql_batching_probe"},
        "web_app_unauth": {"scan_low_hanging_files"},
        "target_enum": set(),  # intentionally empty — all-LLM playbook
    }

    for pb_name, expected_engine_names in expected_engine_step_names_per_playbook.items():
        pb = _PLAYBOOKS.get(pb_name)
        assert pb is not None, f"playbook '{pb_name}' missing from _PLAYBOOKS"
        actual_engine_names = {s.name for s in pb.steps if isinstance(s, EngineStep)}
        assert expected_engine_names.issubset(actual_engine_names), (
            f"playbook '{pb_name}' missing engine-steps: "
            f"expected {expected_engine_names}, got {actual_engine_names}"
        )


# --- EXPLOIT-2: CVE-chain weaponizing playbooks -----------------------------


def test_nextjs_middleware_bypass_listed_and_renders() -> None:
    assert "nextjs_middleware_bypass" in list_playbooks()
    pb = get_playbook("nextjs_middleware_bypass")
    rendered = pb.render(target="http://10.129.17.119:3000/dashboard")
    assert "{target}" not in rendered
    assert "# Playbook: nextjs_middleware_bypass" in rendered


def test_nextjs_middleware_bypass_carries_the_exploit_recipe() -> None:
    """The whole point: the agent must get the literal CVE-2025-29927
    technique (the header name + the colon/repeat bypass value), not just
    the vuln class."""
    pb = get_playbook("nextjs_middleware_bypass")
    blob = " ".join((s.description or "") for s in pb.steps).lower()
    assert "x-middleware-subrequest" in blob
    assert "cve-2025-29927" in (pb.description + pb.when_to_use).lower()
    # the repeat/colon form that defeats the recursion-depth guard
    assert "middleware:middleware" in blob


def test_nextjs_middleware_bypass_diffs_and_pivots_to_flag() -> None:
    pb = get_playbook("nextjs_middleware_bypass")
    blob = " ".join((s.description or "") + (s.on_signal or "") for s in pb.steps).lower()
    # baseline-vs-header diff is how you confirm the bypass
    assert "diff" in blob or "without" in blob
    # must drive to a foothold + flag, not stop at "access granted"
    assert "user.txt" in blob


def test_ml_pickle_rce_listed_and_renders() -> None:
    assert "ml_pickle_rce" in list_playbooks()
    pb = get_playbook("ml_pickle_rce")
    rendered = pb.render(target="http://smarthire.htb")
    assert "{target}" not in rendered
    assert "# Playbook: ml_pickle_rce" in rendered


def test_ml_pickle_rce_carries_the_pickle_primitive() -> None:
    """The agent must get the actual pickle-RCE primitive (__reduce__ →
    os.system), the listener-first ordering, and the trigger-the-load step."""
    pb = get_playbook("ml_pickle_rce")
    blob = " ".join((s.description or "") for s in pb.steps).lower()
    assert "__reduce__" in blob
    assert "os.system" in blob
    assert "reverse" in blob and "listener" in blob
    # delivery is inert until the load/predict call deserializes it
    assert "predict" in blob or "load" in blob


def test_ml_pickle_rce_drives_to_flag() -> None:
    pb = get_playbook("ml_pickle_rce")
    blob = " ".join((s.description or "") + (s.on_signal or "") for s in pb.steps).lower()
    assert "user.txt" in blob
    assert "root.txt" in blob
