"""classify_failure — map tool result to (intent, target) or None."""
from hellhound.agent.failure_capture import classify_failure


def test_classify_hydra_all_passwords_failed() -> None:
    out = classify_failure(
        name="hydra_brute",
        args={"target": "10.10.10.5", "service": "smb"},
        content="[ATTEMPT] login admin 1 of 5\n[WARNING] ALL passwords FAILED, exit hydra\n",
        is_error=False,
    )
    assert out == ("hydra_smb", "10.10.10.5")


def test_classify_hydra_zero_successful() -> None:
    out = classify_failure(
        name="hydra_brute",
        args={"target": "10.10.10.5", "service": "ssh"},
        content="0 of 5 target completed successfully\n",
        is_error=False,
    )
    assert out == ("hydra_ssh", "10.10.10.5")


def test_classify_hydra_success_returns_none() -> None:
    out = classify_failure(
        name="hydra_brute",
        args={"target": "10.10.10.5", "service": "smb"},
        content="[80][smb] host: 10.10.10.5  login: admin  password: admin\n1 of 1 target completed",
        is_error=False,
    )
    assert out is None


def test_classify_ldapsearch_access_denied() -> None:
    out = classify_failure(
        name="execute",
        args={"cmd": 'ldapsearch -x -H ldap://10.10.10.5 -b "DC=logging,DC=htb" "(objectClass=user)"'},
        content="ldap_bind: Invalid credentials (49)\naccess denied\n",
        is_error=True,
    )
    assert out == ("ldapsearch_user_enum", "10.10.10.5")


def test_classify_smbclient_nt_status_access_denied() -> None:
    out = classify_failure(
        name="execute",
        args={"cmd": "smbclient -N //10.10.10.5/C$ -c ls"},
        content="NT_STATUS_ACCESS_DENIED\n",
        is_error=True,
    )
    assert out == ("smbclient_share_access", "10.10.10.5")


def test_classify_execute_unknown_binary_returns_none() -> None:
    out = classify_failure(
        name="execute",
        args={"cmd": "echo hello"},
        content="hello\n",
        is_error=False,
    )
    assert out is None


def test_classify_execute_known_binary_but_success_returns_none() -> None:
    out = classify_failure(
        name="execute",
        args={"cmd": "ldapsearch -x -H ldap://10.10.10.5 -s base namingContexts"},
        content="dn:\nnamingContexts: DC=logging,DC=htb\n",
        is_error=False,
    )
    assert out is None


def test_classify_http_401_on_auth_path() -> None:
    out = classify_failure(
        name="http",
        args={"url": "http://10.10.10.5:8080/admin/login"},
        content="HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic\n",
        is_error=False,
    )
    assert out == ("http_auth_admin_login", "10.10.10.5:8080")


def test_classify_http_200_on_auth_path_returns_none() -> None:
    out = classify_failure(
        name="http",
        args={"url": "http://10.10.10.5:8080/admin/login"},
        content="HTTP/1.1 200 OK\n<html>login form</html>",
        is_error=False,
    )
    assert out is None


def test_classify_http_401_on_non_auth_path_returns_none() -> None:
    out = classify_failure(
        name="http",
        args={"url": "http://10.10.10.5/api/data"},
        content="HTTP/1.1 401 Unauthorized\n",
        is_error=False,
    )
    assert out is None


def test_classify_sqlmap_no_injectable() -> None:
    out = classify_failure(
        name="sqlmap_run",
        args={"url": "http://10.10.10.5/search?q=test"},
        content="all tested parameters do not appear to be injectable\n",
        is_error=False,
    )
    assert out is not None
    intent, target = out
    assert intent.startswith("sqli_")
    assert target == "10.10.10.5"


def test_classify_skips_vault_tools() -> None:
    assert classify_failure(name="write_note", args={}, content="ok", is_error=False) is None
    assert classify_failure(name="vault_summary", args={}, content="{}", is_error=False) is None
    assert classify_failure(name="recall", args={"query": "x"}, content="(no hits)", is_error=False) is None


# ---------------------------------------------------------------------------
# Regression tests for code-quality review of e16cf17 (4 issues)
# ---------------------------------------------------------------------------


def test_classify_does_not_match_binary_as_substring() -> None:
    """Bug fix: 'netexec' substring inside 'mynetexec' should not trigger."""
    out = classify_failure(
        name="execute",
        args={"cmd": "mynetexec --shares 10.10.10.5"},
        content="access denied\n",
        is_error=True,
    )
    assert out is None


def test_classify_certipy_find_subcommand_only() -> None:
    """certipy_find verb requires 'certipy find' as subcommand, not 'find' anywhere."""
    out = classify_failure(
        name="execute",
        args={"cmd": "certipy shadow auto -find -u user@corp.local -dc-ip 10.10.10.5"},
        content="access denied\n",
        is_error=True,
    )
    assert out is not None
    intent, _target = out
    assert intent == "certipy_run", f"expected certipy_run, got {intent!r}"


def test_classify_certipy_find_subcommand_recognized() -> None:
    out = classify_failure(
        name="execute",
        args={"cmd": "certipy find -u user@corp.local -dc-ip 10.10.10.5"},
        content="access denied\n",
        is_error=True,
    )
    assert out is not None
    intent, _target = out
    assert intent == "certipy_find"


def test_classify_http_401_with_crlf_line_endings() -> None:
    """Real HTTP responses use CRLF — must match."""
    out = classify_failure(
        name="http",
        args={"url": "http://10.10.10.5:8080/admin/login"},
        content="HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n",
        is_error=False,
    )
    assert out == ("http_auth_admin_login", "10.10.10.5:8080")


def test_classify_sqlmap_no_injectable_pinned_full_tuple() -> None:
    """Tighten the sqlmap test from issue 5: assert full tuple, not prefix."""
    out = classify_failure(
        name="sqlmap_run",
        args={"url": "http://10.10.10.5/search?q=test"},
        content="all tested parameters do not appear to be injectable\n",
        is_error=False,
    )
    assert out == ("sqli_search", "10.10.10.5")


def test_classify_sqlmap_missing_url_returns_none() -> None:
    """Bug fix: empty/missing url must not produce a sqli_/unknown note."""
    out = classify_failure(
        name="sqlmap_run",
        args={},
        content="all tested parameters do not appear to be injectable\n",
        is_error=False,
    )
    assert out is None


def test_classify_execute_scope_violation_captured() -> None:
    """Field test bug: scope violations on execute commands weren't captured.

    Agent kept retrying certipy with a discovered (but out-of-scope) domain.
    Now 'scope violation' is in _FAIL_MARKERS so a tried/ note is written
    once and the next attempt's enrichment shows the dead-end.
    """
    out = classify_failure(
        name="execute",
        args={"cmd": "certipy find -u 'anonymous@logging.htb' -dc-ip 10.129.53.88"},
        content="SCOPE VIOLATION: host 'logging.htb' not in authorized domains",
        is_error=True,
    )
    assert out is not None
    intent, target = out
    assert intent == "certipy_find"
    assert target == "10.129.53.88"
