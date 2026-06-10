"""Tests for payload_gen — per-shell payload templates with proper escaping."""
import pytest

from hellhound.postex.payload_gen import generate_payload

# --- reverse_shell ---

def test_bash_reverse_shell_uses_dev_tcp() -> None:
    payload = generate_payload(kind="reverse_shell", shell="bash", lhost="10.0.0.1", lport=4444)
    assert "/dev/tcp/10.0.0.1/4444" in payload


def test_python_reverse_shell_imports_socket() -> None:
    payload = generate_payload(kind="reverse_shell", shell="python", lhost="10.0.0.1", lport=4444)
    assert "import socket" in payload
    assert "10.0.0.1" in payload
    assert "4444" in payload


def test_php_reverse_shell_uses_fsockopen() -> None:
    payload = generate_payload(kind="reverse_shell", shell="php", lhost="10.0.0.1", lport=4444)
    assert "fsockopen" in payload
    assert "10.0.0.1" in payload
    assert "<?php" in payload or payload.startswith("<?")


def test_perl_reverse_shell_uses_socket() -> None:
    payload = generate_payload(kind="reverse_shell", shell="perl", lhost="10.0.0.1", lport=4444)
    assert "Socket" in payload
    assert "10.0.0.1" in payload


def test_ps1_reverse_shell_uses_tcpclient() -> None:
    payload = generate_payload(kind="reverse_shell", shell="ps1", lhost="10.0.0.1", lport=4444)
    assert "TCPClient" in payload or "TcpClient" in payload
    assert "10.0.0.1" in payload


# --- webshell ---

def test_php_webshell_executes_get_param() -> None:
    payload = generate_payload(kind="webshell", shell="php", lhost="x", lport=0)
    assert "<?php" in payload
    assert "$_GET" in payload or "$_REQUEST" in payload
    assert "system" in payload or "shell_exec" in payload or "exec" in payload


def test_jsp_webshell_executes_query_param() -> None:
    payload = generate_payload(kind="webshell", shell="jsp", lhost="x", lport=0)
    assert "<%" in payload
    assert "Runtime.getRuntime" in payload or "exec" in payload


# --- escaping (defensive validation) ---

def test_lhost_with_quotes_does_not_break_payload() -> None:
    """Defensive: a malicious lhost like '\\"; rm -rf /' must NOT inject into the payload.

    The function should reject obviously-bad input (or at minimum quote it safely)."""
    with pytest.raises(ValueError, match="invalid"):
        generate_payload(kind="reverse_shell", shell="bash", lhost='";rm -rf /', lport=4444)


def test_lport_must_be_in_valid_range() -> None:
    with pytest.raises(ValueError, match="port"):
        generate_payload(kind="reverse_shell", shell="bash", lhost="1.2.3.4", lport=99999)


def test_lport_zero_rejected_for_reverse_shell() -> None:
    """Port 0 means OS auto-allocate which is meaningless for a reverse-shell target."""
    with pytest.raises(ValueError, match="port"):
        generate_payload(kind="reverse_shell", shell="bash", lhost="1.2.3.4", lport=0)


# --- unknown variants ---

def test_unknown_shell_raises() -> None:
    with pytest.raises(ValueError, match="unsupported shell"):
        generate_payload(kind="reverse_shell", shell="malbolge", lhost="x", lport=4444)


def test_unknown_kind_raises() -> None:
    with pytest.raises(ValueError, match="unsupported kind"):
        generate_payload(kind="quantum_shell", shell="bash", lhost="x", lport=4444)
