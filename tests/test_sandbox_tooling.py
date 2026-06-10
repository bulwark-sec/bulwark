"""Integration: verify the Kali sandbox image ships all expected pentest tools.

These tests are gated with @pytest.mark.integration — they require:
- Docker daemon reachable
- The sandbox image present locally (auto-pulled from the registry on first
  engagement, or built via `docker build -t <DEFAULT_IMAGE> -f docker/Dockerfile.kali docker/`)

Run with: `uv run pytest -m integration tests/test_sandbox_tooling.py -v`

The headline test is `test_nmap_actually_runs_a_scan` — regression for the
nmap-setcap-noprivs interaction that silently broke ALL nmap-based recon
on every prior build (BUG-003).
"""
import shutil
import subprocess

import pytest

from hellhound.sandbox.docker_sandbox import DEFAULT_IMAGE

IMAGE = DEFAULT_IMAGE

# Each entry: (binary, args, optional needle in output to confirm it actually
# ran rather than just exiting 0 from a help screen).
REQUIRED_TOOLS: list[tuple[str, list[str], str | None]] = [
    # --- Network / scan ---
    ("nmap", ["--version"], "Nmap version"),
    ("masscan", ["--version"], None),
    # --- Listeners (BUG-005: ReverseListener.start spawns ncat; without it,
    # the post-foothold OOB confirmation + reverse shell chain breaks) ---
    ("ncat", ["--version"], "Ncat"),
    ("nc", ["-h"], None),  # netcat-openbsd fallback
    # --- Web ---
    ("sqlmap", ["--version"], None),
    ("hydra", ["-h"], "Hydra"),
    ("ffuf", ["-V"], None),
    ("dirsearch", ["--version"], None),
    ("gobuster", ["version"], None),
    ("whatweb", ["--version"], None),
    ("wfuzz", ["--version"], None),
    ("nikto", ["-Version"], None),
    ("nuclei", ["-version"], None),
    ("httpx", ["-version"], None),
    ("subfinder", ["-version"], None),
    # --- SMB / AD (the gap that broke HTB Three) ---
    ("smbclient", ["--version"], "Version"),
    ("crackmapexec", ["--version"], None),
    ("enum4linux", ["-h"], "enum4linux"),
    ("evil-winrm", ["-h"], None),
    ("impacket-secretsdump", ["--help"], None),
    ("impacket-GetUserSPNs", ["--help"], None),
    ("impacket-GetNPUsers", ["--help"], None),
    ("kerbrute", ["version"], None),
    ("responder", ["--help"], None),
    # --- LDAP / SNMP ---
    ("ldapsearch", ["-VV"], None),
    ("snmpcheck", ["-h"], None),
    ("onesixtyone", ["-h"], None),
    # --- Crack ---
    ("john", ["--list=hidden-options"], None),
    ("hashcat", ["--version"], None),
    # --- Exploit DB ---
    ("searchsploit", ["-h"], None),
]


def _docker_available() -> bool:
    return shutil.which("docker") is not None


@pytest.fixture(scope="module", autouse=True)
def _skip_if_no_docker() -> None:
    if not _docker_available():
        pytest.skip("docker CLI not available")


def _run_tool_in_sandbox(tool: str, args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    """Run `tool args...` inside the sandbox image with the SAME hardening
    flags the AgentLoop applies in production: no caps, no-new-privileges,
    user=hellhound. Anything that works here works at engagement time.

    Returns (returncode, stdout, stderr). Decodes with errors='replace' to
    survive ANSI escapes / non-UTF-8 bytes from tools like searchsploit.
    """
    result = subprocess.run(
        [
            "docker", "run", "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=hellhound",
            "--read-only",
            "--tmpfs=/tmp:size=64m",
            IMAGE,
            tool, *args,
        ],
        capture_output=True, timeout=timeout,
    )
    return (
        result.returncode,
        result.stdout.decode("utf-8", errors="replace"),
        result.stderr.decode("utf-8", errors="replace"),
    )


# Exit codes that mean "the binary couldn't be executed" — these are the
# real failures we want to catch. Many CLI tools exit non-zero on --version
# or -h (e.g. hydra=255, masscan=1, snmpcheck=2) but they DID run, which
# is what we care about.
_EXEC_FAILURE_CODES = {126, 127}


@pytest.mark.integration
@pytest.mark.parametrize("tool,args,needle", REQUIRED_TOOLS)
def test_tool_available_and_executable(tool: str, args: list[str], needle: str | None) -> None:
    """Each tool exists in PATH AND can actually exec.

    Catches the BUG-003 class of regressions: a binary that exists but exec()
    fails (EPERM → 126) or doesn't exist (ENOENT → 127). Other non-zero exit
    codes are normal for tools that exit 1/2/255 on --version or -h.
    """
    rc, stdout, stderr = _run_tool_in_sandbox(tool, args)
    assert rc not in _EXEC_FAILURE_CODES, (
        f"{tool} {' '.join(args)} failed to execute (exit={rc}). "
        f"126 = found but no exec permission (BUG-003 class). "
        f"127 = binary missing from PATH. "
        f"stderr: {stderr[:300]} stdout: {stdout[:300]}"
    )
    # NOTE: we deliberately do NOT assert that output is non-empty. Some tools
    # (evil-winrm, the Ruby script) check isatty() and exit silently with code 0
    # when no TTY is allocated. rc != 126/127 is sufficient — that proves the
    # binary executed without an exec-time error.
    if needle is not None:
        combined = (stdout + stderr).lower()
        assert needle.lower() in combined, (
            f"{tool} output missing '{needle}'. "
            f"stdout[:200]={stdout[:200]!r} stderr[:200]={stderr[:200]!r}"
        )


@pytest.mark.integration
def test_nmap_actually_runs_a_scan() -> None:
    """Regression test for BUG-003 (nmap setcap x no-new-privileges -> EPERM).

    Beyond `--version`, nmap must successfully complete a real scan against
    a known-up target (loopback). Without the `setcap -r` fix in the
    Dockerfile, exec of /usr/lib/nmap/nmap fails with 'Operation not
    permitted' before ANY scan output.

    We scan loopback because (a) it doesn't need network, (b) we don't
    care if any port is open — only that nmap itself ran successfully.
    """
    rc, stdout, stderr = _run_tool_in_sandbox(
        "nmap", ["-sV", "-Pn", "--unprivileged", "-T4", "127.0.0.1", "-p", "22"], timeout=30,
    )
    assert rc == 0, f"nmap scan failed (exit={rc}): {stderr[:400]}"
    assert "Nmap done" in stdout, (
        f"nmap output missing 'Nmap done' marker. stdout: {stdout[:500]}"
    )


@pytest.mark.integration
def test_smbclient_can_attempt_anonymous_listing() -> None:
    """smbclient -L can be invoked and returns a structured failure on a non-SMB host.

    We don't expect a successful listing (loopback isn't SMB), only that
    the binary runs and produces its standard error output. Without
    smbclient installed, the previous HTB Three run hit `which smbclient
    → not found` and the agent could not enumerate SMB at all.
    """
    rc, stdout, stderr = _run_tool_in_sandbox("smbclient", ["-L", "//127.0.0.1", "-N"], timeout=10)
    assert rc not in _EXEC_FAILURE_CODES, f"smbclient could not exec: stderr={stderr[:300]}"
    combined = (stdout + stderr).lower()
    assert any(
        marker in combined
        for marker in ["connection", "nt_status", "session setup", "anonymous login"]
    ), f"smbclient produced no SMB-protocol output. stderr: {stderr[:300]}"


@pytest.mark.integration
def test_crackmapexec_runs_and_lists_modules() -> None:
    """crackmapexec is the agent's primary AD enum tool. Verify it executes."""
    rc, stdout, stderr = _run_tool_in_sandbox("crackmapexec", ["smb", "--help"], timeout=15)
    assert rc not in _EXEC_FAILURE_CODES, f"crackmapexec could not exec: {stderr[:300]}"
    combined = (stdout + stderr).lower()
    assert "smb" in combined


@pytest.mark.integration
def test_searchsploit_db_is_present() -> None:
    """searchsploit needs the local exploit-db copy or it returns no results.

    We search for a common term and expect a non-empty result OR an explicit
    'no exploits' line. What we DON'T want is 'database not found' style errors.
    """
    rc, stdout, stderr = _run_tool_in_sandbox("searchsploit", ["windows"], timeout=15)
    assert rc not in _EXEC_FAILURE_CODES, f"searchsploit could not exec: {stderr[:300]}"
    combined = stdout + stderr
    assert (
        "Exploit" in combined or "Title" in combined or "exploits" in combined.lower()
    ), f"searchsploit output looks empty/broken: {combined[:400]}"
