"""Load the system prompt from disk.

The prompt ships as package data at `hellhound/prompts/system.md` — resolved
relative to this module so a wheel or a frozen single-file binary finds it
too. It's loaded once at agent startup and cached in the LLM provider's
prompt cache (~90% off on cache reads). Never inline timestamps or
per-session data into the prompt string itself — that would invalidate the
cache. Per-session context (engagement metadata, current state) goes in the
user message.
"""
from functools import lru_cache
from pathlib import Path

PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"
SYSTEM_PROMPT_PATH = PROMPTS_DIR / "system.md"


@lru_cache(maxsize=1)
def load_system_prompt() -> str:
    """Read prompts/system.md and return its content.

    Cached for the lifetime of the process — re-reading on every iteration
    of the agent loop would burn time and (more importantly) risk a TOCTOU
    where the prompt is edited mid-session and the cache invalidates.
    """
    return SYSTEM_PROMPT_PATH.read_text()
