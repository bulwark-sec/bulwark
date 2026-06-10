"""Back-compat facade for hellhound.agent.tools.

The real code lives in three modules — agent.tool_schemas (LLM tool schemas),
agent.tool_helpers (builders/parsers/vault helpers), and agent.tool_dispatch
(the per-tool handler registry + router). This module only re-exports the
handful of names that callers and tests still import from
`hellhound.agent.tools`, so that import surface stays stable. The redundant
`as` aliases mark the imports as intentional re-exports.
"""
from hellhound.agent.tool_dispatch import dispatch_tool as dispatch_tool
from hellhound.agent.tool_helpers import (
    _KIND_TO_SUBDIR as _KIND_TO_SUBDIR,
)
from hellhound.agent.tool_helpers import (
    _SUMMARY_TOP_HOSTS as _SUMMARY_TOP_HOSTS,
)
from hellhound.agent.tool_helpers import (
    _build_vault_summary as _build_vault_summary,
)
from hellhound.agent.tool_helpers import (
    _capture_hints as _capture_hints,
)
from hellhound.agent.tool_helpers import (
    _profile_rank as _profile_rank,
)
from hellhound.agent.tool_helpers import (
    _requires_profile_min as _requires_profile_min,
)
from hellhound.agent.tool_helpers import (
    _resolve_note_fuzzy as _resolve_note_fuzzy,
)
from hellhound.agent.tool_helpers import (
    inject_vault_context as inject_vault_context,
)
from hellhound.agent.tool_schemas import (
    TOOL_SCHEMAS as TOOL_SCHEMAS,
)
from hellhound.agent.tool_schemas import (
    tool_schemas as tool_schemas,
)
