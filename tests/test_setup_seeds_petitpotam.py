"""_seed_sandbox_assets uploads PetitPotam.py to the sandbox."""
from pathlib import Path
from unittest.mock import MagicMock

from hellhound.engagement import _seed_sandbox_assets


def test_seed_sandbox_uploads_petitpotam(tmp_path: Path) -> None:
    sandbox = MagicMock()
    _seed_sandbox_assets(sandbox)
    # The upload_text method is called with target paths; one of them
    # must be PetitPotam.py at /tmp/hellhound/scripts/.
    uploads = {call.args[0] for call in sandbox.upload_text.call_args_list}
    assert any("/tmp/hellhound/scripts/PetitPotam.py" in path for path in uploads)
