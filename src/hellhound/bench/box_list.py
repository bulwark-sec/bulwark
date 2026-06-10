"""BoxSpec + load_box_list — declarative HTB box list for bench runs."""
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

Difficulty = Literal["easy", "medium", "hard"]
OSKind = Literal["windows", "linux"]
ProfileName = Literal["loud", "normal", "stealth", "paranoid"]


class BoxSpec(BaseModel):
    name: str = Field(..., min_length=1)
    ip: str = Field(..., min_length=7)            # rough — full IP regex would be over-engineered
    difficulty: Difficulty
    os: OSKind
    domain: str = ""                              # optional, only AD boxes
    profile: ProfileName = "loud"
    notes: str = ""


def load_box_list(path: Path) -> list[BoxSpec]:
    """Load and validate a bench-list YAML file.

    Raises:
        FileNotFoundError: if the YAML does not exist on disk
        ValidationError: if any BoxSpec entry fails schema validation
        ValueError: if the file has no `boxes` key or an empty list
    """
    if not path.exists():
        raise FileNotFoundError(f"box list not found: {path}")
    raw = yaml.safe_load(path.read_text())
    if not isinstance(raw, dict) or "boxes" not in raw:
        raise ValueError(f"box list {path} must have a top-level 'boxes:' key")
    boxes_raw = raw["boxes"]
    if not isinstance(boxes_raw, list) or len(boxes_raw) == 0:
        raise ValueError(f"box list {path} must contain at least one box")
    return [BoxSpec.model_validate(b) for b in boxes_raw]
