"""BenchConfig — runtime parameters for a benchmark run."""
from pathlib import Path

from pydantic import BaseModel, Field


class BenchConfig(BaseModel):
    """Configuration for one `hellhound bench run` invocation.

    list_path:               YAML file holding the BoxSpec list to iterate
    runs_root:               Folder under which a new <timestamp-sprint>/
                             subfolder is created per run
    budget_per_box:          USD cap per box (passed through to CostGuard)
    max_steps_per_box:       Step cap per box (passed to AgentLoop.max_steps)
    pause_between_box_s:     Sleep between boxes (HTB reset window etiquette)
    vpn_probe_timeout_s:     How long _probe_vpn waits for a single box IP
    """

    list_path: Path
    runs_root: Path
    budget_per_box: float = Field(default=2.0, gt=0.0)
    max_steps_per_box: int = Field(default=80, gt=0)
    pause_between_box_s: int = Field(default=30, ge=0)
    vpn_probe_timeout_s: int = Field(default=10, gt=0)
