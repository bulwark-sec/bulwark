"""Passive external-intelligence clients (Shodan, Censys, ...).

Each module here is a thin, side-effect-free HTTP wrapper around one
third-party intel API. They are queried INSTEAD of the target (zero-touch
passive recon) and never raise — a missing key or a throttle yields an
empty / None result so the agent loop is never broken. The matching
engine-steps under ``agent/engine_steps/`` orchestrate them and write to
the vault.
"""
