"""Shared test setup.

Safety net: any test that reaches the real subprocess.run fails immediately, so pytest can never
start Nmap (or PowerShell) and never touch the real network. Tests that need a subprocess
replace it with a fake via monkeypatch.
"""

import subprocess

import pytest


@pytest.fixture(autouse=True)
def block_real_subprocesses(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError(f"Test tried to start a real process: {args[0] if args else kwargs}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
