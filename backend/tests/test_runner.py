"""Runner tests. subprocess.Popen is always faked: no real Nmap, no real network traffic."""

import subprocess
from pathlib import Path

import pytest

from app.scanner import runner
from app.scanner.profiles import PROFILES, get_profile
from app.scanner.runner import ScanError, run_discovery
from app.scanner.subnet import InvalidNetworkError

FAKE_NMAP = r"C:\Program Files (x86)\Nmap\nmap.exe"
FIXTURE_XML = (Path(__file__).parent / "fixtures" / "nmap_discovery.xml").read_text(encoding="utf-8")


class FakeResult:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture
def calls(monkeypatch):
    """Fake Nmap process. Records every start; communicate() returns the fixture XML unless a test
    changes `behaviour` (a function returning FakeResult or raising)."""
    recorded = {"calls": [], "behaviour": lambda: FakeResult(stdout=FIXTURE_XML),
                "start_error": None, "killed": False, "timeouts": []}

    class FakePopen:
        def __init__(self, args, **kwargs):
            if recorded["start_error"]:
                raise recorded["start_error"]
            recorded["calls"].append((args, kwargs))
            self.returncode = None
            self._first = True

        def communicate(self, timeout=None):
            recorded["timeouts"].append(timeout)
            if self._first:
                self._first = False
                result = recorded["behaviour"]()
                self.returncode = result.returncode
                return result.stdout, result.stderr
            return "", ""

        def kill(self):
            recorded["killed"] = True
            self.returncode = -9

        def poll(self):
            return self.returncode

    monkeypatch.setattr(runner, "find_nmap", lambda: FAKE_NMAP)
    monkeypatch.setattr(runner.subprocess, "Popen", FakePopen)
    return recorded


def test_successful_scan_uses_fixed_argument_list(calls):
    devices = run_discovery("192.168.50.0/24", timeout_seconds=60)

    assert len(devices) == 4
    args, kwargs = calls["calls"][0]
    assert args == [FAKE_NMAP, "-sn", "-n", "-T4", "-oX", "-", "192.168.50.0/24"]
    assert kwargs["shell"] is False
    assert kwargs["stdout"] is subprocess.PIPE and kwargs["stderr"] is subprocess.PIPE
    assert kwargs["text"] is True
    assert calls["timeouts"] == [60]


def test_standard_profile_arguments(calls):
    run_discovery("10.0.0.0/24", timeout_seconds=60, profile_name="standard")
    assert calls["calls"][0][0] == [FAKE_NMAP, "-sn", "-T3", "-oX", "-", "10.0.0.0/24"]


def test_all_profiles_are_host_discovery_only():
    for profile in PROFILES.values():
        assert "-sn" in profile.nmap_args
        assert not any(a.startswith(("-p", "-sS", "-sT", "-sU", "-sV", "-O", "-A", "--script"))
                       for a in profile.nmap_args)


@pytest.mark.parametrize("name", ["aggressive", "Quick", "-sS", "", None])
def test_unknown_profile_is_refused(name):
    with pytest.raises(ValueError, match="Unknown scan profile"):
        get_profile(name)


@pytest.mark.parametrize("network", ["8.8.8.0/24", "192.168.0.0/16", "192.168.1.0/24; calc", "fd00::/64"])
def test_invalid_network_is_refused_before_nmap_runs(calls, network):
    with pytest.raises(InvalidNetworkError):
        run_discovery(network, timeout_seconds=60)
    assert calls["calls"] == []


@pytest.mark.parametrize("timeout", [0, 5, 601, 30.5, True, "60", None])
def test_bad_timeout_is_refused(calls, timeout):
    with pytest.raises(ValueError):
        run_discovery("192.168.1.0/24", timeout_seconds=timeout)
    assert calls["calls"] == []


def test_timeout_raises_safe_error(calls):
    def timed_out():
        raise subprocess.TimeoutExpired(cmd="nmap", timeout=60)

    calls["behaviour"] = timed_out
    with pytest.raises(ScanError, match="did not finish within 60 seconds"):
        run_discovery("192.168.1.0/24", timeout_seconds=60)
    assert calls["killed"] is True  # the timed-out process is killed, not left running


def test_process_failure_hides_stderr(calls):
    secret_detail = r"dnet: Failed to open device eth0 at C:\Users\Someone\secret"
    calls["behaviour"] = lambda: FakeResult(returncode=1, stderr=secret_detail)

    with pytest.raises(ScanError) as exc_info:
        run_discovery("192.168.1.0/24", timeout_seconds=60)
    assert "secret" not in str(exc_info.value)
    assert "Nmap reported an error" in str(exc_info.value)


def test_nmap_cannot_start(calls):
    calls["start_error"] = FileNotFoundError("nmap.exe")
    with pytest.raises(ScanError, match="could not be started"):
        run_discovery("192.168.1.0/24", timeout_seconds=60)


def test_garbage_output_raises_safe_error(calls):
    calls["behaviour"] = lambda: FakeResult(stdout="<nmaprun><host>")
    with pytest.raises(ScanError, match="output could not be read"):
        run_discovery("192.168.1.0/24", timeout_seconds=60)


def test_nmap_not_installed(monkeypatch):
    monkeypatch.setattr(runner, "find_nmap", lambda: None)
    with pytest.raises(ScanError, match="not installed"):
        run_discovery("192.168.1.0/24", timeout_seconds=60)


def test_terminate_active_scan_kills_running_process(calls):
    def interrupted():
        assert runner.terminate_active_scan() is True  # shutdown arrives while Nmap runs
        return FakeResult(returncode=-9)

    calls["behaviour"] = interrupted
    with pytest.raises(ScanError):
        run_discovery("192.168.1.0/24", timeout_seconds=60)
    assert calls["killed"] is True
    assert runner.terminate_active_scan() is False  # nothing left running


def test_conftest_blocks_real_subprocess():
    with pytest.raises(AssertionError, match="real process"):
        subprocess.run(["nmap", "-sn", "192.168.1.0/24"], check=False)


# ---------------------------------------------------------------- port discovery

PORTS_XML = (Path(__file__).parent / "fixtures" / "nmap_ports.xml").read_text(encoding="utf-8")


def test_port_scan_uses_fixed_arguments_for_one_address(calls):
    calls["behaviour"] = lambda: FakeResult(stdout=PORTS_XML)
    ports = runner.run_port_scan("192.168.50.10", timeout_seconds=60)
    assert [p.port for p in ports] == [22, 443, 9100]
    args, kwargs = calls["calls"][0]
    assert args == [FAKE_NMAP, "-sT", "-n", "-Pn", "--top-ports", "100", "-T3", "--max-retries", "1",
                    "--host-timeout", "120s", "-oX", "-", "192.168.50.10"]
    assert kwargs["shell"] is False


def test_port_scan_arguments_exclude_intrusive_options():
    forbidden = {"-sV", "-O", "-A", "-sU", "-sC", "--script", "-p-", "--version-all", "-T5"}
    assert not forbidden & set(runner.PORT_SCAN_ARGS)
    assert not any(a.startswith("--script") for a in runner.PORT_SCAN_ARGS)


@pytest.mark.parametrize("ip", ["8.8.8.8", "127.0.0.1", "169.254.1.1", "192.168.50.0/24", "192.168.50.10 -sV",
                                "-oN x", ""])
def test_port_scan_refuses_anything_but_one_private_address(calls, ip):
    with pytest.raises((InvalidNetworkError, ValueError)):
        runner.run_port_scan(ip, timeout_seconds=60)
    assert calls["calls"] == []


def test_port_scan_failure_is_safe(calls):
    calls["behaviour"] = lambda: FakeResult(returncode=1, stderr="secret detail")
    with pytest.raises(ScanError, match="See the server log") as info:
        runner.run_port_scan("192.168.50.10", timeout_seconds=60)
    assert "secret" not in str(info.value)
