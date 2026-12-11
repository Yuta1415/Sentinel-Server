"""Settings loading and startup refusal. Never reads the real .env file."""

import pytest

from app.config import ConfigError, load_settings, read_env_file

GOOD_SECRET = "kR3v9Qx2LmN8pT4wZ7yB1cD6fH0jA5sE-uG_iO"


def load(**env):
    return load_settings(environ={"SESSION_SECRET": GOOD_SECRET, **env}, env_file=None)


def test_defaults():
    s = load()
    assert (s.host, s.port, s.allow_lan_access) == ("127.0.0.1", 8000, False)
    assert s.allowed_hosts == ["127.0.0.1", "localhost"]


@pytest.mark.parametrize("secret", ["", "short", "change-me", "change-me-change-me-change-me-change-me",
                                    "a" * 64, "my-super-secret-session-key-for-the-app-123"])
def test_missing_or_weak_secret_fails_startup(secret):
    with pytest.raises(ConfigError, match="SESSION_SECRET"):
        load_settings(environ={"SESSION_SECRET": secret}, env_file=None)


@pytest.mark.parametrize("env, message", [
    ({"HOST": "0.0.0.0", "ALLOW_LAN_ACCESS": "true"}, "0.0.0.0"),
    ({"HOST": "192.168.1.20"}, "ALLOW_LAN_ACCESS"),
    ({"HOST": "8.8.8.8", "ALLOW_LAN_ACCESS": "true"}, "private"),
    ({"HOST": "localhost.evil"}, "IP address"),
    ({"PORT": "80"}, "PORT"),
    ({"PORT": "abc"}, "PORT"),
    ({"ALLOW_LAN_ACCESS": "maybe"}, "ALLOW_LAN_ACCESS"),
    ({"SCAN_TIMEOUT_SECONDS": "5"}, "SCAN_TIMEOUT_SECONDS"),
    ({"SCAN_COOLDOWN_SECONDS": "-1"}, "SCAN_COOLDOWN_SECONDS"),
])
def test_unsafe_or_invalid_settings_fail_startup(env, message):
    with pytest.raises(ConfigError, match=message):
        load(**env)


def test_api_docs_off_by_default_and_never_with_lan():
    assert load().enable_api_docs is False
    assert load(ENABLE_API_DOCS="true").enable_api_docs is True
    with pytest.raises(ConfigError, match="ENABLE_API_DOCS"):
        load(ENABLE_API_DOCS="true", HOST="192.168.1.20", ALLOW_LAN_ACCESS="true")


def test_lan_access_needs_explicit_flag():
    s = load(HOST="192.168.1.20", ALLOW_LAN_ACCESS="true")
    assert s.allowed_hosts == ["127.0.0.1", "localhost", "192.168.1.20"]
    assert "http://192.168.1.20:8000" in s.allowed_origins


def test_env_file_is_read_and_real_environment_wins(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(f'# comment\nSESSION_SECRET="{GOOD_SECRET}"\nPORT=9000\nSCAN_TIMEOUT_SECONDS=120\n',
                        encoding="utf-8")
    assert read_env_file(env_file)["SESSION_SECRET"] == GOOD_SECRET
    s = load_settings(environ={"PORT": "9100"}, env_file=env_file)
    assert (s.port, s.scan_timeout_seconds) == (9100, 120)
