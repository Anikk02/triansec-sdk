import pytest

from triansec.config import SecurityConfig, create_config
from triansec.exceptions import ConfigurationError

API_KEY = "ts_live_" + "a" * 48


def test_defaults_disable_cache_and_retries():
    config = SecurityConfig(api_key=API_KEY)

    assert config.engine_url == "https://api.triansec.com"
    assert config.retry_count == 0
    assert config.enable_cache is False


def test_engine_url_is_preserved_and_round_trips():
    config = create_config(api_key=API_KEY, engine_url="http://127.0.0.1:8000")

    assert config.engine_url == "http://127.0.0.1:8000"
    assert SecurityConfig.from_dict(config.to_dict()).engine_url == config.engine_url
    assert config.get_engine_url_masked() == "http://127.0.0.1:8000"


def test_invalid_engine_url_is_rejected():
    with pytest.raises(ConfigurationError):
        SecurityConfig(api_key=API_KEY, engine_url="file:///tmp/engine")


def test_false_and_zero_overrides_are_preserved():
    config = create_config(api_key=API_KEY, retry_count=0, enable_cache=False)

    assert config.retry_count == 0
    assert config.enable_cache is False


def test_security_config_object_keeps_its_options():
    from triansec.security import TriAnSec

    config = SecurityConfig(
        api_key=API_KEY, timeout=9, retry_count=2, fallback_action="block",
        enable_cache=True, cache_ttl=17, cache_maxsize=25, enable_debug=True,
    )
    security = TriAnSec(api_key=API_KEY, config=config)

    assert security.config.timeout == 9
    assert security.config.retry_count == 2
    assert security.config.fallback_action == "block"
    assert security.config.enable_cache is True
    assert security.config.cache_ttl == 17
    assert security.config.cache_maxsize == 25
    assert security.config.enable_debug is True
