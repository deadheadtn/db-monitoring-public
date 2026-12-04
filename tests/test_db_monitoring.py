"""Unit tests for DB-Monitoring Sniffer patterns and Dashboard configuration."""

import importlib
import py_compile
import sys
import types
import warnings
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_sniffer_with_mocks(filename: str):
    """Import a Sniffer module cleanly without external Linux/Elasticsearch runtime deps."""
    mock_es = MagicMock()
    mock_es_mod = types.ModuleType("elasticsearch")
    mock_es_mod.Elasticsearch = MagicMock(return_value=mock_es)

    mock_pygtail = types.ModuleType("pygtail")
    mock_pygtail.Pygtail = MagicMock()

    mock_linux_metrics = types.ModuleType("linux_metrics")
    mock_linux_metrics.cpu_stat = MagicMock()

    mock_requests = types.ModuleType("requests")
    mock_requests.get = MagicMock()
    mock_requests.post = MagicMock()

    sniffer_dir = str(REPO_ROOT / "Sniffer")
    if sniffer_dir not in sys.path:
        sys.path.insert(0, sniffer_dir)

    old_modules = {
        k: sys.modules.get(k)
        for k in ("elasticsearch", "pygtail", "linux_metrics", "requests")
    }
    sys.modules["elasticsearch"] = mock_es_mod
    sys.modules["pygtail"] = mock_pygtail
    sys.modules["linux_metrics"] = mock_linux_metrics
    sys.modules["requests"] = mock_requests
    try:
        mod_name = Path(filename).stem.replace(".", "_")
        spec = importlib.util.spec_from_file_location(mod_name, REPO_ROOT / "Sniffer" / filename)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in old_modules.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_sniffer_scripts_compile_without_syntax_warnings():
    for rel in ("Sniffer/sniffer.py", "Sniffer/sniffer5.5.py"):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("error", SyntaxWarning)
            py_compile.compile(str(REPO_ROOT / rel), doraise=True)
        assert caught == []


def test_sniffer_is_json_and_regex_patterns():
    import re

    sniffer = _load_sniffer_with_mocks("sniffer.py")
    assert sniffer.is_json('{"ACTION": "SELECT * FROM users"}') is True
    assert sniffer.is_json("not-json{") is False

    compiled = [re.compile(p) for p in sniffer.pattern]
    assert any(r.search("SELECT * FROM users;") for r in compiled)
    assert any(r.search("1' OR 1=1") for r in compiled)
    assert any(r.search("admin;DROP TABLE users") for r in compiled)


def test_dashboard_config_defaults_and_env_override(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    config_path = REPO_ROOT / "Dashboard" / "app" / "configuration.py"
    spec = importlib.util.spec_from_file_location("db_mon_config", config_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    assert mod.Config.CSRF_ENABLED is True
    assert len(mod.Config.SECRET_KEY) == 64
    assert mod.Config.SQLALCHEMY_DATABASE_URI.endswith("database.db")

    monkeypatch.setenv("SECRET_KEY", "test-secret")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///custom.db")
    spec.loader.exec_module(mod)
    assert mod.Config.SECRET_KEY == "test-secret"
    assert mod.Config.SQLALCHEMY_DATABASE_URI == "sqlite:///custom.db"
