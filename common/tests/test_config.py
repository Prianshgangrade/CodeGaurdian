import pytest

from common.config import REQUIRED, SECRET_KEYS, ConfigError, Settings, load_config

FULL = {
    "COSMOS_ENDPOINT": "https://c.documents.azure.com",
    "INTERNAL_API_KEY": "i" * 12,
    "API_KEY": "a" * 12,
    "REVIEWER_KEY": "r" * 12,
    "WEBHOOK_SECRET": "w" * 12,
}


def test_COM_003_missing_keys_all_named():
    with pytest.raises(ConfigError) as e:
        load_config("orchestrator", env={}, dotenv_path=None)
    msg = str(e.value)
    for k in REQUIRED["orchestrator"]:
        assert k in msg


def test_COM_003_blank_value_counts_as_missing():
    with pytest.raises(ConfigError, match="API_KEY"):
        load_config("orchestrator", env={**FULL, "API_KEY": ""}, dotenv_path=None)


def test_COM_003_env_beats_dotenv_and_types_parse(tmp_path):
    f = tmp_path / ".env"
    f.write_text(
        '# c\nCOSMOS_ENDPOINT="https://from-file"\nMAX_FILES=5\nPORT=9\nINTERNAL_API_KEY=file-key-123456\n'
        "API_KEY=a\nREVIEWER_KEY=b\nWEBHOOK_SECRET=c\nALLOW_LOCAL_CLONE=true\n",
        encoding="utf-8",
    )
    cfg = load_config("orchestrator", env={"MAX_FILES": "7"}, dotenv_path=f)
    assert cfg.cosmos_endpoint == "https://from-file" and cfg.max_files == 7 and cfg.port == 9
    assert cfg.allow_local_clone is True and cfg.max_tool_calls == 40 and cfg.chat_deployment == "chat"


def test_COM_003_no_defaults_for_any_secret():
    for key in SECRET_KEYS:
        assert Settings.model_fields[key.lower()].default is None, key
    cfg = load_config("pr_gate", env={"INTERNAL_API_KEY": "x" * 8}, dotenv_path=None)
    assert cfg.webhook_secret is None and cfg.github_private_key is None


def test_COM_003_unknown_service_rejected():
    with pytest.raises(ConfigError, match="unknown service"):
        load_config("nope", env={}, dotenv_path=None)
