import inspect

import pytest

from common import azure_clients as ac
from common.config import Settings


class FakeCred:
    pass


@pytest.fixture
def cfg():
    return Settings(
        aoai_endpoint="https://x.openai.azure.com/",
        aoai_api_version="2024-10-21",
        search_endpoint="https://s.search.windows.net",
        cosmos_endpoint="https://c.documents.azure.com",
        blob_account_url="https://b.blob.core.windows.net",
        keyvault_url="https://k.vault.azure.net",
    )


def _recorder(calls, name):
    def make(*args, **kwargs):
        calls[name] = (args, kwargs)
        return object()

    return make


def test_COM_005_all_factories_use_default_credential_and_no_key(monkeypatch, cfg):
    cred = FakeCred()
    monkeypatch.setattr(ac, "DefaultAzureCredential", lambda: cred)
    ac.credential.cache_clear()
    monkeypatch.setattr(ac, "get_bearer_token_provider", lambda c, scope: ("provider", c, scope))
    calls: dict = {}
    for cls in (
        "SearchClient",
        "SearchIndexClient",
        "CosmosClient",
        "BlobServiceClient",
        "SecretClient",
        "AzureChatOpenAI",
        "AzureOpenAIEmbeddings",
    ):
        monkeypatch.setattr(ac, cls, _recorder(calls, cls))
    ac.search_client(cfg)
    ac.search_index_client(cfg)
    ac.cosmos_client(cfg)
    ac.blob_service(cfg)  # noqa: E702
    ac.secret_client(cfg)
    ac.chat_model(cfg)
    ac.embeddings(cfg)  # noqa: E702
    assert set(calls) == {
        "SearchClient",
        "SearchIndexClient",
        "CosmosClient",
        "BlobServiceClient",
        "SecretClient",
        "AzureChatOpenAI",
        "AzureOpenAIEmbeddings",
    }
    for name in ("SearchClient", "SearchIndexClient", "CosmosClient", "BlobServiceClient", "SecretClient"):
        args, kwargs = calls[name]
        assert cred in args or kwargs.get("credential") is cred, name
    for name in ("AzureChatOpenAI", "AzureOpenAIEmbeddings"):
        _, kwargs = calls[name]
        assert kwargs["azure_ad_token_provider"][1] is cred and "api_key" not in kwargs, name
    assert calls["AzureChatOpenAI"][1]["temperature"] == 0 and calls["AzureChatOpenAI"][1]["azure_deployment"] == "chat"
    assert calls["AzureOpenAIEmbeddings"][1]["azure_deployment"] == "embed"


def test_COM_005_no_key_parameters_or_key_credentials_anywhere():
    """Amended for D18 (docs/decision-aoai-api-key-fallback.md): the ONLY permitted key path is the optional
    Azure OpenAI `AOAI_API_KEY` inside `_aoai_auth`. Every other key/credential pattern stays banned."""
    src = inspect.getsource(ac)
    for bad in ("AzureKeyCredential", "AZURE_OPENAI_API_KEY", "AccountKey", "list_keys"):
        assert bad not in src, bad
    body = inspect.getsource(ac._aoai_auth)
    assert src.count("api_key") == body.count("api_key"), "api_key may appear only inside _aoai_auth"
    for fn in (ac.chat_model, ac.embeddings, ac.search_client, ac.cosmos_client, ac.blob_service, ac.secret_client):
        assert not any("key" in p for p in inspect.signature(fn).parameters)
    # Cosmos, Blob, Search and Key Vault never get a key, whatever AOAI_API_KEY says.
    for fn in (ac.search_client, ac.cosmos_client, ac.blob_service, ac.secret_client):
        assert "_aoai_auth" not in inspect.getsource(fn)


def test_COM_005_aoai_uses_entra_token_unless_api_key_is_set(cfg, monkeypatch):
    monkeypatch.setattr(ac, "_token_provider", lambda: "TOKEN-PROVIDER")
    assert ac._aoai_auth(cfg) == {"azure_ad_token_provider": "TOKEN-PROVIDER"}
    keyed = cfg.model_copy(update={"aoai_api_key": "test-key-not-real"})
    assert ac._aoai_auth(keyed) == {"api_key": "test-key-not-real"}


def test_COM_005_aoai_api_key_is_a_masked_secret_setting():
    from common.config import SECRET_KEYS

    assert "AOAI_API_KEY" in SECRET_KEYS


def test_COM_005_missing_endpoint_is_a_clear_error():
    with pytest.raises(ValueError, match="COSMOS_ENDPOINT"):
        ac.cosmos_client(Settings())
