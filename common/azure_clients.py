"""Azure client factories. Keyless: every client authenticates with DefaultAzureCredential (az login locally, managed identity in Azure)."""

from __future__ import annotations

from functools import lru_cache

from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from azure.keyvault.secrets import SecretClient
from azure.search.documents import SearchClient
from azure.search.documents.indexes import SearchIndexClient
from azure.storage.blob import BlobServiceClient
from langchain_openai import AzureChatOpenAI, AzureOpenAIEmbeddings

from common.config import Settings

AOAI_SCOPE = "https://cognitiveservices.azure.com/.default"


@lru_cache(maxsize=1)
def credential() -> DefaultAzureCredential:
    return DefaultAzureCredential()


def _require(value: str | None, name: str) -> str:
    if not value:
        raise ValueError(f"{name} is not configured")
    return value


def _token_provider():
    return get_bearer_token_provider(credential(), AOAI_SCOPE)


def _aoai_auth(cfg: Settings) -> dict:
    """Keyless Entra auth by default; an API key only when AOAI_API_KEY is set (local-dev fallback, D18)."""
    if cfg.aoai_api_key:
        return {"api_key": cfg.aoai_api_key}
    return {"azure_ad_token_provider": _token_provider()}


def chat_model(cfg: Settings, temperature: float | None = 0) -> AzureChatOpenAI:
    return AzureChatOpenAI(
        azure_endpoint=_require(cfg.aoai_endpoint, "AOAI_ENDPOINT"),
        azure_deployment=cfg.chat_deployment,
        api_version=_require(cfg.aoai_api_version, "AOAI_API_VERSION"),
        **_aoai_auth(cfg),
        temperature=temperature,
    )


def embeddings(cfg: Settings) -> AzureOpenAIEmbeddings:
    return AzureOpenAIEmbeddings(
        azure_endpoint=_require(cfg.aoai_endpoint, "AOAI_ENDPOINT"),
        azure_deployment=cfg.embed_deployment,
        api_version=_require(cfg.aoai_api_version, "AOAI_API_VERSION"),
        **_aoai_auth(cfg),
    )


def search_client(cfg: Settings, index: str | None = None) -> SearchClient:
    return SearchClient(_require(cfg.search_endpoint, "SEARCH_ENDPOINT"), index or cfg.search_index, credential())


def search_index_client(cfg: Settings) -> SearchIndexClient:
    return SearchIndexClient(_require(cfg.search_endpoint, "SEARCH_ENDPOINT"), credential())


def cosmos_client(cfg: Settings) -> CosmosClient:
    return CosmosClient(_require(cfg.cosmos_endpoint, "COSMOS_ENDPOINT"), credential())


def blob_service(cfg: Settings) -> BlobServiceClient:
    return BlobServiceClient(_require(cfg.blob_account_url, "BLOB_ACCOUNT_URL"), credential())


def secret_client(cfg: Settings) -> SecretClient:
    return SecretClient(_require(cfg.keyvault_url, "KEYVAULT_URL"), credential())
