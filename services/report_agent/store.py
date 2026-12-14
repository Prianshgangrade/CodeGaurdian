"""Report file stores (context/01 D14): local folder or Azure Blob Storage."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from common.config import Settings

CONTENT_TYPES = {"report.html": "text/html", "report.pdf": "application/pdf", "report.json": "application/json"}


class ReportStore(Protocol):
    def save(self, scan_id: str, files: dict[str, bytes]) -> dict[str, str]:
        """files: {'report.html': bytes, ...} -> links {'html': url, 'pdf': url, 'json': url}"""


def _links(urls: dict[str, str]) -> dict[str, str]:
    return {name.split(".")[-1]: url for name, url in urls.items()}


class LocalReportStore:
    def __init__(self, base: str | Path):
        self.base = Path(base)

    def save(self, scan_id: str, files: dict[str, bytes]) -> dict[str, str]:
        folder = self.base / scan_id
        folder.mkdir(parents=True, exist_ok=True)
        urls = {}
        for name, data in files.items():
            (folder / name).write_bytes(data)
            urls[name] = (folder / name).resolve().as_uri()
        return _links(urls)


class BlobReportStore:
    """Uploads <scan_id>/report.* and returns read-only user-delegation SAS links valid 7 days. UNVERIFIED against live Azure.
    `service` is injectable (a BlobServiceClient); default is built keyless via common.azure_clients."""

    def __init__(self, cfg: Settings, service: Any = None):
        self.cfg, self._service = cfg, service

    def _svc(self) -> Any:
        if self._service is None:
            from common.azure_clients import blob_service

            self._service = blob_service(self.cfg)
        return self._service

    def save(self, scan_id: str, files: dict[str, bytes]) -> dict[str, str]:
        from azure.storage.blob import BlobSasPermissions, ContentSettings, generate_blob_sas

        svc, container = self._svc(), self.cfg.report_container
        client = svc.get_container_client(container)
        now = datetime.now(UTC)
        expiry = now + timedelta(days=7)
        key = svc.get_user_delegation_key(now - timedelta(minutes=5), expiry)
        urls = {}
        for name, data in files.items():
            blob = f"{scan_id}/{name}"
            client.upload_blob(
                blob, data, overwrite=True, content_settings=ContentSettings(content_type=CONTENT_TYPES[name])
            )
            sas = generate_blob_sas(
                account_name=svc.account_name,
                container_name=container,
                blob_name=blob,
                user_delegation_key=key,
                permission=BlobSasPermissions(read=True),
                expiry=expiry,
            )
            urls[name] = f"{svc.url.rstrip('/')}/{container}/{blob}?{sas}"
        return _links(urls)
