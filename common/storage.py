"""Object storage for fetch bodies, inference transcripts, and WORM log export.

Two backends behind one interface. The local backend is for development and for
the on-host staging copy; its files are ordinary, writable files. The S3 backend
gives an unalterable copy only if the bucket itself has object lock with a
default retention period: this code neither sets retention on the objects it
writes nor checks the bucket. The `object_lock` config value only suppresses a
warning. Whatever the backend, an exported copy protects only entries that
were exported, and only in the form they had when exported.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


class Storage(ABC):
    @abstractmethod
    def put(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str:
        """Store `data` at `key`. Returns a locator string for the log."""

    @abstractmethod
    def get(self, key: str) -> bytes: ...

    @abstractmethod
    def exists(self, key: str) -> bool: ...


class LocalStorage(Storage):
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        # Keys are generated internally (hashes, timestamps, seq numbers), never
        # taken from agent input. The traversal guard is belt-and-braces against
        # a future caller forgetting that.
        candidate = (self.root / key).resolve()
        if not candidate.is_relative_to(self.root.resolve()):
            raise ValueError(f"storage key escapes root: {key!r}")
        return candidate

    def put(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return f"file://{path}"

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def exists(self, key: str) -> bool:
        return self._path(key).exists()


class S3Storage(Storage):
    """S3-compatible backend (DigitalOcean Spaces, Backblaze B2, AWS S3).

    This class neither creates the bucket nor sets object-lock retention on
    the objects it writes, so immutability depends entirely on the bucket's
    default retention being configured. Verify that before relying on it.
    (The provisioning guide this used to point to is not in this repository.)
    """

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        region: str,
        access_key: str,
        secret_key: str,
    ) -> None:
        try:
            import boto3  # imported lazily so dev does not need the dependency
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "S3 storage backend requires boto3: pip install boto3"
            ) from exc

        self.bucket = bucket
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=region,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
        )

    def put(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str:
        self._client.put_object(
            Bucket=self.bucket, Key=key, Body=data, ContentType=content_type
        )
        return f"s3://{self.bucket}/{key}"

    def get(self, key: str) -> bytes:
        return self._client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def exists(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self._client.head_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError:
            return False


def build_storage(config_section: dict[str, Any], local_root: str | Path) -> Storage:
    backend = (config_section.get("backend") or "local").lower()
    if backend == "local":
        return LocalStorage(local_root)
    if backend == "s3":
        import os

        s3 = config_section.get("s3") or {}
        missing = [k for k in ("endpoint", "bucket", "region") if not s3.get(k)]
        if missing:
            raise ValueError(f"s3 storage backend missing config: {missing}")
        if not s3.get("object_lock"):
            log.warning(
                "S3 storage configured WITHOUT object_lock. The WORM export is "
                "not immutable; log tampering will be detectable but not prevented."
            )
        access_key = os.environ["STORAGE_ACCESS_KEY"]
        secret_key = os.environ["STORAGE_SECRET_KEY"]

        return S3Storage(
            endpoint=s3["endpoint"],
            bucket=s3["bucket"],
            region=s3["region"],
            access_key=access_key,
            secret_key=secret_key,
        )
    raise ValueError(f"unknown storage backend: {backend!r}")
