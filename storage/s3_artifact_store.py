"""Optional S3 transport for signed offline bundles.

This adapter verifies transport integrity only. Bundle authenticity and trust
remain the responsibility of Fieldguide's existing Ed25519 verifier.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any


class ArtifactIntegrityError(RuntimeError):
    pass


class S3ArtifactStore:
    def __init__(self, client: Any, bucket: str, prefix: str = "fieldguide/bundles"):
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("An S3 bucket is required")
        if not isinstance(prefix, str) or prefix.startswith("/") or ".." in prefix.split("/"):
            raise ValueError("Artifact prefix must be a safe relative path")
        self.client = client
        self.bucket = bucket.strip()
        self.prefix = prefix.strip("/")

    def _key(self, name: str) -> str:
        if not isinstance(name, str) or not name or name.startswith("/"):
            raise ValueError("Artifact name is required")
        parts = name.split("/")
        if any(part in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part) for part in parts):
            raise ValueError("Artifact name contains an unsafe path segment")
        return "/".join(part for part in (self.prefix, name) if part)

    def put_signed_bundle(self, name: str, bundle: bytes) -> dict[str, str | None]:
        if not isinstance(bundle, bytes) or not bundle:
            raise ValueError("Signed bundle must be non-empty bytes")
        digest = hashlib.sha256(bundle).hexdigest()
        key = self._key(name)
        response = self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=bundle,
            Metadata={"sha256": digest, "content-kind": "fieldguide-signed-bundle"},
            ServerSideEncryption="AES256",
        )
        return {"key": key, "sha256": digest, "version_id": response.get("VersionId")}

    def get_signed_bundle(self, name: str) -> bytes:
        response = self.client.get_object(Bucket=self.bucket, Key=self._key(name))
        bundle = response["Body"].read()
        expected = response.get("Metadata", {}).get("sha256")
        if not expected or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ArtifactIntegrityError("Artifact digest is missing or malformed")
        if hashlib.sha256(bundle).hexdigest() != expected:
            raise ArtifactIntegrityError("Artifact digest mismatch")
        return bundle
