"""Optional S3 transport for signed offline bundles.

This adapter verifies transport integrity only. Bundle authenticity and trust
remain the responsibility of Fieldguide's existing Ed25519 verifier.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from typing import Any


class ArtifactIntegrityError(RuntimeError):
    pass


class S3ArtifactStore:
    def __init__(
        self,
        client: Any,
        bucket: str,
        prefix: str = "fieldguide/bundles",
        *,
        max_bundle_bytes: int = 64 * 1024 * 1024,
    ):
        bucket_name = bucket.strip() if isinstance(bucket, str) else ""
        try:
            ipaddress.ip_address(bucket_name)
            is_ip_address = True
        except ValueError:
            is_ip_address = False
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket_name)
            or ".." in bucket_name
            or ".-" in bucket_name
            or "-." in bucket_name
            or is_ip_address
        ):
            raise ValueError("A valid S3 bucket name is required")
        if (
            not isinstance(prefix, str)
            or prefix.startswith("/")
            or any(part in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part)
                   for part in prefix.strip("/").split("/"))
        ):
            raise ValueError("Artifact prefix must be a safe relative path")
        if not isinstance(max_bundle_bytes, int) or isinstance(max_bundle_bytes, bool) or not 1 <= max_bundle_bytes <= 512 * 1024 * 1024:
            raise ValueError("max_bundle_bytes must be between 1 byte and 512 MiB")
        self.client = client
        self.bucket = bucket.strip()
        self.prefix = prefix.strip("/")
        self.max_bundle_bytes = max_bundle_bytes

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
        if len(bundle) > self.max_bundle_bytes:
            raise ValueError("Signed bundle exceeds the configured size limit")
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
        if not isinstance(response, Mapping):
            raise ArtifactIntegrityError("Artifact response metadata is invalid")
        body = response.get("Body")
        if body is None or not callable(getattr(body, "read", None)):
            raise ArtifactIntegrityError("Artifact response body is unavailable")
        try:
            content_length = response.get("ContentLength")
            if content_length is not None and (
                not isinstance(content_length, int)
                or isinstance(content_length, bool)
                or content_length < 0
                or content_length > self.max_bundle_bytes
            ):
                raise ArtifactIntegrityError("Artifact exceeds the configured size limit")
            payload = bytearray()
            while True:
                remaining = self.max_bundle_bytes + 1 - len(payload)
                chunk = body.read(min(64 * 1024, remaining))
                if chunk == b"":
                    break
                if not isinstance(chunk, bytes):
                    raise ArtifactIntegrityError("Artifact body returned an invalid chunk")
                payload.extend(chunk)
                if len(payload) > self.max_bundle_bytes:
                    raise ArtifactIntegrityError("Artifact body is empty, invalid or exceeds the configured size limit")
            if not payload:
                raise ArtifactIntegrityError("Artifact body is empty, invalid or exceeds the configured size limit")
            bundle = bytes(payload)
            if content_length is not None and len(bundle) != content_length:
                raise ArtifactIntegrityError("Artifact body length does not match its declared size")
            metadata = response.get("Metadata")
            if not isinstance(metadata, Mapping):
                raise ArtifactIntegrityError("Artifact metadata is missing or malformed")
            expected = metadata.get("sha256")
            if not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None:
                raise ArtifactIntegrityError("Artifact digest is missing or malformed")
            if hashlib.sha256(bundle).hexdigest() != expected:
                raise ArtifactIntegrityError("Artifact digest mismatch")
            return bundle
        finally:
            close = getattr(body, "close", None)
            if callable(close):
                close()
