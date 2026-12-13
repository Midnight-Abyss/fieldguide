from io import BytesIO

import pytest

from storage.s3_artifact_store import ArtifactIntegrityError, S3ArtifactStore


class FakeS3:
    def __init__(self):
        self.items = {}

    def put_object(self, **kwargs):
        self.items[kwargs["Key"]] = {
            "body": kwargs["Body"],
            "metadata": kwargs["Metadata"],
        }
        return {"VersionId": "bundle-v1"}

    def get_object(self, Bucket, Key):
        item = self.items[Key]
        return {"Body": BytesIO(item["body"]), "Metadata": item["metadata"]}


def test_s3_bundle_transport_preserves_bytes_and_checks_digest():
    client = FakeS3()
    store = S3ArtifactStore(client, "private-artifacts")
    bundle = b"signed-offline-bundle"
    result = store.put_signed_bundle("release-001.bundle", bundle)
    assert result["version_id"] == "bundle-v1"
    assert store.get_signed_bundle("release-001.bundle") == bundle


def test_s3_bundle_transport_rejects_traversal_and_tampering():
    client = FakeS3()
    store = S3ArtifactStore(client, "private-artifacts")
    with pytest.raises(ValueError):
        store.put_signed_bundle("../escape", b"bundle")
    store.put_signed_bundle("release-001.bundle", b"bundle")
    client.items["fieldguide/bundles/release-001.bundle"]["body"] = b"tampered"
    with pytest.raises(ArtifactIntegrityError):
        store.get_signed_bundle("release-001.bundle")
