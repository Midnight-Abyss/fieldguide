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



def test_s3_bundle_transport_enforces_upload_and_download_size_limits():
    client = FakeS3()
    store = S3ArtifactStore(client, "private-artifacts", max_bundle_bytes=8)
    with pytest.raises(ValueError, match="size limit"):
        store.put_signed_bundle("oversized.bundle", b"012345678")
    store.put_signed_bundle("small.bundle", b"12345678")
    response = client.get_object(Bucket="private-artifacts", Key="fieldguide/bundles/small.bundle")
    response["ContentLength"] = 9
    original_get = client.get_object
    client.get_object = lambda **kwargs: response
    with pytest.raises(ArtifactIntegrityError, match="size limit"):
        store.get_signed_bundle("small.bundle")
    client.get_object = original_get


def test_s3_bundle_transport_closes_body_after_read():
    class CloseTrackingBody(BytesIO):
        closed_after_read = False
        def close(self):
            self.closed_after_read = True
            super().close()

    client = FakeS3()
    store = S3ArtifactStore(client, "private-artifacts")
    store.put_signed_bundle("release.bundle", b"bundle")
    item = client.items["fieldguide/bundles/release.bundle"]
    body = CloseTrackingBody(item["body"])
    client.get_object = lambda **kwargs: {"Body": body, "Metadata": item["metadata"], "ContentLength": len(item["body"])}
    assert store.get_signed_bundle("release.bundle") == b"bundle"
    assert body.closed_after_read


def test_s3_bucket_and_prefix_configuration_are_validated():
    client = FakeS3()
    with pytest.raises(ValueError):
        S3ArtifactStore(client, "bad bucket")
    with pytest.raises(ValueError):
        S3ArtifactStore(client, "valid-bucket", "safe//but-empty")
