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

    class OversizedMetadataS3(FakeS3):
        def get_object(self, Bucket, Key):
            response = super().get_object(Bucket, Key)
            response["ContentLength"] = 9
            return response

    oversized_client = OversizedMetadataS3()
    oversized_client.items = client.items
    oversized_store = S3ArtifactStore(oversized_client, "private-artifacts", max_bundle_bytes=8)
    with pytest.raises(ArtifactIntegrityError, match="size limit"):
        oversized_store.get_signed_bundle("small.bundle")


def test_s3_bundle_transport_closes_body_after_read():
    class CloseTrackingBody(BytesIO):
        closed_after_read = False

        def close(self):
            self.closed_after_read = True
            super().close()

    class CloseTrackingS3(FakeS3):
        def __init__(self):
            super().__init__()
            self.body: CloseTrackingBody | None = None

        def get_object(self, Bucket, Key):
            item = self.items[Key]
            self.body = CloseTrackingBody(item["body"])
            return {
                "Body": self.body,
                "Metadata": item["metadata"],
                "ContentLength": len(item["body"]),
            }

    client = CloseTrackingS3()
    store = S3ArtifactStore(client, "private-artifacts")
    store.put_signed_bundle("release.bundle", b"bundle")
    assert store.get_signed_bundle("release.bundle") == b"bundle"
    assert client.body is not None
    assert client.body.closed_after_read


def test_s3_bucket_and_prefix_configuration_are_validated():
    client = FakeS3()
    with pytest.raises(ValueError):
        S3ArtifactStore(client, "bad bucket")
    with pytest.raises(ValueError):
        S3ArtifactStore(client, "valid-bucket", "safe//but-empty")


@pytest.mark.parametrize("metadata", [None, [], "sha256", 7])
def test_s3_download_rejects_non_mapping_metadata(metadata):
    class MalformedMetadataS3(FakeS3):
        def get_object(self, Bucket, Key):
            item = self.items[Key]
            return {"Body": BytesIO(item["body"]), "Metadata": metadata}

    client = MalformedMetadataS3()
    store = S3ArtifactStore(client, "private-artifacts")
    store.put_signed_bundle("release.bundle", b"bundle")
    with pytest.raises(ArtifactIntegrityError, match="metadata"):
        store.get_signed_bundle("release.bundle")


@pytest.mark.parametrize("digest", [None, 7, [], "not-a-digest"])
def test_s3_download_rejects_non_string_or_malformed_digest(digest):
    class MalformedDigestS3(FakeS3):
        def get_object(self, Bucket, Key):
            item = self.items[Key]
            return {"Body": BytesIO(item["body"]), "Metadata": {"sha256": digest}}

    client = MalformedDigestS3()
    store = S3ArtifactStore(client, "private-artifacts")
    store.put_signed_bundle("release.bundle", b"bundle")
    with pytest.raises(ArtifactIntegrityError, match="digest"):
        store.get_signed_bundle("release.bundle")


def test_s3_download_rejects_non_mapping_response():
    class MalformedResponseS3(FakeS3):
        def get_object(self, Bucket, Key):
            return []

    store = S3ArtifactStore(MalformedResponseS3(), "private-artifacts")
    with pytest.raises(ArtifactIntegrityError, match="response metadata"):
        store.get_signed_bundle("release.bundle")


@pytest.mark.parametrize(
    "bucket",
    [
        "192.168.1.10",
        "bucket..name",
        "bucket.-name",
        "bucket-.name",
        ".leading-dot",
        "trailing-dot.",
        "UPPERCASE",
        "ab",
        "a" * 64,
    ],
)
def test_s3_bucket_name_rejects_invalid_dns_compatible_names(bucket):
    with pytest.raises(ValueError, match="bucket name"):
        S3ArtifactStore(FakeS3(), bucket)


@pytest.mark.parametrize("bucket", ["valid-bucket", "a.b-c", "bucket.name-123"])
def test_s3_bucket_name_accepts_valid_dns_compatible_names(bucket):
    S3ArtifactStore(FakeS3(), bucket)


def test_s3_download_accumulates_short_reads_until_eof():
    class ShortReadBody(BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 3) if size >= 0 else 3)

    class ShortReadS3(FakeS3):
        def get_object(self, Bucket, Key):
            item = self.items[Key]
            return {
                "Body": ShortReadBody(item["body"]),
                "Metadata": item["metadata"],
                "ContentLength": len(item["body"]),
            }

    client = ShortReadS3()
    store = S3ArtifactStore(client, "private-artifacts")
    payload = b"short reads must be accumulated"
    store.put_signed_bundle("short-read.bundle", payload)

    assert store.get_signed_bundle("short-read.bundle") == payload


def test_s3_download_stops_stream_when_byte_limit_is_exceeded():
    class EndlessBody:
        def __init__(self):
            self.bytes_returned = 0
            self.closed_after_read = False

        def read(self, size=-1):
            self.bytes_returned += size
            return b"x" * size

        def close(self):
            self.closed_after_read = True

    class EndlessS3(FakeS3):
        def __init__(self):
            super().__init__()
            self.body = EndlessBody()

        def get_object(self, Bucket, Key):
            return {
                "Body": self.body,
                "Metadata": {"sha256": "0" * 64},
            }

    client = EndlessS3()
    store = S3ArtifactStore(client, "private-artifacts", max_bundle_bytes=8)
    with pytest.raises(ArtifactIntegrityError, match="size limit"):
        store.get_signed_bundle("endless.bundle")

    assert client.body.bytes_returned == 9
    assert client.body.closed_after_read is True
