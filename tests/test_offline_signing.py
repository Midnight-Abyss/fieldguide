import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import adkit
from adkit import (
    _canonical_json,
    _sign_offline_payload,
    _verify_offline_bundle_signature,
)


def _keypair(tmp_path, name="publisher"):
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_path = tmp_path / f"{name}-private.pem"
    public_path = tmp_path / f"{name}-public.pem"
    private_path.write_bytes(private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    private_path.chmod(0o600)
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private_path, public_path


def _signed_bundle(payload, private_path):
    signature = _sign_offline_payload(payload, private_path)
    signed_payload = {**payload, "bundle_signature": signature}
    return {
        **signed_payload,
        "bundle_sha256": hashlib.sha256(_canonical_json(signed_payload)).hexdigest(),
    }


def test_offline_bundle_signature_verifies_with_independent_trusted_key(tmp_path):
    private, public = _keypair(tmp_path)
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)
    _verify_offline_bundle_signature(bundle, [public])


def test_offline_bundle_signature_rejects_tampering_and_untrusted_key(tmp_path):
    private, public = _keypair(tmp_path, "trusted")
    _other_private, other_public = _keypair(tmp_path, "other")
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)

    with pytest.raises(ValueError, match="not in the trusted key set"):
        _verify_offline_bundle_signature(bundle, [other_public])

    tampered = {**bundle, "entries": [{"source": "attacker"}]}
    with pytest.raises(ValueError, match="signature verification failed"):
        _verify_offline_bundle_signature(tampered, [public])


def test_offline_bundle_signature_rejects_noncanonical_or_wrong_length_encoding(tmp_path):
    import base64

    private, public = _keypair(tmp_path)
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)

    malformed = {**bundle, "bundle_signature": {
        **bundle["bundle_signature"], "signature": "%%%not-base64%%%"
    }}
    with pytest.raises(ValueError, match="signature is invalid"):
        _verify_offline_bundle_signature(malformed, [public])

    wrong_length = {**bundle, "bundle_signature": {
        **bundle["bundle_signature"],
        "signature": base64.b64encode(b"short").decode("ascii"),
    }}
    with pytest.raises(ValueError, match="signature is invalid"):
        _verify_offline_bundle_signature(wrong_length, [public])


def test_signed_bundle_requires_trusted_key_and_unsigned_bundle_rejects_required_trust(tmp_path):
    private, public = _keypair(tmp_path)
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)
    with pytest.raises(ValueError, match="requires 1 to 16 trusted"):
        _verify_offline_bundle_signature(bundle)
    with pytest.raises(ValueError, match="bundle is unsigned"):
        _verify_offline_bundle_signature(payload, [public])


def test_offline_bundle_rejects_duplicate_and_excessive_trusted_keys(tmp_path):
    private, public = _keypair(tmp_path)
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)
    with pytest.raises(ValueError, match="duplicate trusted signing key"):
        _verify_offline_bundle_signature(bundle, [public, public])
    with pytest.raises(ValueError, match="1 to 16"):
        _verify_offline_bundle_signature(bundle, [public] * 17)


def test_signing_key_loader_rejects_symlinks_and_insecure_private_permissions(tmp_path):
    private, public = _keypair(tmp_path)
    from adkit import _read_signing_key

    alias = tmp_path / "private-alias.pem"
    alias.symlink_to(private)
    with pytest.raises(ValueError, match="symbolic links"):
        _read_signing_key(alias, private=True)

    private.chmod(0o644)
    with pytest.raises(ValueError, match="owner-only"):
        _read_signing_key(private, private=True)


def test_offline_bundle_signature_bounds_lazy_trusted_key_iterables(tmp_path):
    private, public = _keypair(tmp_path)
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, private)
    consumed = []

    def excessive_paths():
        for index in range(1_000_000):
            consumed.append(index)
            yield public

    with pytest.raises(ValueError, match="1 to 16"):
        _verify_offline_bundle_signature(bundle, excessive_paths())
    assert len(consumed) == 17

    with pytest.raises(ValueError, match="not a string"):
        _verify_offline_bundle_signature(bundle, str(public))


@pytest.mark.parametrize("failure_stage", ["staging", "replace"])
def test_offline_import_failure_preserves_existing_index_and_cleans_staging(
    tmp_path, monkeypatch, failure_stage
):
    import sqlite3
    from types import SimpleNamespace

    import adkit

    database = tmp_path / "data" / "adkit.db"
    database.parent.mkdir()
    original = b"previous-valid-index"
    database.write_bytes(original)
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text("test fixture")

    monkeypatch.setattr(adkit, "DB", database)
    monkeypatch.setattr(adkit, "_read_offline_bundle", lambda _path: {})
    monkeypatch.setattr(
        adkit,
        "_validate_offline_bundle",
        lambda *_args: (
            [],
            {},
            {
                "bundle_sha256": "a" * 64,
                "exported_at": "2026-12-15T00:00:00Z",
                "total_techniques": 0,
            },
        ),
    )

    args = SimpleNamespace(bundle=str(bundle_path), trusted_public_key=None)
    if failure_stage == "staging":
        def fail_connect(_path):
            raise sqlite3.OperationalError("simulated staging disk failure")

        monkeypatch.setattr(adkit.sqlite3, "connect", fail_connect)
        with pytest.raises(sqlite3.OperationalError):
            adkit.cmd_import(args)
    else:
        def fail_replace(_source, _destination):
            raise OSError("simulated atomic replacement failure")

        monkeypatch.setattr(adkit.os, "replace", fail_replace)
        with pytest.raises(OSError):
            adkit.cmd_import(args)

    assert database.read_bytes() == original
    assert list(database.parent.glob("adkit.db.import.*.tmp")) == []



def _valid_source_manifest():
    return [
        {
            "name": name,
            "source_url": url,
            "revision": "a" * 40,
            "content_digest": "b" * 64,
            "retrieved_at": "2026-12-15T00:00:00+00:00",
            "license_metadata": {"status": "not-found", "files": []},
        }
        for name, url in adkit.REPOS.items()
    ]


def test_source_manifest_retrieval_timestamps_require_timezone_offsets():
    manifest = _valid_source_manifest()
    adkit._validate_source_manifest(manifest)

    manifest[0] = {**manifest[0], "retrieved_at": "2026-12-15T00:00:00"}
    with pytest.raises(ValueError, match="invalid source retrieval timestamp"):
        adkit._validate_source_manifest(manifest)


def test_offline_bundle_export_timestamp_requires_timezone_offset(tmp_path):
    private, public = _keypair(tmp_path)
    payload = {
        "format": "adkit-offline-index",
        "format_version": 1,
        "schema_version": adkit.SCHEMA_VERSION,
        "exported_at": "2026-12-15T00:00:00",
        "source_manifest": _valid_source_manifest(),
        "entries": [],
    }
    bundle = _signed_bundle(payload, private)

    with pytest.raises(ValueError, match="offline bundle export timestamp is invalid"):
        adkit._validate_offline_bundle(bundle, [public])

def test_offline_import_preserves_primary_error_when_staging_cleanup_fails(
    tmp_path, monkeypatch, capsys
):
    from pathlib import Path
    from types import SimpleNamespace

    database = tmp_path / "data" / "adkit.db"
    database.parent.mkdir()
    original = b"previous-valid-index"
    database.write_bytes(original)
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text("test fixture")

    monkeypatch.setattr(adkit, "DB", database)
    monkeypatch.setattr(adkit, "_read_offline_bundle", lambda _path: {})
    monkeypatch.setattr(
        adkit,
        "_validate_offline_bundle",
        lambda *_args: (
            [],
            {},
            {
                "bundle_sha256": "a" * 64,
                "exported_at": "2026-12-15T00:00:00Z",
                "total_techniques": 0,
            },
        ),
    )
    monkeypatch.setattr(
        adkit.os,
        "replace",
        lambda *_args: (_ for _ in ()).throw(OSError("primary replacement failure")),
    )
    original_unlink = Path.unlink
    cleanup_failed_once = False

    def fail_staging_unlink(path, *args, **kwargs):
        nonlocal cleanup_failed_once
        if path.name.startswith("adkit.db.import.") and not cleanup_failed_once:
            cleanup_failed_once = True
            raise OSError("secondary cleanup failure")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_staging_unlink)

    with pytest.raises(OSError, match="primary replacement failure"):
        adkit.cmd_import(
            SimpleNamespace(bundle=str(bundle_path), trusted_public_key=None)
        )

    assert database.read_bytes() == original
    assert "failed to remove offline import staging file" in capsys.readouterr().err
    assert len(list(database.parent.glob("adkit.db.import.*.tmp"))) == 1

def test_offline_bundle_reader_rejects_symlinks_and_non_regular_files(tmp_path):
    payload = tmp_path / "bundle.json"
    payload.write_text('{"format":"adkit-offline-index"}')
    alias = tmp_path / "bundle-alias.json"
    alias.symlink_to(payload)

    with pytest.raises(ValueError, match="regular file|safely open"):
        adkit._read_offline_bundle(alias)
    with pytest.raises(ValueError, match="regular file"):
        adkit._read_offline_bundle(tmp_path)


def test_offline_bundle_rejects_excessive_json_nesting_before_canonicalization():
    nested: object = "leaf"
    for _ in range(adkit.OFFLINE_IMPORT_MAX_JSON_DEPTH + 2):
        nested = [nested]
    with pytest.raises(ValueError, match="nesting depth limit"):
        adkit._validate_json_complexity(nested)


def test_offline_bundle_reader_normalizes_json_parser_recursion_error(tmp_path, monkeypatch):
    path = tmp_path / "bundle.json"
    path.write_text("{}")
    monkeypatch.setattr(adkit.json, "loads", lambda *_args, **_kwargs: (_ for _ in ()).throw(RecursionError()))
    with pytest.raises(ValueError, match="nesting limits"):
        adkit._read_offline_bundle(path)


def test_offline_bundle_json_node_budget_accepts_boundary_and_rejects_overflow(monkeypatch):
    monkeypatch.setattr(adkit, "OFFLINE_IMPORT_MAX_JSON_NODES", 3)
    adkit._validate_json_complexity([1, 2])
    with pytest.raises(ValueError, match="structural node limit"):
        adkit._validate_json_complexity([1, 2, 3])


def test_signing_key_loader_accumulates_short_reads(tmp_path, monkeypatch):
    private, public = _keypair(tmp_path)
    original_read = adkit.os.read

    def short_read(descriptor, size):
        return original_read(descriptor, min(size, 7))

    monkeypatch.setattr(adkit.os, "read", short_read)
    from adkit import _read_signing_key
    loaded = _read_signing_key(public, private=False)
    expected = serialization.load_pem_public_key(public.read_bytes())
    assert loaded.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    ) == expected.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def test_offline_bundle_signature_supports_overlapping_key_rotation(tmp_path):
    old_private, old_public = _keypair(tmp_path, "old")
    new_private, new_public = _keypair(tmp_path, "new")
    payload = {"format": "adkit-offline-index", "format_version": 1, "entries": []}
    bundle = _signed_bundle(payload, new_private)

    # During rotation, both the retiring and replacement keys are trusted.
    _verify_offline_bundle_signature(bundle, [old_public, new_public])

    # Once the old key is retired, it must no longer authorize the bundle.
    with pytest.raises(ValueError, match="not in the trusted key set"):
        _verify_offline_bundle_signature(bundle, [old_public])



def test_signing_key_loader_rejects_fifo_without_blocking(tmp_path):
    import os
    import pytest
    from adkit import _read_signing_key

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable on this platform")
    fifo = tmp_path / "publisher-public.pem.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        _read_signing_key(fifo, private=False)
