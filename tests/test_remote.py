from __future__ import annotations

import json

import pytest

from codex_sync.crypto import DecryptionError
from codex_sync.remote import ConcurrentUpdateError, RedisVault


def test_vault_initialize_unlock_and_wrong_passphrase(redis_vault: RedisVault) -> None:
    crypto, initialized = redis_vault.initialize_or_unlock("passphrase")

    assert initialized
    assert crypto.decrypt(crypto.encrypt(b"ok")) == b"ok"
    _, initialized_again = redis_vault.initialize_or_unlock("passphrase")
    assert not initialized_again
    with pytest.raises(DecryptionError):
        redis_vault.unlock("wrong")


def test_publish_compare_and_set_and_history_pruning(redis_vault: RedisVault) -> None:
    for index in range(25):
        expected = None if index == 0 else f"v{index - 1}"
        redis_vault.publish("opaque", expected, f"v{index}", f"payload-{index}".encode())

    assert redis_vault.head("opaque") == "v24"
    assert redis_vault.history("opaque") == [f"v{index}" for index in range(24, 4, -1)]
    assert redis_vault.encrypted_version("opaque", "v4") is None
    with pytest.raises(ConcurrentUpdateError):
        redis_vault.publish("opaque", "v1", "lost-update", b"payload")


def test_remote_removal_is_explicit(redis_vault: RedisVault) -> None:
    redis_vault.publish("opaque", None, "v1", b"payload")

    assert redis_vault.remove("opaque")
    assert redis_vault.head("opaque") is None
    assert redis_vault.resource_ids() == []


def test_only_schema_kdf_and_encrypted_verifier_are_in_metadata(
    redis_vault: RedisVault,
) -> None:
    redis_vault.initialize_or_unlock("do not store me")

    raw = redis_vault.client.get(redis_vault.metadata_key)
    document = json.loads(raw)

    assert set(document) == {"schema", "mode", "kdf", "verifier"}
    assert document["mode"] == "encrypted"
    assert b"do not store me" not in raw


def test_blank_passphrase_creates_and_unlocks_plaintext_vault(
    redis_vault: RedisVault,
) -> None:
    crypto, initialized = redis_vault.initialize_or_unlock("")

    assert initialized
    assert not crypto.encryption_enabled
    assert redis_vault.metadata().mode == "plaintext"
    assert redis_vault.unlock("").encrypt(b"visible") == b"visible"
    with pytest.raises(ValueError, match="leave the passphrase blank"):
        redis_vault.unlock("unexpected")

    raw = redis_vault.client.get(redis_vault.metadata_key)
    assert json.loads(raw) == {"mode": "plaintext", "schema": 1}


def test_existing_encrypted_metadata_without_mode_remains_compatible(
    redis_vault: RedisVault,
) -> None:
    redis_vault.initialize_or_unlock("passphrase")
    raw = redis_vault.client.get(redis_vault.metadata_key)
    document = json.loads(raw)
    document.pop("mode")
    redis_vault.client.set(redis_vault.metadata_key, json.dumps(document).encode())

    assert redis_vault.metadata().mode == "encrypted"
    assert redis_vault.unlock("passphrase").encryption_enabled
    with pytest.raises(ValueError, match="passphrase is required"):
        redis_vault.unlock("")
