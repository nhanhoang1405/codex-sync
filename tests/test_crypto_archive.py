from __future__ import annotations

import base64
import io
import json
import os
import tarfile
from pathlib import Path

import pytest

from codex_sync.archive import (
    UnsafeArchiveError,
    archive_manifest,
    create_skill_archive,
    extract_skill_archive,
)
from codex_sync.crypto import (
    DecryptionError,
    KDFParameters,
    PlaintextCrypto,
    VaultCrypto,
    vault_prefix,
)


def test_encrypt_round_trip_and_nonce_uniqueness(vault_crypto: VaultCrypto) -> None:
    first = vault_crypto.encrypt(b"secret resource")
    second = vault_crypto.encrypt(b"secret resource")

    assert first != second
    assert vault_crypto.decrypt(first) == b"secret resource"
    assert vault_crypto.decrypt(second) == b"secret resource"


def test_wrong_passphrase_and_tampering_are_rejected(vault_crypto: VaultCrypto) -> None:
    params = KDFParameters(
        salt=base64.b64encode(b"0123456789abcdef").decode(),
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
    )
    wrong = VaultCrypto.from_passphrase("wrong", params)
    encrypted = vault_crypto.encrypt(b"protected")
    with pytest.raises(DecryptionError):
        wrong.decrypt(encrypted)

    envelope = json.loads(encrypted)
    ciphertext = bytearray(base64.b64decode(envelope["c"]))
    ciphertext[-1] ^= 1
    envelope["c"] = base64.b64encode(ciphertext).decode()
    with pytest.raises(DecryptionError):
        vault_crypto.decrypt(json.dumps(envelope).encode())


def test_resource_identifiers_and_vault_prefix_are_opaque(vault_crypto: VaultCrypto) -> None:
    locator = "repository\0payroll\0config\0.codex/config.toml"
    resource_id = vault_crypto.resource_id(locator)

    assert "payroll" not in resource_id
    assert "config" not in resource_id
    assert vault_prefix("family secrets") != vault_prefix("work secrets")
    assert "family" not in vault_prefix("family secrets")


def test_plaintext_crypto_is_pass_through_but_hashes_resource_ids() -> None:
    crypto = PlaintextCrypto()
    content = b'{"path":"global/config.toml","content":"visible"}'

    assert not crypto.encryption_enabled
    assert crypto.encrypt(content) == content
    assert crypto.decrypt(content) == content
    assert "config" not in crypto.resource_id("global/config.toml")


def test_skill_archive_is_deterministic_and_preserves_modes(tmp_path: Path) -> None:
    skill = tmp_path / "my-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: mine\n---\n")
    script = skill / "scripts" / "run.sh"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    first = create_skill_archive(skill)
    os.utime(script, ns=(999_000_000_000, 999_000_000_000))
    second = create_skill_archive(skill)

    assert first == second
    assert archive_manifest(first)["scripts/run.sh"].mode == 0o755

    destination = tmp_path / "restored"
    extract_skill_archive(first, destination)
    assert (destination / "SKILL.md").read_text().startswith("---")
    assert (destination / "scripts" / "run.sh").stat().st_mode & 0o111


def test_skill_archive_skips_symlinks(tmp_path: Path) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("instructions")
    (skill / "secret-link").symlink_to(tmp_path / "outside")
    (skill / ".env.local").write_text("TOKEN=secret")
    generated = skill / "node_modules" / "package"
    generated.mkdir(parents=True)
    (generated / "index.js").write_text("generated")

    manifest = archive_manifest(create_skill_archive(skill))

    assert "SKILL.md" in manifest
    assert "secret-link" not in manifest
    assert ".env.local" not in manifest
    assert all(not path.startswith("node_modules") for path in manifest)


@pytest.mark.parametrize("unsafe_name", ["../escape", "/absolute", "a/../../escape"])
def test_archive_traversal_is_rejected(tmp_path: Path, unsafe_name: str) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(unsafe_name)
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))

    with pytest.raises(UnsafeArchiveError):
        extract_skill_archive(buffer.getvalue(), tmp_path / "destination")
