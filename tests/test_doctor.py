from __future__ import annotations

from typing import Any, cast

from codex_sync.credentials import CredentialStore
from codex_sync.doctor import run_doctor
from codex_sync.paths import AppPaths
from codex_sync.remote import RedisVault


class UnavailableKeyring:
    priority = 0

    def get_keyring(self) -> UnavailableKeyring:
        return self


def test_doctor_warns_when_vault_encryption_is_disabled(
    app_paths: AppPaths, redis_vault: RedisVault
) -> None:
    crypto, _ = redis_vault.initialize_or_unlock("")
    credentials = CredentialStore(cast(Any, UnavailableKeyring()))

    checks = run_doctor(
        app_paths,
        credentials,
        redis_vault,
        crypto,
        None,
        "redis://example",
    )
    by_name = {check.name: check for check in checks}

    assert by_name["vault"].ok
    assert not by_name["encryption"].ok
    assert "Redis can read" in by_name["encryption"].detail


def test_doctor_detects_vault_mode_mismatch(app_paths: AppPaths, redis_vault: RedisVault) -> None:
    crypto, _ = redis_vault.initialize_or_unlock("")
    credentials = CredentialStore(cast(Any, UnavailableKeyring()))

    checks = run_doctor(
        app_paths,
        credentials,
        redis_vault,
        crypto,
        None,
        "redis://example",
        expected_encryption=True,
    )

    mode = next(check for check in checks if check.name == "vault mode")
    assert not mode.ok
    assert "differs" in mode.detail
