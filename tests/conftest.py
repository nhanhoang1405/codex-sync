from __future__ import annotations

import base64
from pathlib import Path

import fakeredis
import pytest

from codex_sync.crypto import KDFParameters, VaultCrypto
from codex_sync.paths import AppPaths
from codex_sync.remote import RedisVault


@pytest.fixture
def app_paths(tmp_path: Path) -> AppPaths:
    return AppPaths(
        config_dir=tmp_path / "xdg-config" / "codex-sync",
        state_dir=tmp_path / "xdg-state" / "codex-sync",
        codex_home=tmp_path / "home" / ".codex",
        user_skills_dir=tmp_path / "home" / ".agents" / "skills",
    )


@pytest.fixture
def vault_crypto() -> VaultCrypto:
    params = KDFParameters(
        salt=base64.b64encode(b"0123456789abcdef").decode(),
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
    )
    return VaultCrypto.from_passphrase("correct horse battery staple", params)


@pytest.fixture
def redis_vault() -> RedisVault:
    return RedisVault(fakeredis.FakeRedis(), "test-vault")
