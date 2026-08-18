from __future__ import annotations

import time
from collections.abc import Iterable
from pathlib import Path

from .credentials import CredentialStore
from .crypto import DecryptionError, VaultCipher
from .models import SCHEMA_VERSION, DoctorCheck, RepoRegistration
from .paths import AppPaths
from .remote import RedisVault
from .state import StateDatabase


def run_doctor(
    paths: AppPaths,
    credentials: CredentialStore,
    remote: RedisVault | None,
    crypto: VaultCipher | None,
    state: StateDatabase | None,
    redis_url: str | None,
    repositories: Iterable[RepoRegistration] = (),
    expected_encryption: bool | None = None,
) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    checks.append(
        DoctorCheck(
            "keyring",
            credentials.available(),
            "Ubuntu Secret Service is available"
            if credentials.available()
            else "unavailable; set CODEX_SYNC_REDIS_URL for this process",
        )
    )
    checks.append(
        DoctorCheck(
            "transport",
            bool(redis_url and redis_url.startswith("rediss://")),
            "TLS enabled"
            if redis_url and redis_url.startswith("rediss://")
            else "redis:// is plaintext; rediss:// is recommended",
        )
    )
    for name, path in (
        ("config directory", paths.config_dir),
        ("state directory", paths.state_dir),
        ("Codex home", paths.codex_home),
        ("personal skills", paths.user_skills_dir),
    ):
        checks.append(_path_check(name, path))
    for repository in repositories:
        checks.append(
            DoctorCheck(
                f"repository:{repository.name}",
                repository.path.is_dir(),
                str(repository.path),
            )
        )
    if state is not None:
        try:
            schema = state.schema_version()
            checks.append(
                DoctorCheck(
                    "local schema",
                    schema == SCHEMA_VERSION,
                    f"schema {schema}",
                )
            )
        except Exception as exc:
            checks.append(DoctorCheck("local schema", False, str(exc)))
    if remote is None:
        checks.append(DoctorCheck("Redis", False, "not configured"))
        checks.append(DoctorCheck("vault", False, "not unlocked"))
        return checks
    try:
        remote.ping()
        checks.append(DoctorCheck("Redis", True, "connection successful"))
        metadata = remote.metadata()
        checks.append(
            DoctorCheck(
                "remote schema",
                metadata.schema == SCHEMA_VERSION,
                f"schema {metadata.schema}",
            )
        )
        if expected_encryption is not None:
            checks.append(
                DoctorCheck(
                    "vault mode",
                    metadata.encryption_enabled == expected_encryption,
                    "matches this device"
                    if metadata.encryption_enabled == expected_encryption
                    else "remote encryption mode differs from this device",
                )
            )
        drift = abs(remote.server_time() - time.time())
        checks.append(
            DoctorCheck(
                "clock drift",
                drift <= 5.0,
                f"{drift:.3f}s (newest-wins requires clocks within 5s)",
            )
        )
        if not metadata.encryption_enabled:
            checks.append(DoctorCheck("vault", True, "plaintext vault is accessible"))
            checks.append(
                DoctorCheck(
                    "encryption",
                    False,
                    "disabled; Redis can read synchronized paths and contents",
                )
            )
        elif crypto is None:
            checks.append(DoctorCheck("vault", False, "passphrase not supplied"))
        else:
            if metadata.verifier is None:
                raise ValueError("encrypted vault verifier is missing")
            crypto.decrypt(metadata.verifier)
            checks.append(DoctorCheck("vault", True, "decryption successful"))
            checks.append(DoctorCheck("encryption", True, "AES-256-GCM enabled"))
    except (DecryptionError, ValueError) as exc:
        checks.append(DoctorCheck("vault", False, str(exc)))
    except Exception as exc:
        checks.append(DoctorCheck("Redis", False, str(exc)))
    return checks


def _path_check(name: str, path: Path) -> DoctorCheck:
    if path.exists():
        return DoctorCheck(name, path.is_dir(), str(path))
    parent = next((candidate for candidate in (path, *path.parents) if candidate.exists()), None)
    writable = bool(parent and parent.is_dir())
    return DoctorCheck(name, writable, f"will be created at {path}")
