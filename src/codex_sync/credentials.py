from __future__ import annotations

import os
from typing import Any

import keyring
from keyring.errors import KeyringError, NoKeyringError

SERVICE_NAME = "codex-sync"


class CredentialStore:
    def __init__(self, backend: Any | None = None) -> None:
        self.backend = backend or keyring

    def available(self) -> bool:
        try:
            selected = self.backend.get_keyring()
            return bool(getattr(selected, "priority", 0) > 0)
        except KeyringError, RuntimeError:
            return False

    def get_redis_url(self, vault: str) -> str | None:
        environment = os.environ.get("CODEX_SYNC_REDIS_URL")
        if environment:
            return environment
        try:
            value = self.backend.get_password(SERVICE_NAME, vault)
            return str(value) if value else None
        except KeyringError, NoKeyringError, RuntimeError:
            return None

    def set_redis_url(self, vault: str, url: str) -> bool:
        try:
            if not self.available():
                return False
            self.backend.set_password(SERVICE_NAME, vault, url)
            return True
        except KeyringError, NoKeyringError, RuntimeError:
            return False

    @staticmethod
    def get_passphrase() -> str | None:
        return os.environ.get("CODEX_SYNC_PASSPHRASE")
