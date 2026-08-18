from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import zlib
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class DecryptionError(ValueError):
    """Raised when a vault payload cannot be authenticated."""


class VaultCipher(Protocol):
    encryption_enabled: bool

    def resource_id(self, canonical_locator: str) -> str: ...

    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, envelope: bytes | str) -> bytes: ...


@dataclass(frozen=True, slots=True)
class KDFParameters:
    salt: str
    time_cost: int = 3
    memory_cost: int = 65536
    parallelism: int = 4
    hash_len: int = 32

    @classmethod
    def create(cls) -> KDFParameters:
        return cls(salt=base64.b64encode(os.urandom(16)).decode("ascii"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> KDFParameters:
        return cls(
            salt=str(value["salt"]),
            time_cost=int(value.get("time_cost", 3)),
            memory_cost=int(value.get("memory_cost", 65536)),
            parallelism=int(value.get("parallelism", 4)),
            hash_len=int(value.get("hash_len", 32)),
        )


class VaultCrypto:
    _AAD = b"codex-sync:v1"
    encryption_enabled = True

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("vault key must be 256 bits")
        self._identifier_key = hmac.new(
            key, b"codex-sync:v1:resource-identifiers", hashlib.sha256
        ).digest()
        encryption_key = hmac.new(key, b"codex-sync:v1:encryption", hashlib.sha256).digest()
        self._aes = AESGCM(encryption_key)

    @classmethod
    def from_passphrase(cls, passphrase: str, params: KDFParameters) -> VaultCrypto:
        if not passphrase:
            raise ValueError("passphrase cannot be empty")
        key = hash_secret_raw(
            secret=passphrase.encode(),
            salt=base64.b64decode(params.salt, validate=True),
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            type=Type.ID,
        )
        return cls(key)

    def resource_id(self, canonical_locator: str) -> str:
        digest = hmac.new(self._identifier_key, canonical_locator.encode(), hashlib.sha256).digest()
        return base64.b32encode(digest).decode("ascii").rstrip("=").lower()

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        compressed = zlib.compress(plaintext, level=9)
        ciphertext = self._aes.encrypt(nonce, compressed, self._AAD)
        envelope = {
            "v": 1,
            "n": base64.b64encode(nonce).decode("ascii"),
            "c": base64.b64encode(ciphertext).decode("ascii"),
        }
        return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()

    def decrypt(self, envelope: bytes | str) -> bytes:
        try:
            raw = envelope.encode() if isinstance(envelope, str) else envelope
            value = json.loads(raw)
            if value.get("v") != 1:
                raise DecryptionError("unsupported encrypted payload version")
            nonce = base64.b64decode(value["n"], validate=True)
            ciphertext = base64.b64decode(value["c"], validate=True)
            if len(nonce) != 12:
                raise DecryptionError("invalid nonce")
            compressed = self._aes.decrypt(nonce, ciphertext, self._AAD)
            return zlib.decompress(compressed)
        except (
            InvalidTag,
            ValueError,
            KeyError,
            TypeError,
            zlib.error,
            json.JSONDecodeError,
        ) as exc:
            if isinstance(exc, DecryptionError):
                raise
            raise DecryptionError("wrong passphrase or tampered ciphertext") from exc


class PlaintextCrypto:
    """Pass-through storage selected explicitly by using a blank passphrase."""

    encryption_enabled = False

    def resource_id(self, canonical_locator: str) -> str:
        digest = hashlib.sha256(
            b"codex-sync:v1:plaintext-resource:" + canonical_locator.encode()
        ).digest()
        return base64.b32encode(digest).decode("ascii").rstrip("=").lower()

    def encrypt(self, plaintext: bytes) -> bytes:
        return plaintext

    def decrypt(self, envelope: bytes | str) -> bytes:
        return envelope.encode() if isinstance(envelope, str) else envelope


def vault_prefix(vault_name: str) -> str:
    digest = hashlib.sha256(vault_name.encode()).hexdigest()
    return f"codex-sync:v1:{digest[:32]}"
