from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, cast

import redis
from redis.exceptions import ResponseError, WatchError

from .crypto import KDFParameters, PlaintextCrypto, VaultCipher, VaultCrypto, vault_prefix
from .models import HISTORY_LIMIT, SCHEMA_VERSION

PUBLISH_LUA = """
local current = redis.call('GET', KEYS[1])
if not current then current = '' end
if current ~= ARGV[1] then return {0, current} end
redis.call('HSET', KEYS[3], ARGV[2], ARGV[3])
redis.call('LPUSH', KEYS[2], ARGV[2])
redis.call('SET', KEYS[1], ARGV[2])
redis.call('SADD', KEYS[4], ARGV[4])
local stale = redis.call('LRANGE', KEYS[2], ARGV[5], -1)
redis.call('LTRIM', KEYS[2], 0, tonumber(ARGV[5]) - 1)
for _, version in ipairs(stale) do redis.call('HDEL', KEYS[3], version) end
return {1, ARGV[2]}
"""


class ConcurrentUpdateError(RuntimeError):
    def __init__(self, expected: str | None, actual: str | None) -> None:
        super().__init__(f"remote head changed (expected {expected!r}, found {actual!r})")
        self.expected = expected
        self.actual = actual


class VaultNotInitializedError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class VaultMetadata:
    schema: int
    mode: str
    kdf: KDFParameters | None = None
    verifier: bytes | None = None

    @property
    def encryption_enabled(self) -> bool:
        return self.mode == "encrypted"


class RedisVault:
    def __init__(self, client: Any, vault_name: str) -> None:
        self.client = client
        self.vault_name = vault_name
        self.prefix = vault_prefix(vault_name)

    @classmethod
    def from_url(cls, url: str, vault_name: str) -> RedisVault:
        return cls(redis.Redis.from_url(url, decode_responses=False), vault_name)

    @property
    def metadata_key(self) -> str:
        return f"{self.prefix}:meta"

    @property
    def index_key(self) -> str:
        return f"{self.prefix}:index"

    def ping(self) -> bool:
        return bool(self.client.ping())

    def initialize_or_unlock(self, passphrase: str) -> tuple[VaultCipher, bool]:
        existing = self.client.get(self.metadata_key)
        if existing is None:
            if passphrase:
                params = KDFParameters.create()
                crypto: VaultCipher = VaultCrypto.from_passphrase(passphrase, params)
                verifier = crypto.encrypt(b"codex-sync vault verifier")
                metadata_document = {
                    "schema": SCHEMA_VERSION,
                    "mode": "encrypted",
                    "kdf": params.to_dict(),
                    "verifier": verifier.decode(),
                }
            else:
                crypto = PlaintextCrypto()
                metadata_document = {
                    "schema": SCHEMA_VERSION,
                    "mode": "plaintext",
                }
            document = json.dumps(metadata_document, sort_keys=True, separators=(",", ":")).encode()
            if self.client.set(self.metadata_key, document, nx=True):
                return crypto, True
            existing = self.client.get(self.metadata_key)
        metadata = self._parse_metadata(existing)
        return self._unlock_metadata(metadata, passphrase), False

    def unlock(self, passphrase: str) -> VaultCipher:
        return self._unlock_metadata(self.metadata(), passphrase)

    @staticmethod
    def _unlock_metadata(metadata: VaultMetadata, passphrase: str) -> VaultCipher:
        if not metadata.encryption_enabled:
            if passphrase:
                raise ValueError("vault uses plaintext mode; leave the passphrase blank")
            return PlaintextCrypto()
        if not passphrase:
            raise ValueError("passphrase is required for this encrypted vault")
        if metadata.kdf is None or metadata.verifier is None:
            raise ValueError("encrypted vault metadata is incomplete")
        crypto = VaultCrypto.from_passphrase(passphrase, metadata.kdf)
        if crypto.decrypt(metadata.verifier) != b"codex-sync vault verifier":
            raise ValueError("vault verifier is invalid")
        return crypto

    def metadata(self) -> VaultMetadata:
        value = self.client.get(self.metadata_key)
        if value is None:
            raise VaultNotInitializedError(f"vault {self.vault_name!r} is not initialized")
        return self._parse_metadata(value)

    def _parse_metadata(self, raw: bytes | str | None) -> VaultMetadata:
        if raw is None:
            raise VaultNotInitializedError(f"vault {self.vault_name!r} is not initialized")
        value = json.loads(_text(raw))
        schema = int(value["schema"])
        if schema != SCHEMA_VERSION:
            raise ValueError(f"unsupported remote schema: {schema}")
        mode = str(value.get("mode", "encrypted"))
        if mode not in {"encrypted", "plaintext"}:
            raise ValueError(f"unsupported vault mode: {mode!r}")
        if mode == "plaintext":
            return VaultMetadata(schema=schema, mode=mode)
        return VaultMetadata(
            schema=schema,
            mode=mode,
            kdf=KDFParameters.from_dict(value["kdf"]),
            verifier=value["verifier"].encode(),
        )

    def head(self, resource_id: str) -> str | None:
        value = self.client.get(self._head_key(resource_id))
        return _text(value) if value is not None else None

    def encrypted_version(self, resource_id: str, version_id: str) -> bytes | None:
        value = self.client.hget(self._versions_key(resource_id), version_id)
        return _bytes(value) if value is not None else None

    def encrypted_head(self, resource_id: str) -> tuple[str, bytes] | None:
        version = self.head(resource_id)
        if version is None:
            return None
        payload = self.encrypted_version(resource_id, version)
        if payload is None:
            raise RuntimeError(f"remote head {version!r} has no snapshot payload")
        return version, payload

    def resource_ids(self) -> list[str]:
        return sorted(_text(value) for value in self.client.smembers(self.index_key))

    def history(self, resource_id: str) -> list[str]:
        values = self.client.lrange(self._history_key(resource_id), 0, -1)
        return [_text(value) for value in values]

    def publish(
        self,
        resource_id: str,
        expected_head: str | None,
        version_id: str,
        encrypted_payload: bytes,
        history_limit: int = HISTORY_LIMIT,
    ) -> None:
        keys = [
            self._head_key(resource_id),
            self._history_key(resource_id),
            self._versions_key(resource_id),
            self.index_key,
        ]
        args = [expected_head or "", version_id, encrypted_payload, resource_id, history_limit]
        try:
            result = self.client.eval(PUBLISH_LUA, len(keys), *keys, *args)
            success = int(result[0]) == 1
            actual = _text(result[1]) or None
            if not success:
                raise ConcurrentUpdateError(expected_head, actual)
        except ResponseError as exc:
            if "unknown command" not in str(exc).lower() and "eval" not in str(exc).lower():
                raise
            self._publish_transactional(
                resource_id, expected_head, version_id, encrypted_payload, history_limit
            )

    def _publish_transactional(
        self,
        resource_id: str,
        expected_head: str | None,
        version_id: str,
        encrypted_payload: bytes,
        history_limit: int,
    ) -> None:
        head_key = self._head_key(resource_id)
        history_key = self._history_key(resource_id)
        versions_key = self._versions_key(resource_id)
        while True:
            pipeline = self.client.pipeline()
            try:
                pipeline.watch(head_key)
                current_raw = pipeline.get(head_key)
                current = _text(current_raw) if current_raw is not None else None
                if current != expected_head:
                    raise ConcurrentUpdateError(expected_head, current)
                stale_raw = pipeline.lrange(history_key, history_limit - 1, -1)
                stale = [_text(value) for value in stale_raw]
                pipeline.multi()
                pipeline.hset(versions_key, version_id, encrypted_payload)
                pipeline.lpush(history_key, version_id)
                pipeline.set(head_key, version_id)
                pipeline.sadd(self.index_key, resource_id)
                pipeline.ltrim(history_key, 0, history_limit - 1)
                if stale:
                    pipeline.hdel(versions_key, *stale)
                pipeline.execute()
                return
            except WatchError:
                continue
            finally:
                pipeline.reset()

    def remove(self, resource_id: str) -> bool:
        pipeline = self.client.pipeline(transaction=True)
        pipeline.delete(self._head_key(resource_id))
        pipeline.delete(self._history_key(resource_id))
        pipeline.delete(self._versions_key(resource_id))
        pipeline.srem(self.index_key, resource_id)
        result = pipeline.execute()
        return any(bool(value) for value in result)

    def server_time(self) -> float:
        seconds, microseconds = cast(tuple[int, int], self.client.time())
        return float(seconds) + float(microseconds) / 1_000_000

    def _head_key(self, resource_id: str) -> str:
        return f"{self.prefix}:r:{resource_id}:head"

    def _history_key(self, resource_id: str) -> str:
        return f"{self.prefix}:r:{resource_id}:history"

    def _versions_key(self, resource_id: str) -> str:
        return f"{self.prefix}:r:{resource_id}:versions"


def _text(value: bytes | str | int) -> str:
    if isinstance(value, bytes):
        return value.decode()
    return str(value)


def _bytes(value: bytes | str) -> bytes:
    return value if isinstance(value, bytes) else value.encode()
