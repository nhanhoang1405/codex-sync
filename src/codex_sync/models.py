from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
HISTORY_LIMIT = 20


class ResourceKind(StrEnum):
    CONFIG = "config"
    AGENTS = "agents"
    SKILL = "skills"


class Scope(StrEnum):
    GLOBAL = "global"
    REPOSITORY = "repository"


@dataclass(frozen=True, slots=True)
class ResourceLocator:
    kind: ResourceKind
    scope: Scope
    relative_path: str
    repository: str | None = None

    def canonical(self) -> str:
        repo = self.repository or ""
        return f"{self.scope.value}\0{repo}\0{self.kind.value}\0{self.relative_path}"

    @classmethod
    def from_canonical(cls, value: str) -> ResourceLocator:
        scope, repository, kind, relative_path = value.split("\0", 3)
        return cls(
            kind=ResourceKind(kind),
            scope=Scope(scope),
            repository=repository or None,
            relative_path=relative_path,
        )

    @property
    def display_name(self) -> str:
        prefix = "global" if self.scope is Scope.GLOBAL else f"repo:{self.repository}"
        return f"{prefix}/{self.relative_path}"


@dataclass(slots=True)
class ResourceItem:
    locator: ResourceLocator
    source_path: Path
    content: bytes
    content_hash: str
    source_mtime_ns: int
    executable: bool = False
    skipped: tuple[str, ...] = ()


@dataclass(slots=True)
class Snapshot:
    locator: ResourceLocator
    content: bytes
    content_hash: str
    source_mtime_ns: int
    device_id: str
    version_id: str
    created_at_ns: int
    executable: bool = False

    def to_bytes(self) -> bytes:
        document = {
            "schema": SCHEMA_VERSION,
            "locator": {
                "kind": self.locator.kind.value,
                "scope": self.locator.scope.value,
                "repository": self.locator.repository,
                "relative_path": self.locator.relative_path,
            },
            "content": base64.b64encode(self.content).decode("ascii"),
            "content_hash": self.content_hash,
            "source_mtime_ns": self.source_mtime_ns,
            "device_id": self.device_id,
            "version_id": self.version_id,
            "created_at_ns": self.created_at_ns,
            "executable": self.executable,
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> Snapshot:
        value: dict[str, Any] = json.loads(raw)
        if value.get("schema") != SCHEMA_VERSION:
            raise ValueError(f"unsupported snapshot schema: {value.get('schema')!r}")
        locator = value["locator"]
        snapshot = cls(
            locator=ResourceLocator(
                kind=ResourceKind(locator["kind"]),
                scope=Scope(locator["scope"]),
                repository=locator.get("repository"),
                relative_path=locator["relative_path"],
            ),
            content=base64.b64decode(value["content"], validate=True),
            content_hash=value["content_hash"],
            source_mtime_ns=int(value["source_mtime_ns"]),
            device_id=value["device_id"],
            version_id=value["version_id"],
            created_at_ns=int(value["created_at_ns"]),
            executable=bool(value.get("executable", False)),
        )
        if hashlib.sha256(snapshot.content).hexdigest() != snapshot.content_hash:
            raise ValueError("snapshot content hash does not match its content")
        return snapshot


@dataclass(frozen=True, slots=True)
class RepoRegistration:
    name: str
    path: Path


@dataclass(slots=True)
class LocalSettings:
    vault: str = ""
    device_id: str = ""
    device_name: str = ""
    encryption_enabled: bool | None = None
    repositories: list[RepoRegistration] | None = None

    def __post_init__(self) -> None:
        if self.repositories is None:
            self.repositories = []

    def to_json(self) -> str:
        value = asdict(self)
        value["repositories"] = [
            {"name": repo.name, "path": str(repo.path)} for repo in self.repositories or []
        ]
        return json.dumps(value, indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_json(cls, raw: str) -> LocalSettings:
        value = json.loads(raw)
        return cls(
            vault=value.get("vault", ""),
            device_id=value.get("device_id", ""),
            device_name=value.get("device_name", ""),
            encryption_enabled=value.get("encryption_enabled"),
            repositories=[
                RepoRegistration(name=repo["name"], path=Path(repo["path"]))
                for repo in value.get("repositories", [])
            ],
        )


@dataclass(frozen=True, slots=True)
class SyncState:
    locator: str
    resource_id: str
    last_remote_version: str | None
    local_hash: str | None
    remote_hash: str | None


@dataclass(frozen=True, slots=True)
class SyncAction:
    locator: str
    action: str
    detail: str = ""
    version_id: str | None = None


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    ok: bool
    detail: str
