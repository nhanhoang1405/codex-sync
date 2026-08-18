from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import tempfile
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .archive import archive_manifest, create_skill_archive, extract_skill_archive
from .crypto import VaultCipher
from .discovery import CodexDiscovery, DiscoveryResult
from .models import (
    RepoRegistration,
    ResourceKind,
    ResourceLocator,
    Scope,
    Snapshot,
    SyncAction,
)
from .paths import AppPaths, _atomic_write
from .remote import RedisVault
from .state import StateDatabase


@dataclass(frozen=True, slots=True)
class Selection:
    kinds: frozenset[ResourceKind] = frozenset(ResourceKind)
    repositories: frozenset[str] | None = None
    skills: frozenset[str] | None = None

    def includes(self, locator: ResourceLocator) -> bool:
        if locator.kind not in self.kinds:
            return False
        if self.repositories is not None:
            identity = "global" if locator.scope is Scope.GLOBAL else locator.repository
            if identity not in self.repositories:
                return False
        if locator.kind is ResourceKind.SKILL and self.skills is not None:
            candidates = {
                locator.relative_path,
                PurePosixPath(locator.relative_path).name,
                locator.display_name,
            }
            if candidates.isdisjoint(self.skills):
                return False
        return True


@dataclass(slots=True)
class RemoteItem:
    resource_id: str
    head: str
    snapshot: Snapshot


class SyncEngine:
    def __init__(
        self,
        paths: AppPaths,
        repositories: Iterable[RepoRegistration],
        remote: RedisVault,
        crypto: VaultCipher,
        state: StateDatabase,
        device_id: str,
    ) -> None:
        self.paths = paths
        self.repositories = list(repositories)
        self.repo_by_name = {repository.name: repository for repository in self.repositories}
        self.remote = remote
        self.crypto = crypto
        self.state = state
        self.device_id = device_id
        self.discovery = CodexDiscovery(paths)

    def discover(self, selection: Selection) -> DiscoveryResult:
        repositories = [
            repository
            for repository in self.repositories
            if selection.repositories is None or repository.name in selection.repositories
        ]
        result = self.discovery.discover(repositories, set(selection.kinds))
        result.items = [item for item in result.items if selection.includes(item.locator)]
        return result

    def remote_items(self, selection: Selection) -> list[RemoteItem]:
        result: list[RemoteItem] = []
        for resource_id in self.remote.resource_ids():
            encrypted = self.remote.encrypted_head(resource_id)
            if encrypted is None:
                continue
            head, payload = encrypted
            snapshot = Snapshot.from_bytes(self.crypto.decrypt(payload))
            expected = self.crypto.resource_id(snapshot.locator.canonical())
            if expected != resource_id:
                raise ValueError("remote resource identifier does not match encrypted locator")
            if selection.includes(snapshot.locator):
                result.append(RemoteItem(resource_id, head, snapshot))
        return sorted(result, key=lambda item: item.snapshot.locator.canonical())

    def status(self, selection: Selection) -> tuple[list[SyncAction], list[str]]:
        discovered = self.discover(selection)
        local = {item.locator.canonical(): item for item in discovered.items}
        remote = {item.snapshot.locator.canonical(): item for item in self.remote_items(selection)}
        actions: list[SyncAction] = []
        for canonical in sorted(local.keys() | remote.keys()):
            local_item = local.get(canonical)
            remote_item = remote.get(canonical)
            locator = (
                local_item.locator if local_item else remote_item.snapshot.locator  # type: ignore[union-attr]
            )
            if local_item is None:
                detail = (
                    "unmapped repository" if self.target_path(locator) is None else "remote only"
                )
                actions.append(SyncAction(locator.display_name, "remote-only", detail))
                continue
            if remote_item is None:
                actions.append(SyncAction(locator.display_name, "local-only"))
                continue
            if local_item.content_hash == remote_item.snapshot.content_hash:
                action = "synced"
            else:
                previous = self.state.get(canonical)
                local_changed = previous is None or previous.local_hash != local_item.content_hash
                remote_changed = (
                    previous is None or previous.last_remote_version != remote_item.head
                )
                if local_changed and remote_changed:
                    action = "diverged"
                elif local_changed:
                    action = "local-changed"
                else:
                    action = "remote-changed"
            actions.append(SyncAction(locator.display_name, action, version_id=remote_item.head))
        return actions, discovered.skipped

    def push(
        self,
        selection: Selection,
        *,
        dry_run: bool = False,
        force: bool = False,
    ) -> tuple[list[SyncAction], list[str]]:
        discovered = self.discover(selection)
        actions: list[SyncAction] = []
        for item in discovered.items:
            canonical = item.locator.canonical()
            resource_id = self.crypto.resource_id(canonical)
            encrypted_remote = self.remote.encrypted_head(resource_id)
            remote_item: RemoteItem | None = None
            if encrypted_remote is not None:
                head, payload = encrypted_remote
                remote_item = RemoteItem(
                    resource_id, head, Snapshot.from_bytes(self.crypto.decrypt(payload))
                )
            previous = self.state.get(canonical)

            if remote_item and remote_item.snapshot.content_hash == item.content_hash:
                if not dry_run:
                    self.state.set(
                        canonical,
                        resource_id,
                        remote_item.head,
                        item.content_hash,
                        remote_item.snapshot.content_hash,
                    )
                actions.append(
                    SyncAction(
                        item.locator.display_name,
                        "unchanged",
                        version_id=remote_item.head,
                    )
                )
                continue

            local_changed = previous is None or previous.local_hash != item.content_hash
            remote_changed = remote_item is not None and (
                previous is None or previous.last_remote_version != remote_item.head
            )
            if not local_changed and remote_changed:
                actions.append(
                    SyncAction(item.locator.display_name, "skipped", "remote changed; pull first")
                )
                continue
            if (
                remote_item is not None
                and local_changed
                and remote_changed
                and not force
                and item.source_mtime_ns <= remote_item.snapshot.source_mtime_ns
            ):
                actions.append(SyncAction(item.locator.display_name, "skipped", "remote is newer"))
                continue

            version_id = str(uuid.uuid4())
            snapshot = Snapshot(
                locator=item.locator,
                content=item.content,
                content_hash=item.content_hash,
                source_mtime_ns=item.source_mtime_ns,
                device_id=self.device_id,
                version_id=version_id,
                created_at_ns=time.time_ns(),
                executable=item.executable,
            )
            if not dry_run:
                self.remote.publish(
                    resource_id,
                    remote_item.head if remote_item else None,
                    version_id,
                    self.crypto.encrypt(snapshot.to_bytes()),
                )
                self.state.set(
                    canonical, resource_id, version_id, item.content_hash, item.content_hash
                )
            detail = "would push" if dry_run else "pushed"
            actions.append(SyncAction(item.locator.display_name, detail, version_id=version_id))
        return actions, discovered.skipped

    def pull(
        self,
        selection: Selection,
        *,
        dry_run: bool = False,
        force: bool = False,
    ) -> tuple[list[SyncAction], list[str]]:
        discovered = self.discover(selection)
        local = {item.locator.canonical(): item for item in discovered.items}
        actions: list[SyncAction] = []
        for remote_item in self.remote_items(selection):
            snapshot = remote_item.snapshot
            canonical = snapshot.locator.canonical()
            target = self.target_path(snapshot.locator)
            if target is None:
                actions.append(
                    SyncAction(
                        snapshot.locator.display_name, "skipped", "repository is not registered"
                    )
                )
                continue
            local_item = local.get(canonical)
            previous = self.state.get(canonical)
            if local_item and local_item.content_hash == snapshot.content_hash:
                if not dry_run:
                    self.state.set(
                        canonical,
                        remote_item.resource_id,
                        remote_item.head,
                        local_item.content_hash,
                        snapshot.content_hash,
                    )
                actions.append(
                    SyncAction(
                        snapshot.locator.display_name, "unchanged", version_id=remote_item.head
                    )
                )
                continue

            local_changed = local_item is not None and (
                previous is None or previous.local_hash != local_item.content_hash
            )
            remote_changed = previous is None or previous.last_remote_version != remote_item.head
            if local_changed and not remote_changed:
                actions.append(
                    SyncAction(
                        snapshot.locator.display_name, "skipped", "local changed; push first"
                    )
                )
                continue
            if (
                local_item is not None
                and local_changed
                and remote_changed
                and not force
                and local_item.source_mtime_ns > snapshot.source_mtime_ns
            ):
                actions.append(
                    SyncAction(snapshot.locator.display_name, "skipped", "local is newer")
                )
                continue

            if not dry_run:
                self._apply_snapshot(remote_item.resource_id, snapshot, target)
                self.state.set(
                    canonical,
                    remote_item.resource_id,
                    remote_item.head,
                    snapshot.content_hash,
                    snapshot.content_hash,
                )
            detail = "would pull" if dry_run else "pulled"
            actions.append(
                SyncAction(snapshot.locator.display_name, detail, version_id=remote_item.head)
            )
        return actions, discovered.skipped

    def diff(self, selection: Selection) -> tuple[list[SyncAction], list[str]]:
        discovered = self.discover(selection)
        local = {item.locator.canonical(): item for item in discovered.items}
        remote = {item.snapshot.locator.canonical(): item for item in self.remote_items(selection)}
        actions: list[SyncAction] = []
        for canonical in sorted(local.keys() | remote.keys()):
            local_item = local.get(canonical)
            remote_item = remote.get(canonical)
            locator = (
                local_item.locator if local_item else remote_item.snapshot.locator  # type: ignore[union-attr]
            )
            local_content = local_item.content if local_item else None
            remote_content = remote_item.snapshot.content if remote_item else None
            if (
                local_item
                and remote_item
                and local_item.content_hash == remote_item.snapshot.content_hash
            ):
                detail = "no differences"
            elif locator.kind is ResourceKind.SKILL:
                detail = _skill_diff(local_content, remote_content)
            else:
                detail = _text_diff(locator.display_name, local_content, remote_content)
            actions.append(SyncAction(locator.display_name, "diff", detail))
        return actions, discovered.skipped

    def history(self, resource: str) -> list[Snapshot]:
        remote_item = self.resolve_remote_resource(resource)
        snapshots: list[Snapshot] = []
        for version in self.remote.history(remote_item.resource_id):
            payload = self.remote.encrypted_version(remote_item.resource_id, version)
            if payload is None:
                continue
            snapshots.append(Snapshot.from_bytes(self.crypto.decrypt(payload)))
        return snapshots

    def restore(self, resource: str, version: str) -> Snapshot:
        remote_item = self.resolve_remote_resource(resource)
        payload = self.remote.encrypted_version(remote_item.resource_id, version)
        if payload is None:
            raise KeyError(f"version {version!r} was not found")
        historical = Snapshot.from_bytes(self.crypto.decrypt(payload))
        restored = Snapshot(
            locator=historical.locator,
            content=historical.content,
            content_hash=historical.content_hash,
            source_mtime_ns=time.time_ns(),
            device_id=self.device_id,
            version_id=str(uuid.uuid4()),
            created_at_ns=time.time_ns(),
            executable=historical.executable,
        )
        self.remote.publish(
            remote_item.resource_id,
            remote_item.head,
            restored.version_id,
            self.crypto.encrypt(restored.to_bytes()),
        )
        return restored

    def remove_remote(self, resource: str) -> RemoteItem:
        remote_item = self.resolve_remote_resource(resource)
        self.remote.remove(remote_item.resource_id)
        self.state.delete(remote_item.snapshot.locator.canonical())
        return remote_item

    def resolve_remote_resource(self, resource: str) -> RemoteItem:
        matches = [
            item
            for item in self.remote_items(Selection())
            if resource
            in {
                item.resource_id,
                item.snapshot.locator.canonical(),
                item.snapshot.locator.display_name,
                item.snapshot.locator.relative_path,
                PurePosixPath(item.snapshot.locator.relative_path).name,
            }
        ]
        if not matches:
            raise KeyError(f"remote resource {resource!r} was not found")
        if len(matches) > 1:
            names = ", ".join(item.snapshot.locator.display_name for item in matches)
            raise ValueError(f"resource name is ambiguous: {names}")
        return matches[0]

    def target_path(self, locator: ResourceLocator) -> Path | None:
        relative = PurePosixPath(locator.relative_path)
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            raise ValueError(f"unsafe resource path: {locator.relative_path!r}")
        if locator.scope is Scope.GLOBAL:
            root = (
                self.paths.user_skills_dir
                if locator.kind is ResourceKind.SKILL
                else self.paths.codex_home
            )
        else:
            registration = self.repo_by_name.get(locator.repository or "")
            if registration is None:
                return None
            root = registration.path
        target = root.joinpath(*relative.parts)
        root_resolved = root.resolve()
        target_resolved = target.resolve(strict=False)
        if target_resolved != root_resolved and root_resolved not in target_resolved.parents:
            raise ValueError(f"resource path escapes its local root: {locator.relative_path!r}")
        return target

    def _apply_snapshot(self, resource_id: str, snapshot: Snapshot, target: Path) -> None:
        if target.is_symlink():
            raise ValueError(f"refusing to replace symlink: {target}")
        if target.exists():
            self._backup(resource_id, snapshot.version_id, target, snapshot.locator.kind)
        if snapshot.locator.kind is ResourceKind.SKILL:
            if target.exists() and not target.is_dir():
                raise ValueError(f"skill target is not a directory: {target}")
            self._replace_skill(target, snapshot.content)
        else:
            if target.exists() and not target.is_file():
                raise ValueError(f"file target is not a regular file: {target}")
            mode = 0o755 if snapshot.executable else 0o644
            _atomic_write(target, snapshot.content, mode)
        os.utime(target, ns=(snapshot.source_mtime_ns, snapshot.source_mtime_ns))

    def _backup(
        self,
        resource_id: str,
        version_id: str,
        target: Path,
        kind: ResourceKind,
    ) -> Path:
        backup_dir = self.paths.backups_dir / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        suffix = ".tar" if kind is ResourceKind.SKILL else ".bak"
        backup = backup_dir / f"{resource_id}-{version_id}{suffix}"
        if kind is ResourceKind.SKILL:
            backup.write_bytes(create_skill_archive(target))
        else:
            shutil.copy2(target, backup, follow_symlinks=False)
        return backup

    @staticmethod
    def _replace_skill(target: Path, payload: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=f".{target.name}.codex-sync-", dir=target.parent))
        extracted = stage / "new"
        old = stage / "old"
        try:
            extract_skill_archive(payload, extracted)
            if target.exists():
                os.replace(target, old)
            os.replace(extracted, target)
        except Exception:
            if old.exists() and not target.exists():
                os.replace(old, target)
            raise
        finally:
            shutil.rmtree(stage, ignore_errors=True)


def _text_diff(name: str, local: bytes | None, remote: bytes | None) -> str:
    try:
        local_lines = (local or b"").decode("utf-8").splitlines(keepends=True)
        remote_lines = (remote or b"").decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        local_hash = hashlib.sha256(local or b"").hexdigest()
        remote_hash = hashlib.sha256(remote or b"").hexdigest()
        return f"binary content differs: local={local_hash} remote={remote_hash}"
    return "".join(
        difflib.unified_diff(
            remote_lines,
            local_lines,
            fromfile=f"remote/{name}" if remote is not None else "/dev/null",
            tofile=f"local/{name}" if local is not None else "/dev/null",
        )
    ).rstrip()


def _skill_diff(local: bytes | None, remote: bytes | None) -> str:
    local_manifest = archive_manifest(local) if local is not None else {}
    remote_manifest = archive_manifest(remote) if remote is not None else {}
    lines: list[str] = []
    for path in sorted(local_manifest.keys() | remote_manifest.keys()):
        local_entry = local_manifest.get(path)
        remote_entry = remote_manifest.get(path)
        if local_entry is None:
            lines.append(f"- {path}")
        elif remote_entry is None:
            lines.append(f"+ {path}")
        elif local_entry != remote_entry:
            lines.append(f"~ {path}")
    return "\n".join(lines) or "no differences"
