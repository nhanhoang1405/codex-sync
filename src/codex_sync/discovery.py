from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .archive import ARCHIVE_IGNORED_DIRECTORIES, create_skill_archive
from .models import RepoRegistration, ResourceItem, ResourceKind, ResourceLocator, Scope
from .paths import AppPaths

IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".cache",
        ".mypy_cache",
        ".next",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "cache",
        "coverage",
        "dist",
        "log",
        "logs",
        "node_modules",
        "target",
        "venv",
    }
)


@dataclass(slots=True)
class DiscoveryResult:
    items: list[ResourceItem]
    skipped: list[str]


class CodexDiscovery:
    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    def discover(
        self,
        repositories: Iterable[RepoRegistration] = (),
        kinds: set[ResourceKind] | None = None,
    ) -> DiscoveryResult:
        wanted = kinds or set(ResourceKind)
        result = DiscoveryResult(items=[], skipped=[])
        self._discover_global(result, wanted)
        for repository in repositories:
            self._discover_repository(repository, result, wanted)
        result.items.sort(key=lambda item: item.locator.canonical())
        result.skipped.sort()
        return result

    def _discover_global(self, result: DiscoveryResult, wanted: set[ResourceKind]) -> None:
        if ResourceKind.CONFIG in wanted:
            candidates = [self.paths.codex_home / "config.toml"]
            if self.paths.codex_home.is_dir():
                candidates.extend(sorted(self.paths.codex_home.glob("*.config.toml")))
            for path in candidates:
                if path.name == "config.toml" or path.name.endswith(".config.toml"):
                    self._add_file(
                        result,
                        path,
                        ResourceLocator(ResourceKind.CONFIG, Scope.GLOBAL, path.name),
                    )
        if ResourceKind.AGENTS in wanted:
            for name in ("AGENTS.md", "AGENTS.override.md"):
                self._add_file(
                    result,
                    self.paths.codex_home / name,
                    ResourceLocator(ResourceKind.AGENTS, Scope.GLOBAL, name),
                )
        if ResourceKind.SKILL in wanted:
            self._discover_skill_parent(
                parent=self.paths.user_skills_dir,
                result=result,
                scope=Scope.GLOBAL,
                repository=None,
                prefix="",
            )

    def _discover_repository(
        self,
        repository: RepoRegistration,
        result: DiscoveryResult,
        wanted: set[ResourceKind],
    ) -> None:
        root = repository.path
        if not root.is_dir():
            result.skipped.append(f"missing repository {repository.name}: {root}")
            return
        for current_raw, directory_names, file_names in os.walk(root, followlinks=False):
            current = Path(current_raw)
            relative_dir = current.relative_to(root)
            kept: list[str] = []
            for name in sorted(directory_names):
                candidate = current / name
                relative = candidate.relative_to(root).as_posix()
                if candidate.is_symlink():
                    result.skipped.append(f"symlink: {repository.name}/{relative}")
                elif name in IGNORED_DIRECTORIES:
                    result.skipped.append(f"ignored directory: {repository.name}/{relative}")
                else:
                    kept.append(name)
            directory_names[:] = kept

            in_internal_tree = any(part in {".agents", ".codex"} for part in relative_dir.parts)
            if ResourceKind.AGENTS in wanted and not in_internal_tree:
                for name in ("AGENTS.md", "AGENTS.override.md"):
                    if name in file_names:
                        path = current / name
                        relative = path.relative_to(root).as_posix()
                        self._add_file(
                            result,
                            path,
                            ResourceLocator(
                                ResourceKind.AGENTS,
                                Scope.REPOSITORY,
                                relative,
                                repository.name,
                            ),
                        )

            if (
                ResourceKind.CONFIG in wanted
                and current.name == ".codex"
                and "config.toml" in file_names
            ):
                path = current / "config.toml"
                relative = path.relative_to(root).as_posix()
                self._add_file(
                    result,
                    path,
                    ResourceLocator(
                        ResourceKind.CONFIG,
                        Scope.REPOSITORY,
                        relative,
                        repository.name,
                    ),
                )

            if (
                ResourceKind.SKILL in wanted
                and current.name == "skills"
                and current.parent.name == ".agents"
            ):
                prefix = current.relative_to(root).as_posix()
                self._discover_skill_parent(
                    current,
                    result,
                    Scope.REPOSITORY,
                    repository.name,
                    prefix,
                )
                directory_names[:] = []

    def _discover_skill_parent(
        self,
        parent: Path,
        result: DiscoveryResult,
        scope: Scope,
        repository: str | None,
        prefix: str,
    ) -> None:
        if not parent.is_dir() or parent.is_symlink():
            if parent.is_symlink():
                result.skipped.append(f"symlink: {parent}")
            return
        for skill in sorted(parent.iterdir(), key=lambda item: item.name):
            display = f"{repository}/" if repository else ""
            relative = f"{prefix}/{skill.name}" if prefix else skill.name
            if skill.is_symlink():
                result.skipped.append(f"symlink: {display}{relative}")
                continue
            skill_file = skill / "SKILL.md"
            if not skill.is_dir() or not skill_file.is_file():
                continue
            if skill_file.is_symlink():
                result.skipped.append(f"symlink: {display}{relative}/SKILL.md")
                continue
            for nested in sorted(skill.rglob("*")):
                nested_relative_path = nested.relative_to(skill)
                nested_relative = nested_relative_path.as_posix()
                if nested.is_symlink():
                    result.skipped.append(f"symlink: {display}{relative}/{nested_relative}")
                elif nested.is_dir() and nested.name in ARCHIVE_IGNORED_DIRECTORIES:
                    result.skipped.append(
                        f"ignored directory: {display}{relative}/{nested_relative}"
                    )
                elif nested.name == ".env" or nested.name.startswith(".env."):
                    result.skipped.append(f"excluded .env: {display}{relative}/{nested_relative}")
            payload = create_skill_archive(skill)
            locator = ResourceLocator(ResourceKind.SKILL, scope, relative, repository)
            result.items.append(
                ResourceItem(
                    locator=locator,
                    source_path=skill,
                    content=payload,
                    content_hash=hashlib.sha256(payload).hexdigest(),
                    source_mtime_ns=_tree_mtime_ns(skill),
                )
            )

    @staticmethod
    def _add_file(
        result: DiscoveryResult,
        path: Path,
        locator: ResourceLocator,
    ) -> None:
        if path.is_symlink():
            result.skipped.append(f"symlink: {path}")
            return
        if not path.is_file():
            return
        content = path.read_bytes()
        file_stat = path.stat()
        result.items.append(
            ResourceItem(
                locator=locator,
                source_path=path,
                content=content,
                content_hash=hashlib.sha256(content).hexdigest(),
                source_mtime_ns=file_stat.st_mtime_ns,
                executable=bool(stat.S_IMODE(file_stat.st_mode) & 0o111),
            )
        )


def _tree_mtime_ns(root: Path) -> int:
    mtimes = [root.stat().st_mtime_ns]
    mtimes.extend(path.stat().st_mtime_ns for path in root.rglob("*") if not path.is_symlink())
    return max(mtimes)
