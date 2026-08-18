from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ARCHIVE_IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".cache",
        ".mypy_cache",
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


class UnsafeArchiveError(ValueError):
    """Raised when an archive could escape its extraction root."""


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    path: str
    kind: str
    mode: int
    size: int
    digest: str = ""


def create_skill_archive(root: Path) -> bytes:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"skill is not a regular directory: {root}")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
            relative_path = path.relative_to(root)
            if path.is_symlink() or _archive_excluded(relative_path):
                continue
            relative = relative_path.as_posix()
            info = tarfile.TarInfo(relative + ("/" if path.is_dir() else ""))
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = stat.S_IMODE(path.stat().st_mode)
            if path.is_dir():
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif path.is_file():
                data = path.read_bytes()
                info.size = len(data)
                info.type = tarfile.REGTYPE
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def archive_manifest(payload: bytes) -> dict[str, ArchiveEntry]:
    result: dict[str, ArchiveEntry] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            safe = _safe_name(member.name)
            if member.isdir():
                result[safe] = ArchiveEntry(safe, "directory", member.mode, 0)
            elif member.isfile():
                handle = archive.extractfile(member)
                if handle is None:
                    raise UnsafeArchiveError(f"cannot read archive member: {safe}")
                data = handle.read()
                result[safe] = ArchiveEntry(
                    safe, "file", member.mode, len(data), hashlib.sha256(data).hexdigest()
                )
            else:
                raise UnsafeArchiveError(f"unsupported archive member type: {safe}")
    return result


def extract_skill_archive(payload: bytes, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=False)
    root = destination.resolve()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            relative = _safe_name(member.name)
            target = destination / relative
            resolved_parent = target.parent.resolve()
            if root != resolved_parent and root not in resolved_parent.parents:
                raise UnsafeArchiveError(f"archive member escapes destination: {relative}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, member.mode & 0o777)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                handle = archive.extractfile(member)
                if handle is None:
                    raise UnsafeArchiveError(f"cannot read archive member: {relative}")
                target.write_bytes(handle.read())
                os.chmod(target, member.mode & 0o777)
            else:
                raise UnsafeArchiveError(f"unsupported archive member type: {relative}")


def _safe_name(name: str) -> str:
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise UnsafeArchiveError(f"unsafe archive path: {name!r}")
    return path.as_posix().rstrip("/")


def _archive_excluded(path: Path) -> bool:
    return any(part in ARCHIVE_IGNORED_DIRECTORIES for part in path.parts) or (
        path.name == ".env" or path.name.startswith(".env.")
    )
