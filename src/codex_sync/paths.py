from __future__ import annotations

import os
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from platformdirs import PlatformDirs

from .models import LocalSettings, RepoRegistration


@dataclass(frozen=True, slots=True)
class AppPaths:
    config_dir: Path
    state_dir: Path
    codex_home: Path
    user_skills_dir: Path

    @classmethod
    def discover(cls) -> AppPaths:
        dirs = PlatformDirs("codex-sync", appauthor=False)
        home = Path.home()
        codex_home = Path(os.environ.get("CODEX_HOME", home / ".codex")).expanduser()
        return cls(
            config_dir=Path(dirs.user_config_dir),
            state_dir=Path(dirs.user_state_dir),
            codex_home=codex_home,
            user_skills_dir=home / ".agents" / "skills",
        )

    @property
    def settings_file(self) -> Path:
        return self.config_dir / "settings.json"

    @property
    def database_file(self) -> Path:
        return self.state_dir / "state.sqlite3"

    @property
    def backups_dir(self) -> Path:
        return self.state_dir / "backups"

    def ensure(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


class SettingsStore:
    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    def load(self) -> LocalSettings:
        try:
            return LocalSettings.from_json(self.paths.settings_file.read_text())
        except FileNotFoundError:
            return LocalSettings()

    def save(self, settings: LocalSettings) -> None:
        self.paths.ensure()
        _atomic_write(self.paths.settings_file, settings.to_json().encode(), 0o600)

    def add_repo(self, path: Path, name: str | None = None) -> RepoRegistration:
        resolved = path.expanduser().resolve(strict=True)
        if not resolved.is_dir():
            raise ValueError(f"repository path is not a directory: {resolved}")
        settings = self.load()
        requested_name = name or resolved.name
        repositories = settings.repositories or []
        for repo in repositories:
            if repo.path.resolve() == resolved:
                if name is not None and repo.name != requested_name:
                    raise ValueError(f"path is already registered as {repo.name!r}")
                return repo
            if repo.name == requested_name:
                hint = (
                    "choose a unique --name" if name is None else "repository name is already used"
                )
                raise ValueError(f"repository name {requested_name!r} collides; {hint}")
        registration = RepoRegistration(name=requested_name, path=resolved)
        repositories.append(registration)
        settings.repositories = repositories
        self.save(settings)
        return registration

    def remove_repo(self, name: str) -> RepoRegistration:
        settings = self.load()
        repositories = settings.repositories or []
        for repo in repositories:
            if repo.name == name:
                settings.repositories = [
                    candidate for candidate in repositories if candidate.name != name
                ]
                self.save(settings)
                return repo
        raise KeyError(name)


def _atomic_write(path: Path, content: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def new_settings(vault: str, device_name: str) -> LocalSettings:
    return LocalSettings(vault=vault, device_id=str(uuid.uuid4()), device_name=device_name)
