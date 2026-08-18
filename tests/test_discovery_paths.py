from __future__ import annotations

import os
from pathlib import Path

import pytest

from codex_sync.discovery import CodexDiscovery
from codex_sync.models import RepoRegistration, ResourceKind
from codex_sync.paths import AppPaths, SettingsStore


def test_xdg_and_codex_home_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "custom-codex"))

    paths = AppPaths.discover()

    assert paths.config_dir == tmp_path / "cfg" / "codex-sync"
    assert paths.state_dir == tmp_path / "state" / "codex-sync"
    assert paths.codex_home == tmp_path / "custom-codex"
    assert paths.user_skills_dir == home / ".agents" / "skills"


def test_global_and_nested_repository_discovery(app_paths: AppPaths, tmp_path: Path) -> None:
    app_paths.codex_home.mkdir(parents=True)
    (app_paths.codex_home / "config.toml").write_text('model = "gpt"\n')
    (app_paths.codex_home / "review.config.toml").write_text('model = "review"\n')
    (app_paths.codex_home / "auth.json").write_text("never sync")
    (app_paths.codex_home / "AGENTS.override.md").write_text("global")
    personal = app_paths.user_skills_dir / "personal"
    personal.mkdir(parents=True)
    (personal / "SKILL.md").write_text("personal")

    repo = tmp_path / "repo"
    (repo / ".codex").mkdir(parents=True)
    (repo / ".codex" / "config.toml").write_text("root config")
    (repo / "AGENTS.md").write_text("root agents")
    (repo / "services" / "api" / ".codex").mkdir(parents=True)
    (repo / "services" / "api" / ".codex" / "config.toml").write_text("api config")
    (repo / "services" / "api" / "AGENTS.override.md").write_text("api agents")
    skill = repo / "services" / ".agents" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("deploy")
    ignored = repo / "node_modules" / "nested"
    ignored.mkdir(parents=True)
    (ignored / "AGENTS.md").write_text("ignored")

    result = CodexDiscovery(app_paths).discover([RepoRegistration("sample", repo)])
    labels = {item.locator.display_name for item in result.items}

    assert labels == {
        "global/config.toml",
        "global/review.config.toml",
        "global/AGENTS.override.md",
        "global/personal",
        "repo:sample/.codex/config.toml",
        "repo:sample/AGENTS.md",
        "repo:sample/services/api/.codex/config.toml",
        "repo:sample/services/api/AGENTS.override.md",
        "repo:sample/services/.agents/skills/deploy",
    }
    assert all("auth.json" not in label for label in labels)
    assert any("node_modules" in entry for entry in result.skipped)


def test_symlinks_are_reported_and_not_followed(app_paths: AppPaths, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "AGENTS.md").write_text("outside")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "linked").symlink_to(outside, target_is_directory=True)
    (repo / "AGENTS.md").symlink_to(outside / "AGENTS.md")

    result = CodexDiscovery(app_paths).discover([RepoRegistration("repo", repo)])

    assert result.items == []
    assert len([entry for entry in result.skipped if "symlink" in entry]) == 2


def test_resource_kind_filter(app_paths: AppPaths) -> None:
    app_paths.codex_home.mkdir(parents=True)
    (app_paths.codex_home / "config.toml").write_text("config")
    (app_paths.codex_home / "AGENTS.md").write_text("agents")

    result = CodexDiscovery(app_paths).discover(kinds={ResourceKind.AGENTS})

    assert [item.locator.kind for item in result.items] == [ResourceKind.AGENTS]


def test_repository_name_collision_requires_override(app_paths: AppPaths, tmp_path: Path) -> None:
    first = tmp_path / "one" / "project"
    second = tmp_path / "two" / "project"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    store = SettingsStore(app_paths)

    assert store.add_repo(first).name == "project"
    with pytest.raises(ValueError, match="--name"):
        store.add_repo(second)
    assert store.add_repo(second, "project-two").name == "project-two"
    assert store.remove_repo("project-two").path == second.resolve()


def test_executable_file_hash_is_stable(app_paths: AppPaths) -> None:
    app_paths.codex_home.mkdir(parents=True)
    config = app_paths.codex_home / "config.toml"
    config.write_text("x = 1")
    config.chmod(0o755)

    item = CodexDiscovery(app_paths).discover().items[0]

    assert item.executable
    assert len(item.content_hash) == 64
    assert os.access(config, os.X_OK)
