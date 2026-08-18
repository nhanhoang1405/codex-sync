from __future__ import annotations

import os
from pathlib import Path

from codex_sync.models import RepoRegistration, ResourceKind
from codex_sync.paths import AppPaths
from codex_sync.remote import RedisVault
from codex_sync.state import StateDatabase
from codex_sync.sync import Selection, SyncEngine


def make_engine(
    paths: AppPaths,
    redis_vault: RedisVault,
    vault_crypto: object,
    device: str,
    repositories: list[RepoRegistration] | None = None,
) -> SyncEngine:
    return SyncEngine(
        paths,
        repositories or [],
        redis_vault,
        vault_crypto,  # type: ignore[arg-type]
        StateDatabase(paths.state_dir / "state.sqlite3"),
        device,
    )


def test_initial_push_unchanged_noop_and_remote_only_pull(
    app_paths: AppPaths,
    tmp_path: Path,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    app_paths.codex_home.mkdir(parents=True)
    source = app_paths.codex_home / "config.toml"
    source.write_text("model = 'one'\n")
    first = make_engine(app_paths, redis_vault, vault_crypto, "first")

    pushed, _ = first.push(Selection(kinds=frozenset({ResourceKind.CONFIG})))
    unchanged, _ = first.push(Selection(kinds=frozenset({ResourceKind.CONFIG})))

    assert pushed[0].action == "pushed"
    assert unchanged[0].action == "unchanged"

    second_paths = AppPaths(
        tmp_path / "second-config",
        tmp_path / "second-state",
        tmp_path / "second-home" / ".codex",
        tmp_path / "second-home" / ".agents" / "skills",
    )
    second = make_engine(second_paths, redis_vault, vault_crypto, "second")
    pulled, _ = second.pull(Selection(kinds=frozenset({ResourceKind.CONFIG})))

    assert pulled[0].action == "pulled"
    assert (second_paths.codex_home / "config.toml").read_text() == "model = 'one'\n"


def test_newest_wins_and_force_override(
    app_paths: AppPaths,
    tmp_path: Path,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    app_paths.codex_home.mkdir(parents=True)
    first_file = app_paths.codex_home / "config.toml"
    first_file.write_text("initial")
    os.utime(first_file, ns=(100, 100))
    first = make_engine(app_paths, redis_vault, vault_crypto, "first")
    selection = Selection(kinds=frozenset({ResourceKind.CONFIG}))
    first.push(selection)

    second_paths = AppPaths(
        tmp_path / "cfg2",
        tmp_path / "state2",
        tmp_path / "home2" / ".codex",
        tmp_path / "home2" / ".agents" / "skills",
    )
    second = make_engine(second_paths, redis_vault, vault_crypto, "second")
    second.pull(selection)

    first_file.write_text("remote-newer")
    os.utime(first_file, ns=(300, 300))
    first.push(selection)
    second_file = second_paths.codex_home / "config.toml"
    second_file.write_text("local-older")
    os.utime(second_file, ns=(200, 200))

    skipped, _ = second.push(selection)
    forced, _ = second.push(selection, force=True)

    assert skipped[0].detail == "remote is newer"
    assert forced[0].action == "pushed"


def test_pull_backs_up_before_replacement(
    app_paths: AppPaths,
    tmp_path: Path,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    app_paths.codex_home.mkdir(parents=True)
    source = app_paths.codex_home / "AGENTS.md"
    source.write_text("version one")
    first = make_engine(app_paths, redis_vault, vault_crypto, "first")
    selection = Selection(kinds=frozenset({ResourceKind.AGENTS}))
    first.push(selection)

    second_paths = AppPaths(
        tmp_path / "cfg2",
        tmp_path / "state2",
        tmp_path / "home2" / ".codex",
        tmp_path / "home2" / ".agents" / "skills",
    )
    second = make_engine(second_paths, redis_vault, vault_crypto, "second")
    second.pull(selection)
    source.write_text("version two")
    first.push(selection)

    actions, _ = second.pull(selection)

    assert actions[0].action == "pulled"
    assert (second_paths.codex_home / "AGENTS.md").read_text() == "version two"
    backups = list(second_paths.backups_dir.rglob("*.bak"))
    assert len(backups) == 1
    assert backups[0].read_text() == "version one"


def test_skill_push_diff_pull_and_executable_mode(
    app_paths: AppPaths,
    tmp_path: Path,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    skill = app_paths.user_skills_dir / "release"
    (skill / "scripts").mkdir(parents=True)
    (skill / "SKILL.md").write_text("release v1")
    script = skill / "scripts" / "run.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    first = make_engine(app_paths, redis_vault, vault_crypto, "first")
    selection = Selection(kinds=frozenset({ResourceKind.SKILL}))
    first.push(selection)
    (skill / "SKILL.md").write_text("release v2")

    diffs, _ = first.diff(selection)

    assert "~ SKILL.md" in diffs[0].detail
    second_paths = AppPaths(
        tmp_path / "cfg2",
        tmp_path / "state2",
        tmp_path / "home2" / ".codex",
        tmp_path / "home2" / ".agents" / "skills",
    )
    second = make_engine(second_paths, redis_vault, vault_crypto, "second")
    second.pull(selection)
    restored_script = second_paths.user_skills_dir / "release" / "scripts" / "run.sh"
    assert restored_script.stat().st_mode & 0o111


def test_history_restore_pruning_and_remote_remove(
    app_paths: AppPaths,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    app_paths.codex_home.mkdir(parents=True)
    source = app_paths.codex_home / "config.toml"
    engine = make_engine(app_paths, redis_vault, vault_crypto, "first")
    selection = Selection(kinds=frozenset({ResourceKind.CONFIG}))
    for index in range(22):
        source.write_text(f"version {index}")
        os.utime(source, ns=(index + 1, index + 1))
        engine.push(selection)

    history = engine.history("global/config.toml")
    oldest_retained = history[-1]
    restored = engine.restore("global/config.toml", oldest_retained.version_id)

    assert len(history) == 20
    assert restored.content == oldest_retained.content
    assert engine.history("global/config.toml")[0].version_id == restored.version_id
    removed = engine.remove_remote("global/config.toml")
    assert removed.snapshot.locator.display_name == "global/config.toml"
    assert redis_vault.resource_ids() == []


def test_repository_identity_maps_different_local_paths(
    app_paths: AppPaths,
    tmp_path: Path,
    redis_vault: RedisVault,
    vault_crypto: object,
) -> None:
    repo1 = tmp_path / "device1" / "checkout"
    repo2 = tmp_path / "device2" / "different-folder"
    repo1.mkdir(parents=True)
    repo2.mkdir(parents=True)
    (repo1 / "AGENTS.md").write_text("shared")
    first = make_engine(
        app_paths, redis_vault, vault_crypto, "first", [RepoRegistration("project", repo1)]
    )
    first.push(Selection(repositories=frozenset({"project"})))

    second_paths = AppPaths(
        tmp_path / "cfg2",
        tmp_path / "state2",
        tmp_path / "home2" / ".codex",
        tmp_path / "home2" / ".agents" / "skills",
    )
    second = make_engine(
        second_paths,
        redis_vault,
        vault_crypto,
        "second",
        [RepoRegistration("project", repo2)],
    )
    second.pull(Selection(repositories=frozenset({"project"})))

    assert (repo2 / "AGENTS.md").read_text() == "shared"


def test_plaintext_vault_stores_readable_snapshots(
    app_paths: AppPaths,
    redis_vault: RedisVault,
) -> None:
    app_paths.codex_home.mkdir(parents=True)
    (app_paths.codex_home / "config.toml").write_text("visible = true")
    crypto, _ = redis_vault.initialize_or_unlock("")
    engine = make_engine(app_paths, redis_vault, crypto, "plaintext-device")

    engine.push(Selection(kinds=frozenset({ResourceKind.CONFIG})))

    resource_id = redis_vault.resource_ids()[0]
    head = redis_vault.encrypted_head(resource_id)
    assert head is not None
    assert b'"relative_path":"config.toml"' in head[1]
    assert b'"device_id":"plaintext-device"' in head[1]
