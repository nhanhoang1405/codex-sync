from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, cast

import fakeredis
import pytest
from typer.testing import CliRunner

import codex_sync.cli as cli
from codex_sync.cli import Runtime, _selection, app
from codex_sync.models import LocalSettings, RepoRegistration, ResourceKind, SyncAction
from codex_sync.remote import RedisVault

runner = CliRunner()


def test_help_and_version() -> None:
    help_result = runner.invoke(app, ["--help"])
    version_result = runner.invoke(app, ["--version"])

    assert help_result.exit_code == 0
    assert "status" in help_result.stdout
    assert "--show-completion" in help_result.stdout
    assert version_result.stdout.strip() == "codex-sync 0.1.0"


def test_repo_flag_and_json_workflow(tmp_path: Path) -> None:
    # CliRunner supplies its own environment; explicit XDG variables keep this test isolated.
    repository = tmp_path / "work" / "project"
    repository.mkdir(parents=True)
    environment = {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }

    added = runner.invoke(
        app,
        ["repo", "add", str(repository), "--name", "stable", "--json"],
        env=environment,
    )
    listed = runner.invoke(app, ["repo", "list", "--json"], env=environment)
    removed = runner.invoke(app, ["repo", "remove", "stable", "--json"], env=environment)

    assert added.exit_code == 0
    assert json.loads(added.stdout)["name"] == "stable"
    assert json.loads(listed.stdout) == [{"name": "stable", "path": str(repository.resolve())}]
    assert json.loads(removed.stdout)["remote_deleted"] is False


def test_interactive_resource_scope_and_skill_selection(
    monkeypatch: pytest.MonkeyPatch, app_paths: object, tmp_path: Path
) -> None:
    paths = cast(Any, app_paths)
    skill = paths.user_skills_dir / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("demo")
    repo = tmp_path / "repo"
    repo.mkdir()
    settings = LocalSettings(
        vault="vault",
        device_id="device",
        repositories=[RepoRegistration("repo", repo)],
    )

    class EmptyRemoteEngine:
        @staticmethod
        def remote_items(_selection: object) -> list[object]:
            return []

    runtime = Runtime(
        paths=paths,
        settings=settings,
        credentials=cast(Any, None),
        remote=cast(Any, None),
        state=cast(Any, None),
        engine=cast(Any, EmptyRemoteEngine()),
        redis_url="redis://example",
    )

    class FakeInput:
        @staticmethod
        def isatty() -> bool:
            return True

    class Answer:
        def __init__(self, value: list[str]) -> None:
            self.value = value

        def ask(self) -> list[str]:
            return self.value

    answers = iter([["skills"], ["global"], ["global/demo"]])
    monkeypatch.setattr(sys, "stdin", FakeInput())
    monkeypatch.setattr(
        cli.questionary, "checkbox", lambda *_args, **_kwargs: Answer(next(answers))
    )

    selection = _selection(None, None, None, False, False, runtime)

    assert selection.kinds == frozenset({ResourceKind.SKILL})
    assert selection.repositories == frozenset({"global"})
    assert selection.skills == frozenset({"global/demo"})


def test_status_all_json_is_noninteractive(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeState:
        closed = False

        def close(self) -> None:
            self.closed = True

    class FakeEngine:
        @staticmethod
        def status(selection: object) -> tuple[list[SyncAction], list[str]]:
            assert selection == cli.Selection()
            return [SyncAction("global/config.toml", "synced")], []

    state = FakeState()
    runtime = Runtime(
        cast(Any, None),
        LocalSettings(vault="vault", device_id="device"),
        cast(Any, None),
        cast(Any, None),
        cast(Any, state),
        cast(Any, FakeEngine()),
        "redis://example",
    )
    monkeypatch.setattr(cli, "_runtime", lambda: runtime)

    result = runner.invoke(app, ["status", "--all", "--json"])

    assert result.exit_code == 0
    assert json.loads(result.stdout)["results"][0]["action"] == "synced"
    assert state.closed


def test_doctor_json_reports_unconfigured_environment(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["doctor", "--json"],
        env={
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "config"),
            "XDG_STATE_HOME": str(tmp_path / "state"),
        },
    )

    checks = json.loads(result.stdout)
    assert result.exit_code == 1
    assert any(check["name"] == "Redis" and not check["ok"] for check in checks)


def test_setup_blank_passphrase_creates_plaintext_vault(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    remote = RedisVault(fakeredis.FakeRedis(), "plain")
    monkeypatch.setattr(
        cli.RedisVault,
        "from_url",
        staticmethod(lambda _url, _vault: remote),
    )
    monkeypatch.setattr(cli.CredentialStore, "get_passphrase", staticmethod(lambda: None))
    monkeypatch.setattr(
        cli.CredentialStore,
        "set_redis_url",
        lambda _self, _vault, _url: False,
    )

    result = runner.invoke(
        app,
        [
            "setup",
            "--redis-url",
            "redis://example",
            "--vault",
            "plain",
            "--device-name",
            "test-device",
            "--json",
        ],
        input="\n",
        env={
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "config"),
            "XDG_STATE_HOME": str(tmp_path / "state"),
        },
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout.splitlines()[-1])["encryption_enabled"] is False
    assert remote.metadata().mode == "plaintext"
    settings = json.loads((tmp_path / "config" / "codex-sync" / "settings.json").read_text())
    assert settings["encryption_enabled"] is False
