from __future__ import annotations

import json
import os
import socket
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import questionary
import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .credentials import CredentialStore
from .discovery import CodexDiscovery
from .doctor import run_doctor
from .models import LocalSettings, ResourceKind, Scope, SyncAction
from .paths import AppPaths, SettingsStore, new_settings
from .remote import RedisVault, VaultNotInitializedError
from .state import StateDatabase
from .sync import Selection, SyncEngine

HELP_EPILOG = """
Examples:

  codex-sync setup
  codex-sync repo add ~/src/my-project
  codex-sync status --all
  codex-sync push config agents --repo global
  codex-sync pull skills --skill my-skill --dry-run
  codex-sync --show-completion zsh
"""

app = typer.Typer(
    name="codex-sync",
    help="Explicit synchronization for Codex configuration, with optional encryption.",
    epilog=HELP_EPILOG,
    no_args_is_help=True,
    rich_markup_mode="markdown",
    context_settings={"help_option_names": ["-h", "--help"]},
)
repo_app = typer.Typer(help="Manage device-local repository mappings.", no_args_is_help=True)
remote_app = typer.Typer(
    help="Inspect or explicitly delete remote resources.", no_args_is_help=True
)
app.add_typer(repo_app, name="repo")
app.add_typer(remote_app, name="remote")
console = Console()


@dataclass(slots=True)
class Runtime:
    paths: AppPaths
    settings: LocalSettings
    credentials: CredentialStore
    remote: RedisVault
    state: StateDatabase
    engine: SyncEngine
    redis_url: str


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"codex-sync {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = None,
) -> None:
    """Synchronize only the Codex resources you explicitly select."""


@app.command()
def setup(
    redis_url: Annotated[str | None, typer.Option(help="redis:// or rediss:// endpoint.")] = None,
    vault: Annotated[str | None, typer.Option(help="Named synchronization vault.")] = None,
    device_name: Annotated[str | None, typer.Option(help="Human-readable device name.")] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable output.")
    ] = False,
) -> None:
    """Configure this device and initialize or unlock a vault."""
    paths = AppPaths.discover()
    store = SettingsStore(paths)
    current = store.load()
    credentials = CredentialStore()
    redis_url = redis_url or os.environ.get("CODEX_SYNC_REDIS_URL")
    if not redis_url:
        redis_url = typer.prompt("Redis URL")
    if not redis_url.startswith(("redis://", "rediss://")):
        _fail("Redis URL must use redis:// or rediss://")
    vault = vault or current.vault or typer.prompt("Vault name", default="default")
    device_name = (
        device_name
        or current.device_name
        or typer.prompt("Device name", default=socket.gethostname())
    )
    configured_passphrase = CredentialStore.get_passphrase()
    passphrase = (
        configured_passphrase
        if configured_passphrase is not None
        else typer.prompt(
            "Encryption passphrase (leave blank to disable encryption)",
            hide_input=True,
            default="",
            show_default=False,
        )
    )
    remote = RedisVault.from_url(redis_url, vault)
    try:
        remote.ping()
        try:
            remote.metadata()
            is_new = False
        except VaultNotInitializedError:
            if passphrase and configured_passphrase is None:
                confirmation = typer.prompt("Confirm encryption passphrase", hide_input=True)
                if confirmation != passphrase:
                    _fail("passphrases do not match")
            is_new = True
        crypto, initialized = remote.initialize_or_unlock(passphrase)
    except Exception as exc:
        _fail(f"setup failed: {exc}")
    settings = new_settings(vault, device_name)
    if current.device_id and current.vault == vault:
        settings.device_id = current.device_id
    settings.encryption_enabled = crypto.encryption_enabled
    settings.repositories = current.repositories
    store.save(settings)
    stored = credentials.set_redis_url(vault, redis_url)
    result = {
        "vault": vault,
        "device_name": device_name,
        "device_id": settings.device_id,
        "vault_initialized": initialized or is_new,
        "encryption_enabled": crypto.encryption_enabled,
        "redis_url_stored_in_keyring": stored,
        "tls": redis_url.startswith("rediss://"),
    }
    if json_output:
        typer.echo(json.dumps(result, sort_keys=True))
    else:
        console.print(
            f"[green]Ready.[/green] Vault [bold]{vault}[/bold] is unlocked for {device_name}."
        )
        if not redis_url.startswith("rediss://"):
            console.print("[yellow]Warning:[/yellow] redis:// is plaintext; prefer rediss://.")
        if not crypto.encryption_enabled:
            console.print(
                "[bold yellow]Warning:[/bold yellow] vault encryption is disabled; "
                "Redis can read synchronized paths and contents."
            )
        if not stored:
            console.print(
                "[yellow]Redis URL was not persisted.[/yellow] "
                "Set CODEX_SYNC_REDIS_URL when running."
            )


@repo_app.command("add")
def repo_add(
    path: Annotated[Path, typer.Argument(help="Repository path.")] = Path("."),
    name: Annotated[
        str | None, typer.Option("--name", help="Stable remote repository name.")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Register a local path under a stable remote name."""
    store = SettingsStore(AppPaths.discover())
    try:
        registration = store.add_repo(path, name)
    except (OSError, ValueError) as exc:
        _fail(str(exc))
    data = {"name": registration.name, "path": str(registration.path)}
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
    else:
        console.print(f"Registered [bold]{registration.name}[/bold] → {registration.path}")


@repo_app.command("list")
def repo_list(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List repository mappings on this device."""
    repositories = SettingsStore(AppPaths.discover()).load().repositories or []
    if json_output:
        typer.echo(
            json.dumps(
                [{"name": item.name, "path": str(item.path)} for item in repositories],
                sort_keys=True,
            )
        )
        return
    table = Table("Name", "Local path", "Available")
    for item in repositories:
        table.add_row(item.name, str(item.path), "yes" if item.path.is_dir() else "no")
    console.print(table)


@repo_app.command("remove")
def repo_remove(
    name: Annotated[str, typer.Argument(help="Registered repository name.")],
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Remove only this device's local repository mapping."""
    try:
        removed = SettingsStore(AppPaths.discover()).remove_repo(name)
    except KeyError:
        _fail(f"repository {name!r} is not registered")
    data = {"name": removed.name, "path": str(removed.path), "remote_deleted": False}
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
    else:
        console.print(
            f"Removed local mapping [bold]{removed.name}[/bold]; remote data is unchanged."
        )


ResourceArgument = Annotated[
    list[str] | None,
    typer.Argument(help="Resource kinds: config, agents, skills, or all."),
]
RepoOption = Annotated[
    list[str] | None,
    typer.Option("--repo", help="Repository name; repeatable. Use 'global' for user resources."),
]
SkillOption = Annotated[
    list[str] | None,
    typer.Option("--skill", help="Skill name/path; repeatable."),
]


@app.command()
def status(
    resources: ResourceArgument = None,
    repos: RepoOption = None,
    skills: SkillOption = None,
    all_resources: Annotated[bool, typer.Option("--all", help="Select every resource.")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Compare selected local and remote resources."""
    runtime = _runtime()
    try:
        selection = _selection(resources, repos, skills, all_resources, json_output, runtime)
        actions, skipped = runtime.engine.status(selection)
        _emit(actions, skipped, json_output)
    finally:
        runtime.state.close()


@app.command()
def push(
    resources: ResourceArgument = None,
    repos: RepoOption = None,
    skills: SkillOption = None,
    all_resources: Annotated[bool, typer.Option("--all")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    force: Annotated[bool, typer.Option("--force", help="Override newest-wins decisions.")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Publish selected local snapshots without mirroring deletions."""
    _confirm_force(force, json_output)
    runtime = _runtime()
    try:
        selection = _selection(resources, repos, skills, all_resources, json_output, runtime)
        actions, skipped = runtime.engine.push(selection, dry_run=dry_run, force=force)
        _emit(actions, skipped, json_output)
    finally:
        runtime.state.close()


@app.command()
def pull(
    resources: ResourceArgument = None,
    repos: RepoOption = None,
    skills: SkillOption = None,
    all_resources: Annotated[bool, typer.Option("--all")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    force: Annotated[bool, typer.Option("--force", help="Override newest-wins decisions.")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Apply selected remote snapshots, backing up overwritten local content."""
    _confirm_force(force, json_output)
    runtime = _runtime()
    try:
        selection = _selection(resources, repos, skills, all_resources, json_output, runtime)
        actions, skipped = runtime.engine.pull(selection, dry_run=dry_run, force=force)
        _emit(actions, skipped, json_output)
    finally:
        runtime.state.close()


@app.command("diff")
def diff_command(
    resources: ResourceArgument = None,
    repos: RepoOption = None,
    skills: SkillOption = None,
    all_resources: Annotated[bool, typer.Option("--all")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show unified file diffs or file-level skill changes."""
    runtime = _runtime()
    try:
        selection = _selection(resources, repos, skills, all_resources, json_output, runtime)
        actions, skipped = runtime.engine.diff(selection)
        _emit(actions, skipped, json_output)
    finally:
        runtime.state.close()


@app.command()
def history(
    resource: Annotated[
        str, typer.Argument(help="Resource name, path, canonical ID, or opaque ID.")
    ],
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List the retained versions for one resource."""
    runtime = _runtime()
    try:
        snapshots = runtime.engine.history(resource)
        rows = [
            {
                "version_id": item.version_id,
                "resource": item.locator.display_name,
                "content_hash": item.content_hash,
                "source_mtime_ns": item.source_mtime_ns,
                "created_at_ns": item.created_at_ns,
                "device_id": item.device_id,
            }
            for item in snapshots
        ]
        if json_output:
            typer.echo(json.dumps(rows, sort_keys=True))
        else:
            table = Table("Version", "Resource", "Source time (ns)", "Device")
            for item in snapshots:
                table.add_row(
                    item.version_id,
                    item.locator.display_name,
                    str(item.source_mtime_ns),
                    item.device_id,
                )
            console.print(table)
    except (KeyError, ValueError) as exc:
        _fail(str(exc))
    finally:
        runtime.state.close()


@app.command()
def restore(
    resource: Annotated[str, typer.Argument(help="Remote resource.")],
    version: Annotated[str, typer.Argument(help="Historical version ID.")],
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Republish a historical snapshot as a new head version."""
    runtime = _runtime()
    try:
        restored = runtime.engine.restore(resource, version)
        data = {
            "resource": restored.locator.display_name,
            "restored_from": version,
            "new_version": restored.version_id,
        }
        if json_output:
            typer.echo(json.dumps(data, sort_keys=True))
        else:
            console.print(
                f"Restored [bold]{data['resource']}[/bold] as new version {data['new_version']}."
            )
    except (KeyError, ValueError) as exc:
        _fail(str(exc))
    finally:
        runtime.state.close()


@remote_app.command("list")
def remote_list(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List decrypted resource labels and opaque remote IDs."""
    runtime = _runtime()
    try:
        items = runtime.engine.remote_items(Selection())
        rows = [
            {
                "resource": item.snapshot.locator.display_name,
                "resource_id": item.resource_id,
                "head": item.head,
                "versions": len(runtime.remote.history(item.resource_id)),
            }
            for item in items
        ]
        if json_output:
            typer.echo(json.dumps(rows, sort_keys=True))
        else:
            table = Table("Resource", "Opaque ID", "Head", "Versions")
            for item in items:
                table.add_row(
                    item.snapshot.locator.display_name,
                    item.resource_id,
                    item.head,
                    str(len(runtime.remote.history(item.resource_id))),
                )
            console.print(table)
    finally:
        runtime.state.close()


@remote_app.command("remove")
def remote_remove(
    resource: Annotated[str, typer.Argument(help="Remote resource to permanently delete.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Confirm permanent deletion.")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Explicitly delete a remote resource and all retained versions."""
    if not yes:
        confirmed = typer.confirm(
            f"Permanently delete remote resource {resource!r} and all of its versions?"
        )
        if not confirmed:
            raise typer.Abort()
    runtime = _runtime()
    try:
        removed = runtime.engine.remove_remote(resource)
        data = {"resource": removed.snapshot.locator.display_name, "deleted": True}
        if json_output:
            typer.echo(json.dumps(data, sort_keys=True))
        else:
            console.print(f"Deleted remote resource [bold]{data['resource']}[/bold].")
    except (KeyError, ValueError) as exc:
        _fail(str(exc))
    finally:
        runtime.state.close()


@app.command()
def doctor(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Check storage, transport, vault, schema, and clock health."""
    paths = AppPaths.discover()
    settings = SettingsStore(paths).load()
    credentials = CredentialStore()
    redis_url = credentials.get_redis_url(settings.vault) if settings.vault else None
    remote: RedisVault | None = None
    crypto = None
    state = StateDatabase(paths.database_file) if paths.database_file.exists() else None
    if redis_url and settings.vault:
        remote = RedisVault.from_url(redis_url, settings.vault)
        try:
            metadata = remote.metadata()
            if metadata.encryption_enabled:
                passphrase = CredentialStore.get_passphrase()
                if passphrase is None and not json_output and sys.stdin.isatty():
                    passphrase = typer.prompt("Encryption passphrase", hide_input=True)
                if passphrase is not None:
                    crypto = remote.unlock(passphrase)
            else:
                crypto = remote.unlock("")
        except Exception:
            crypto = None
    try:
        checks = run_doctor(
            paths,
            credentials,
            remote,
            crypto,
            state,
            redis_url,
            settings.repositories or [],
            settings.encryption_enabled if settings.encryption_enabled is not None else True,
        )
    finally:
        if state is not None:
            state.close()
    if json_output:
        typer.echo(json.dumps([asdict(check) for check in checks], sort_keys=True))
    else:
        table = Table("Check", "Status", "Detail")
        for check in checks:
            table.add_row(check.name, "OK" if check.ok else "WARN", check.detail)
        console.print(table)
    critical = {"Redis", "vault", "vault mode", "local schema", "remote schema"}
    if any(check.name in critical and not check.ok for check in checks):
        raise typer.Exit(1)


def _runtime() -> Runtime:
    paths = AppPaths.discover()
    settings = SettingsStore(paths).load()
    if not settings.vault or not settings.device_id:
        _fail("not configured; run `codex-sync setup`")
    credentials = CredentialStore()
    redis_url = credentials.get_redis_url(settings.vault)
    if not redis_url:
        _fail("Redis URL unavailable; set CODEX_SYNC_REDIS_URL or run setup with Secret Service")
    remote = RedisVault.from_url(redis_url, settings.vault)
    try:
        remote.ping()
        metadata = remote.metadata()
        expected_encryption = (
            settings.encryption_enabled if settings.encryption_enabled is not None else True
        )
        if metadata.encryption_enabled != expected_encryption:
            _fail(
                "remote vault encryption mode differs from this device; "
                "run setup to confirm an intentional mode change"
            )
        if metadata.encryption_enabled:
            passphrase = CredentialStore.get_passphrase()
            if passphrase is None:
                if not sys.stdin.isatty():
                    _fail("set CODEX_SYNC_PASSPHRASE for non-interactive use")
                passphrase = typer.prompt("Encryption passphrase", hide_input=True)
        else:
            passphrase = ""
        crypto = remote.unlock(passphrase)
    except Exception as exc:
        _fail(f"cannot unlock vault: {exc}")
    paths.ensure()
    state = StateDatabase(paths.database_file)
    engine = SyncEngine(
        paths,
        settings.repositories or [],
        remote,
        crypto,
        state,
        settings.device_id,
    )
    return Runtime(paths, settings, credentials, remote, state, engine, redis_url)


def _selection(
    resources: list[str] | None,
    repos: list[str] | None,
    skills: list[str] | None,
    all_resources: bool,
    json_output: bool,
    runtime: Runtime,
) -> Selection:
    if all_resources and any((resources, repos, skills)):
        _fail("--all cannot be combined with resource, --repo, or --skill filters")
    allowed = {kind.value: kind for kind in ResourceKind}
    allowed["skill"] = ResourceKind.SKILL
    if all_resources:
        return Selection()
    if resources:
        if "all" in resources:
            if len(resources) != 1:
                _fail("resource 'all' cannot be combined with other resource kinds")
            kinds = frozenset(ResourceKind)
        else:
            invalid = sorted(set(resources) - allowed.keys())
            if invalid:
                _fail(f"unknown resource kind(s): {', '.join(invalid)}")
            kinds = frozenset(allowed[value] for value in resources)
    elif json_output or not sys.stdin.isatty():
        kinds = frozenset(ResourceKind)
    else:
        selected = questionary.checkbox(
            "Resources to include", choices=[kind.value for kind in ResourceKind]
        ).ask()
        if not selected:
            raise typer.Abort()
        kinds = frozenset(ResourceKind(value) for value in selected)

    registered = {repository.name for repository in runtime.settings.repositories or []}
    if repos:
        invalid_repos = sorted(set(repos) - registered - {"global"})
        if invalid_repos:
            _fail(f"repository is not registered: {', '.join(invalid_repos)}")
        selected_repos: frozenset[str] | None = frozenset(repos)
    elif json_output or not sys.stdin.isatty():
        selected_repos = None
    else:
        chosen_repos = questionary.checkbox(
            "Scopes to include", choices=["global", *sorted(registered)]
        ).ask()
        if not chosen_repos:
            raise typer.Abort()
        selected_repos = frozenset(chosen_repos)

    selected_skills: frozenset[str] | None
    if ResourceKind.SKILL not in kinds:
        selected_skills = None
    elif skills:
        selected_skills = frozenset(skills)
    elif json_output or not sys.stdin.isatty():
        selected_skills = None
    else:
        local = CodexDiscovery(runtime.paths).discover(
            runtime.settings.repositories or [], {ResourceKind.SKILL}
        )
        choices = {
            item.locator.display_name
            for item in local.items
            if selected_repos is None
            or ("global" if item.locator.scope is Scope.GLOBAL else item.locator.repository)
            in selected_repos
        }
        remote_selection = Selection(
            kinds=frozenset({ResourceKind.SKILL}), repositories=selected_repos
        )
        choices.update(
            item.snapshot.locator.display_name
            for item in runtime.engine.remote_items(remote_selection)
        )
        if choices:
            chosen_skills = questionary.checkbox("Skills to include", choices=sorted(choices)).ask()
            if not chosen_skills:
                raise typer.Abort()
            selected_skills = frozenset(chosen_skills)
        else:
            selected_skills = None
    return Selection(kinds, selected_repos, selected_skills)


def _emit(actions: Sequence[SyncAction], skipped: list[str], json_output: bool) -> None:
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "results": [asdict(action) for action in actions],
                    "skipped_entries": skipped,
                },
                sort_keys=True,
            )
        )
        return
    table = Table("Resource", "Action", "Detail")
    for action in actions:
        value = asdict(action)
        table.add_row(value["locator"], value["action"], value["detail"])
    console.print(table)
    for entry in skipped:
        console.print(f"[yellow]Skipped:[/yellow] {entry}")


def _confirm_force(force: bool, json_output: bool) -> None:
    if (
        force
        and not json_output
        and not typer.confirm("Force can overwrite the newer side. Continue?")
    ):
        raise typer.Abort()


def _fail(message: str) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(1)
