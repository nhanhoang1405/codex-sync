# codex-sync

`codex-sync` is a manual sync tool for selected Codex configuration. It targets
Ubuntu and Python 3.14 and uses a normal `redis://` or `rediss://` endpoint as a
version store. Encryption is enabled when you choose a passphrase during setup.

The discovery rules follow the official OpenAI documentation for
[configuration](https://developers.openai.com/codex/config-basic),
[skills](https://developers.openai.com/codex/skills), and
[AGENTS.md precedence](https://developers.openai.com/codex/guides/agents-md).

## Install

Install [`uv`](https://docs.astral.sh/uv/) and Python 3.14, then run:

```console
uv tool install .
codex-sync setup
```

For development:

```console
uv sync --extra test
uv run pytest
uv run mypy src
uv run ruff check
uv build
```

Ubuntu Secret Service (usually GNOME Keyring) stores the Redis URL. Headless
systems can use `CODEX_SYNC_REDIS_URL`. The encryption passphrase is never
persisted; use `CODEX_SYNC_PASSPHRASE` in deliberate non-interactive workflows.
Prefer `rediss://`, because `redis://` does not protect transport metadata.

At the passphrase prompt, press Enter without entering a value to create a
plaintext vault. This bypasses content encryption and requires no passphrase on
other devices. The CLI and `doctor` display a warning because the Redis operator
can read synchronized paths and contents. An existing vault's mode is fixed:
encrypted vaults still require their original passphrase, and plaintext vaults
must be opened with a blank passphrase. Each device records the chosen mode and
refuses a later remote mode mismatch to prevent a silent encryption downgrade.

## Workflow

```console
codex-sync setup
codex-sync repo add ~/src/example
codex-sync status --all
codex-sync push config agents --repo global
codex-sync push skills --repo example --skill release-checks
codex-sync pull --all --dry-run
codex-sync diff --all
codex-sync history global/config.toml
codex-sync restore global/config.toml VERSION_ID
codex-sync doctor
```

With no selection flags on an interactive terminal, the CLI prompts for
resources, repository scopes, and skills. Use `--all` for an explicit complete
selection, or `--json` for non-interactive machine-readable output. `--force`
requires confirmation in an interactive session. A normal push does not mirror
local deletions. Remote deletion is only available through the separately
confirmed `codex-sync remote remove` command.

Typer provides completion scripts directly:

```console
codex-sync --show-completion bash
codex-sync --show-completion zsh
codex-sync --install-completion zsh
```

## Synchronized resources

- `~/.codex/config.toml` and `~/.codex/*.config.toml` profiles
- `~/.codex/AGENTS.md` and `~/.codex/AGENTS.override.md`
- personal skill directories immediately under `~/.agents/skills`
- registered repositories' nested `AGENTS.md`, `AGENTS.override.md`,
  `.codex/config.toml`, and `.agents/skills/*` resources

Symlinks and common VCS/build/cache directories are reported and skipped.
Authentication, sessions, conversations, history, logs, caches, `.env` files,
and unrelated `~/.codex` content are never discovered.

## Conflict policy and recovery

The XDG state database remembers the last local hash and remote version. If both
sides changed, the snapshot with the newest recorded source modification time
wins. `codex-sync doctor` warns when Redis and device clocks differ by more than
five seconds. `--force` deliberately overrides that decision.

Before a pull replaces local content, the old file or deterministic skill archive
is saved under `$XDG_STATE_HOME/codex-sync/backups`. Redis keeps the latest 20
versions of every item. `restore` republishes an old version as a new head and
therefore preserves the existing history.

Recovery for an encrypted vault on another device requires all three of:

1. the Redis endpoint,
2. the exact vault name, and
3. the encryption passphrase.

There is no passphrase reset. Losing an encrypted vault's passphrase makes its
existing ciphertext unrecoverable by design. Plaintext vaults require only the
endpoint and vault name.

## Threat model

Encrypted vaults use a random salt and Argon2id to derive a 256-bit key. Their
snapshots are compressed and encrypted independently with AES-256-GCM and unique
random nonces. The vault name is hashed into the Redis prefix; resource
identifiers are opaque hashes (keyed HMACs for encrypted vaults). With encryption
enabled, Redis sees schema/KDF parameters, opaque identifiers, version topology,
ciphertext sizes, and access timing, but cannot read resource paths or contents.
With encryption disabled, snapshots are stored as plaintext and Redis can read
all synchronized metadata and content.

When enabled, encryption protects data at rest in an honest-but-curious or
compromised Redis store and detects ciphertext tampering. Plaintext mode provides
neither protection. The tool does not hide traffic metadata, defend against a
compromised local device or malicious local process, provide user authorization,
merge file contents, or synchronize automatically in the background. Vault names
isolate collections; they are not access-control realms.
