# codex-auth

Multi-account manager and concurrent runner for OpenAI Codex CLI (`codex`). Keep multiple ChatGPT (Plus/Pro/Team/Enterprise) or API key accounts side by side, inspect 5-hour and weekly rate-limit quota, switch or auto-rotate the active credential, or run multiple accounts simultaneously via `codex-auth run`.

## Install

```shell
# Install directly via Go (Go 1.24+)
go install github.com/szxypi/codex-auth/cmd/codex-auth@latest

# Or clone and install to ~/.local/bin/codex-auth
make install
```

## Quick start

```shell
# Save the account currently signed in to codex
codex-auth add --alias work

# Or sign in to another account via OpenAI OAuth / device-auth / codex login
codex-auth login --alias personal
codex-auth login --device-auth --alias remote
codex-auth login --via-codex --alias team

# Check accounts, plan, and 5h/weekly quota
codex-auth list
codex-auth usage --all

# Switch the global active account (restart running codex sessions afterward)
codex-auth switch personal
codex-auth switch -

# Or auto-rotate when the active account hits quota limits
codex-auth rotate

# Run multiple accounts concurrently without overwriting ~/.codex/auth.json
codex-auth run personal
codex-auth run work exec "check git status"
```

## Commands

| Command | Description |
|---------|-------------|
| `codex-auth list [--all] [--active] [--no-sync] [--no-usage] [--live]` | List stored accounts, plan, and quota (`ls`) |
| `codex-auth add [--alias <alias>] [--with-api-key]` | Save the currently active account or pipe an API key |
| `codex-auth login [--alias <alias>] [--no-browser] [--device-auth] [--via-codex] [--with-api-key]` | Add an account via OpenAI OAuth, device auth, `codex login`, or API key |
| `codex-auth switch [<query>\|-] [--live]` | Switch the global active account (`use`) |
| `codex-auth rotate [--force]` | Auto-switch to an account with remaining quota |
| `codex-auth run [--codex <path>] [--isolated-sessions] [<query>\|-] [<codex-args>...]` | Run `codex` concurrently in a per-account `CODEX_HOME` profile |
| `codex-auth remove [<query>...] [--all] [--logout] [--yes] [--live]` | Remove stored accounts (`rm`) |
| `codex-auth alias set\|clear\|list` | Manage account aliases |
| `codex-auth current` | Show the live `codex` account |
| `codex-auth status` | Show storage health, store mode, and running processes |
| `codex-auth usage [<query>] [--all]` | Show Codex rate-limit groups (`Codex`, `Code Review`, additional meters) |
| `codex-auth config live [--interval <seconds>]` | Show or set live refresh cadence |
| `codex-auth import <path> \| --purge` | Import `auth.json` or rebuild `registry.json` |
| `codex-auth export [--dir <dir>] [<query>...]` | Export plaintext `auth.json` files (`0600`) |
| `codex-auth path` | Print registry, profile, and auth paths (`paths`) |
| `codex-auth clean [--dry-run]` | Prune old backups and orphan snapshots/profiles |
| `codex-auth version` | Print version |

## Storage & safety

- Account snapshots (`accounts/<id>.json`) and active-credential backups (`backups/active-*.json`) are encrypted at rest with AES-256-GCM (`~/.config/codex-auth/encryption.key`, `0600`). Back up `encryption.key` separately; without it snapshots cannot be decrypted.
- Respects `cli_auth_credentials_store` (`file`, `keyring`, `auto`) in `$CODEX_HOME/config.toml` and mirrors `Codex Auth` / `cli|<hash>` keyring entries when configured.
- `codex-auth run` isolates `auth.json`, `installation_id`, SQLite state DBs, and logs under `~/.config/codex-auth/profiles/<id>/` while sharing `config.toml`, `*.config.toml`, `AGENTS.md`, `RTK.md`, `hooks.json`, `hooks/`, `prompts/`, `plugins/`, `packages/`, `statusline/`, `skills/`, and (unless `--isolated-sessions` is passed) `sessions/`, `archived_sessions/`, `history.jsonl`, and `session_index.jsonl` from `~/.codex`.
