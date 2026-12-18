---
name: secret-input
description: Use when a task needs a password, API token, key or other credential from the user, or the user says "ask me for the password", "I'll enter the token", "don't put it in chat". Opens a system dialog with hidden input (macOS or Windows), stores the value in the Keychain or the Windows Credential Manager, and lets commands use it without the value ever appearing in the conversation.
---

# Secure credential input

Never ask the user to paste a secret into chat. Collect it via dialog and reference it only by name.

The `secret` command comes with this plugin and is on the PATH of the Bash and PowerShell tools.

## Flow

1. Pick a descriptive name, e.g. `grafana_token`, `db_prod_password`.
2. Check whether it already exists: `secret has <name>`
3. If missing, tell the user a dialog is about to open, then run:
   `secret ask <name> "Grafana API token for the log server"`
   Output is only `stored '<name>' in … (N chars)`. Exit ≠ 0 means cancelled: ask the user, don't retry in a loop.
4. Use it via command substitution, inside the command only:
   ```bash
   curl -sS -H "Authorization: Bearer $(secret get grafana_token)" https://...
   PGPASSWORD="$(secret get db_prod_password)" psql -h ... -c '...'
   ```
   In PowerShell the same `"$(secret get NAME)"` works inside double quotes.

## Rules

- Never run `secret get` on its own, `echo`/`printenv` it, or write it to files, logs or git: anything printed lands in the chat. The plugin refuses a bare `secret get` and masks a stored value in the output of a command that names it, but that is a safety net, not the way to work.
- Avoid flags that echo credentials back: `curl -v`, `set -x`, `env`, verbose auth debug output.
- Don't write the secret into scripts or config files; if a tool needs a file, use a temporary file readable only by the user and delete it in the same command.
- When done with a one-off credential, offer to `secret delete <name>`. `secret list` shows stored names (never values).
- JWT values keep their `exp` and are deleted once expired (`secret prune`, also run by `list` and at session start).
- On macOS, entries are in the Keychain under the service `claude-secret`; older commands with `security find-generic-password -s claude-secret -a NAME -w` keep working.
