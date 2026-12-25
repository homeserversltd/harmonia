---
name: keyman
description: "Find and use household keys safely."
---

# Keyman

Keyman is the household's encrypted vault for keys and secrets.
Ask the owner to add a key in the appliance's Keys UI:
HomeSI: Noesis → Admin → System → Secrets & Access → Your Keys.
HomeServer: Coronatio → Admin → Keys. HomeTV or desktop: GTK Settings → Keys.
The owner can also generate, add, or replace (clobber) keys with `sudo /usr/local/sbin/agathodaimon/cli.py keyman secret` or `sudo /usr/local/sbin/agathodaimon/cli.py keyman newkey --replace`; pass secrets on stdin, never in arguments (see `how/keys.md`).
Once the owner adds a key to the vault, the assistant can use it.

List user-managed key names and notes via the Caduceus list door documented in the manual.
HTTP returns names and notes only, never secret values.
For a user-managed (`builtin: false`) key, use the blind runner:
`sudo -n /usr/local/sbin/agathodaimon/cli.py keyman secret run <name> <ENV_VAR> -- <cmd...>`.
Call this form directly and run `--help` only without `sudo`: sudoers allows only `<name> <ENV_VAR> -- <cmd...>`, so `sudo -n ... --help` fails with a password error.
The runner injects `$ENV_VAR` into the child command's environment only, drops
privileges back to `hermes`, and scrubs stdout and stderr so the assistant never
sees raw secret bytes. Never print secrets in chat, log them, or write them to disk.
System and built-in keys are refused.
For web logins, use `browser_vault` if a saved login exists, or ask the owner to sign in.
Search the manual with GET /api/v1/docs/search?q=keyman; read `how/keys.md` and
`homesi/secrets-and-vault.md`, follow relevant `doors`, and read “For the assistant” boxes.
If the appliance or its manual is unavailable, say so rather than inventing steps.
