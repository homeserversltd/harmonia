# Harmonia

Harmonia is a Rust update engine for appliances already in service. It checks the selected profile, compares the appliance against declared state, applies authorized software updates, and records what changed or needs attention. Owner-controlled configuration changes are offered for review rather than applied automatically.

## Engine shape

Each run follows **ask → compare → do → attest**. Atoms provide primitives for observation, comparison, commands, packages, artifacts, and systemd. Tools compose those primitives, and bands call the tools in the order described in [the architecture notes](docs/architecture.md). Profiles supply the ordered modules and their inputs; receipts record the outcome for the run, modules, and tools.

`/etc/appliance/profile.json` and `/etc/appliance/config.json` are declarations. `/etc/appliance/ruyi.json` records observations; it does not select sources or authorize changes.

## Profile updates

- [HomeServer](profiles/homeserver/README.md) maintains network policy, storage integration, and services such as the front end, PostgreSQL, and media applications. Its update path uses verified Releases in artifact mode.
- HomeSI (`homesi`) uses Debian 13 and `apt`. Harmonia maintains the shared owner desktop configuration and the profile's Sunshine settings. The local model shelf offers changes to its Samba and firewall configuration for owner review. A proposal alone does not reload nftables or restart Samba.
- HomeTV (`hometv`) uses Debian 13 and `apt` with Sway and the `hometv` dotfile pool. `system-packages` runs first and upgrades existing packages. The profile does not add a separate update schedule.
- [HomeConsole](profiles/homeconsole/README.md) selects `debian`/`apt`, `ubuntu`/`apt`, or `arch`/`pacman` from `/etc/os-release`. Package selection changes with the OS family without changing owner settings. On Ubuntu, platform fragments take precedence over same-name Debian fallbacks. The Netplan module is Ubuntu-only and reports `authority-excluded` on other families.

See [profiles](profiles/README.md) for module selection and [update cadence](docs/harmonia-update-cadence.md) for the appliance timer.

## Repository map

```text
src/atoms/    primitive operations and the ask/do/attest surfaces
src/bands/    ordered execution stages
src/tools/    composable operations and registry entries
profiles/    appliance profile and module declarations
shared/      modules used by multiple profiles
docs/        architecture and update reference
```

## Safe development commands

```bash
cargo run -p harmonia -- --help
cargo run -p harmonia -- explain --help
cargo run -p harmonia -- toolbelt --help
cargo build --locked
```

Apply-capable commands require explicit authorization.

## Check for updates

Run `harmonia update --check` for one JSON result describing pending updates, configuration proposals, and unobserved steps. It checks readable file steps, refreshes package lists before looking for upgrades, and checks the configured Releases and source checkouts for updates. It does not apply updates or write Harmonia receipts or state. APT refreshes its system lists; pacman uses a temporary database instead of the system sync database. Exit `0` means pending work, `7` means no pending work was observed, and `1` means the query or its arguments failed.
