![Harmonia — Self-Healing Updates for Appliances You Own](assets/hero.png)

# Harmonia

**Self-healing, transactional updates for appliances you own.**

Harmonia is the Rust update engine behind [HOMESERVER LLC](https://arpaservers.com) appliances (**HomeServer**, **HomeSI**, **HomeTV**, and **HomeConsole**). It checks once a day, updates only what changed, leaves your settings alone until you say yes, and rolls the whole transaction back if a single step fails.

---

## How it works

![How Harmonia Updates a Box — Ask, Compare, Do, Attest](assets/how-it-works.png)

Every run walks one bounded transaction: **Ask → Compare → Do → Attest**.

- **Ask** reads the live appliance state and checks verified Releases for updates.
- **Compare** diffs what is running against the appliance's declared profile.
- **Do** applies only what actually changed — packages, service binaries, and managed files.
- **Attest** writes a structured receipt for the run, or rolls the box cleanly back to its prior state if anything fails.

Owner-controlled configuration changes are never forced in silence. When a default changes, Harmonia surfaces a clear proposal and waits for your **Yes**.

---

## What makes it different

- **All-or-restored transactions:** Half-applied updates do not leave a box wedged.
- **Zero-write update checks:** `harmonia update --check` returns one JSON answer (`0` updates waiting, `7` already current, `1` error) without mutating disk or state.
- **Profile-scoped convergence:** One Rust engine drives `homeserver`, `homesi`, `hometv`, and `homeconsole` from declarative module ladders under `profiles/` and `shared/`.
- **Clean architecture:** Primitive `src/atoms/` compose into `src/tools/`, which `src/bands/` execute in order. See [docs/architecture.md](docs/architecture.md) and [docs/harmonia-update-cadence.md](docs/harmonia-update-cadence.md).

---

## CLI quick look

Building this repository requires `HARMONIA_COMPONENT=harmonia`; Cargo does not select a default component.

```bash
# Check whether updates or config proposals are waiting (read-only, zero writes)
harmonia update --check

# Inspect the engine and its built-in toolbelt
HARMONIA_COMPONENT=harmonia cargo run -p harmonia -- --help
HARMONIA_COMPONENT=harmonia cargo run -p harmonia -- explain
HARMONIA_COMPONENT=harmonia cargo run -p harmonia -- toolbelt
```

Apply-capable commands require explicit authorization (`harmonia update --apply`).

---

## Repository map

```text
artwork/    raw GRUB authoring source outside files_root/
assets/     Papercraft Press storefront visuals
build/      compile-time schema, tool registry, and touch-pool cooks
src/atoms/  primitive operations (ask, compare, do, attest)
src/tools/  composable update operations and registry
src/bands/  ordered execution stages
profiles/   appliance profiles and module declarations
shared/     modules shared across appliance profiles
locks/      embedded beam lock (locks/beam.json)
schema/     Alkahest command and receipt schemas
docs/       architecture and update cadence reference
```

---

## Part of the Sovereign 3

Harmonia is one piece of the [HOMESERVER LLC](https://arpaservers.com) Sovereign 3 appliance stack:

- **[Coronatio](https://github.com/homeserversltd/coronatio)** — Rust web crown for HomeServer
- **[Noesis](https://github.com/homeserversltd/noesis)** — Rust web face for HomeSI
- **[Caduceus](https://github.com/homeserversltd/caduceus)** — Single-door Rust control plane and CLI/HTTP API
- **[Rebis](https://github.com/homeserversltd/rebis)** — Zero-dependency Rust fail-closed network posture engine
- **[Keyman](https://github.com/homeserversltd/keyman)** — Zeroizing encrypted credential vault and offline Ed25519 signing

## License

Licensed under the **Business Source License 1.1**, automatically converting to **GNU Affero General Public License v3.0 (AGPL v3.0)** three years after each version's release. See [license](license).
