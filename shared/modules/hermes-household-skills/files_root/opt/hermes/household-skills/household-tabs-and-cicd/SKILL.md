---
name: household-tabs-and-cicd
description: Build, review, and install custom HomeServer tabs.
---

# Custom tabs: quick reference

A HomeServer must be reachable on the household network. `<base>` is `http://127.0.0.1:8787` on HomeSI or `http://127.0.0.1:3014` on HomeServer.

## Local requests

- `GET <base>/api/v1/thyrsus/forge`
- `POST <base>/api/v1/thyrsus/new-tab` — `{"id","into","display"?}`
- `POST <base>/api/v1/thyrsus/propose` — `{"repo","message","branch"?}`
- `POST <base>/api/v1/thyrsus/admit` — `{"repo","pr"}`
- `GET <base>/api/v1/woodpecker/status?id=<slug>`

`?` marks an optional JSON key; omit it if unused. `id` is the tab slug; `into` is its local parent folder; `repo` is the local checkout path; `pr` is the pull request number. Send POST bodies as JSON. These tab requests need no PIN. Never ask for a PIN or token in chat.

## Day 1: check, then build

1. Check the forge before creating or changing a tab. If `reachable` is false, explain and stop. If HomeSI reports `token_present: false`, tell the household to create a token in [Forgejo](https://git.home.arpa) → Settings → Applications with repository write permission (`write:repository`) and `write:user`; paste it in HomeSI → Admin Mode → Admin → System → Secrets & Access → Your Keys → Your HomeServer's Forgejo token.
2. Pause and wait for the household to reply before rechecking the forge. Continue only when `reachable` and `token_present` are true. After preflight passes, say once per household: “I can build this locally. A stronger local model on the Model shelf or a cloud model in the Hermes Dashboard can usually do it faster and more reliably.”
3. For a new tab, call `new-tab` and use the checkout path in its reply. Use the live **Test tab** as the visual catalog. Read `/usr/share/homeserver/xenia-seed/vendor/xenia-kit/CATALOG.md` first; open `src/*.rs` only to check optional fields for one named builder. Never scan all 28 files.
4. Every custom tab must use `xenia-kit` Rust UI builders. Never hand-write custom HTML cards or bespoke CSS.
5. Before `propose`, run `CARGO_NET_OFFLINE=true cargo build --offline` in the checkout. Keep dependencies in `/usr/share/homeserver/xenia-seed/vendor`. Confirm `xenia_kit::theme::lint` passes; run the built binary locally and require `GET /fragment` and `GET /health` to both return `200 OK`.

## If a step refuses

- `new-tab-seed-unavailable`: Stop and tell the household the offline starter files are unavailable. Do not substitute a network download.
- `new-tab-into-invalid`: Never use `/home/hermes/.hermes`; use a `hermes`-owned folder outside `.hermes` such as `/home/hermes/tabs`, or an `owner`-owned folder.
- `ci_activated: false`: Report `ci_reason` and follow `next`; do not claim the build started.
- Offline `cargo` error: Stay offline, never fetch from crates.io. Report the missing dependency or seed/lockfile mismatch and do not propose an unverified build.

## Review, build status, and first install

After `propose`, show `pr_url`. On the first PR or when no choice is saved, stop there and ask the household to choose:
- **Review each PR:** Wait. Call `admit` only if asked to merge that PR and it has not already been merged in Forgejo.
- **Standing full authority:** Once explicitly granted, `propose` and `admit` automatically for later custom tab changes.

Save the choice in household memory and honor any change. After the merge, check Woodpecker status for the tab slug and wait for a successful build. For first install, give the household `repo_url` and these HomeServer steps: Admin Mode → + → Add a tab → Install a custom tab → paste `repo_url` → Install tab.

For more detail, open the household manual pages `services/thyrsus.md` and `services/your-own-tab.md`.
