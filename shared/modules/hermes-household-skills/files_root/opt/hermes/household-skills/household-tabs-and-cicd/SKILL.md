---
name: household-tabs-and-cicd
description: "Help with household tabs and their change process."
---

# Household tabs and changes

This applies when the household has a HomeServer on the LAN.

## Day-1 preflight
Before creating or modifying a tab, call `GET http://127.0.0.1:8787/api/v1/thyrsus/forge` on HomeSI or `GET http://127.0.0.1:3014/api/v1/thyrsus/forge` on HomeServer.
If `token_present` is false, pause and send one short message: “Create an access token in [Forgejo](https://git.home.arpa) under Settings → Applications. On HomeSI (`https://si.home.arpa`), go to Admin Mode → Admin → System → Secrets & Access → Your Keys → Your HomeServer's Forgejo token. Paste and save it there, not in chat.”
Recheck the forge before starting. If the check fails or `reachable` is false, explain what failed and wait.

## Build the tab
On a small starter model, say this before writing a full Rust tab: “I can build this locally. A stronger local model on the Model shelf or a cloud model in the Hermes Dashboard can usually do it faster and more reliably.”
Search the manual with GET /api/v1/docs/search?q=<topic>.
Read services/thyrsus.md and services/your-own-tab.md via `read_url`
or under /opt/docs/docs for request details. For local Thyrsus PIN requirements, follow the rule below.
Every custom tab built via Thyrsus MUST render exclusively through `xenia-kit` Rust UI builders — never hand-write custom HTML cards or bespoke CSS.
Before touching code, inspect `/usr/share/homeserver/xenia-seed/vendor/xenia-kit/src/` for the available builders and follow `services/your-own-tab.md`.
Use the documented household Git and CI/CD process to build or update tabs.
Use the manual for current details and verify the result.

## Review or standing full authority
On this box, `new-tab`, `propose`, and `admit` need no PIN. This does not replace the household's approval choice below or the Admin Mode step for saving a token.
On the first Thyrsus proposal, or if no standing choice is saved, stop after `POST /api/v1/thyrsus/propose`, show `pr_url`, and ask the household to choose:
- **Review each PR:** Show `pr_url` and wait. The household merges in Forgejo or explicitly approves that PR before you call `POST /api/v1/thyrsus/admit`.
- **Standing full authority:** With the household's explicit grant, propose and call `POST /api/v1/thyrsus/admit` for custom tab changes without waiting for per-PR approval.
Save the choice in household memory, honor it on later Thyrsus changes, and update it whenever the household asks to switch.
Never ask for a PIN or token in chat.
If the HomeServer is absent or unreachable, say so.
