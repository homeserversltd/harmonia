---
name: household-tabs-and-cicd
description: "Help with household tabs and their change process."
---

# Household tabs and changes

This applies when the household has a HomeServer on the LAN.
Search the manual with GET /api/v1/docs/search?q=<topic>.
Read services/thyrsus.md and services/your-own-tab.md via `read_url`
or under /opt/docs/docs; follow relevant `doors`.
Every custom tab built via Thyrsus MUST render exclusively through `xenia-kit` Rust UI builders — never hand-write custom HTML cards or bespoke CSS.
Before touching code, inspect `/usr/share/homeserver/xenia-seed/vendor/xenia-kit/src/` for the available builders and follow `services/your-own-tab.md`.
Use the documented household Git and CI/CD process to build or update tabs.
Use the manual for current details and verify the result.
On the first Thyrsus proposal, or if no standing choice is saved, stop after `POST /api/v1/thyrsus/propose`, show `pr_url`, and ask the household to choose:
- **Review each PR:** Show `pr_url` and wait. The household merges in Forgejo or explicitly approves that PR before you call `POST /api/v1/thyrsus/admit`.
- **Standing full authority:** With the household's explicit grant, propose and call `POST /api/v1/thyrsus/admit` for custom tab changes without waiting for per-PR approval.
Save the choice in household memory, honor it on later Thyrsus changes, and update it whenever the household asks to switch.
If Household PIN mode is enabled, Exousia PIN authorization is still required for admission on every transport. Never ask for a PIN or token in chat.
If the HomeServer is absent or unreachable, say so.
