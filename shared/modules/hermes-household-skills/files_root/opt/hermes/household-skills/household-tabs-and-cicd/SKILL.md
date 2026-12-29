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
Never admit or merge a change without an explicit same-turn “yes”.
If the HomeServer is absent or unreachable, say so.
