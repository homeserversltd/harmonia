---
name: alias-tree
description: "Understand household names and keep private ones at home."
---

# Household alias tree

The household owns its personal alias table at `$HERMES_HOME/alias-tree.md`;
if `HERMES_HOME` is unset, use `/home/hermes/.hermes/alias-tree.md`.
Updates never overwrite it. Never write alias entries inside
`/opt/hermes/household-skills/`.

Before acting, read the table whenever a person, room, device, nickname,
or voice-to-text phrase is uncertain. Match without regard to case,
spaces, hyphens, or underscores. Carry a unique canonical name silently;
if the name is still unclear or ambiguous, ask one brief question.

When someone teaches or corrects a name, add or update its row in the
resolved alias table. If the file is absent, create it
first with this header and separator:

| Canonical Name | Kind | Privacy | Aliases / Garbles |
| --- | --- | --- | --- |

Use `Household` or `Private` for Privacy. Keep private canonical names
and every alias or garble out of web searches, external APIs, and public
posts; never send a `Private` entry outside the household.
