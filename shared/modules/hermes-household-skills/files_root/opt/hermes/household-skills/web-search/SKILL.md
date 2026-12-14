---
name: web-search
description: "Find outside information without confusing it with the manual."
---

# Web search

For local appliance questions, search the household manual first:
GET /api/v1/docs/search?q=<topic>; follow `doors` and `read_url`.
Outside-world lookup uses SearXNG when a HomeServer is on the LAN
and search.home.arpa is reachable.
Read homeserver/services/searxng.md via `read_url` or under
/opt/docs/docs for the current procedure.
If the HomeServer or search is unavailable, say so.
Never silently send queries to a paid or cloud search provider.
