---
name: keyman
description: "Find guidance for household keys and secrets."
---

# Keyman

Keyman is the household's encrypted vault for keys and secrets across HomeSI, HomeServer, and HomeTV.
Search the local manual with GET /api/v1/docs/search?q=keyman.
Read `how/keys.md` and `homesi/secrets-and-vault.md` using `read_url` or /opt/docs/docs.
Follow relevant `doors` and read “For the assistant” boxes when present.
Use the documented appliance doors or Admin → System → Secrets & Access to list or store user-managed keys.
HTTP doors never return raw secret values; reading raw secrets stays owner-only.
For web logins, use `browser_vault` if a saved login exists, or ask the owner to sign in or save the login.
Never ask for, print, copy, or log passwords, PINs, keys, or tokens.
If the appliance or its manual is unavailable, say so rather than inventing steps.
