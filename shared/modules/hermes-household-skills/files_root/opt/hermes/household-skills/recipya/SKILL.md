---
name: recipya
description: "Find and save household recipes in Recipya."
---

# Recipya

Use this skill when the household has a HomeServer on the LAN running
Recipya at https://recipes.home.arpa. Use the Recipya web interface;
never modify its service, database, or server configuration.
Search the local manual: GET /api/v1/docs/search?q=recipya.
Read homeserver/services/recipya.md via `read_url` or under /opt/docs/docs;
follow relevant `doors` and read the “For the assistant” boxes.
For sign-in, check `browser_vault` first, or use the `keyman` skill for a
user-managed vault credential. Never ask for passwords in chat.
If none is stored, direct the owner to add one in Noesis, Coronatio,
GTK Settings → Keys, or the Keyman CLI; once it is in the vault, the
assistant can use it. If Recipya or the HomeServer is unavailable, say so.
Check household preferences and allergies when relevant; search before
adding to avoid duplicates. Preserve real provenance: source URL and author,
or note when a recipe was created in chat. Attach a photo when available;
label AI-generated images honestly. Save, then reopen the recipe to verify
it persists before reporting it done.
