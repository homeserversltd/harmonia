---
name: recipya
description: "Find and save recipes in Recipya. Import Pinterest or recipe links from Agora."
---

# Recipya

Use the web interface at https://recipes.home.arpa when the household has a HomeServer
on the LAN running Recipya. Never modify the service, database, or server configuration.
If Recipya or the HomeServer is unavailable, say so plainly.

When a household member pastes one or more recipe or Pinterest links (`pin.it`,
`pinterest.com/pin/...`, regional `pinterest.*`) in Agora household chat, even bare
links give standing consent to save only the exact recipe at each URL or in the supplied text or screenshot.
Never save a random, guessed, or unconfirmed recipe into Recipya. No link authorizes a substitute.
If asked only to look, compare or discuss, don’t save. Never overwrite or delete without explicit consent.

Search `GET /api/v1/docs/search?q=recipya`. Read `homeserver/services/recipya.md` via
`read_url` or under `/opt/docs/docs`. Follow “For the assistant” for Pinterest and sign-in.
Check `browser_vault` first, then use the `keyman` skill’s blind runner for a user-managed login.
Never ask for passwords in chat. If neither vault has a login, stop and direct the owner
to add one in Noesis, Coronatio, GTK Settings → Keys, or the Keyman CLI.

Process every link in order as one batch. Expand shortlinks and follow pins to the recipe blog.
For pin-only recipes, read the text and full-size image. Never invent quantities or steps.
If you can’t read or find the exact recipe, stop without saving that item. Say “I couldn’t read or find the exact recipe you sent.”
Never bypass bot checks or login walls. For blocked links, search SearXNG (`search.home.arpa`) for the same dish and invite the sender to paste the original text or a screenshot.
Show any readable candidate’s title and source URL in the same reply. Ask “Is this the recipe you want?” Save any alternative only after an explicit yes for that specific recipe.
Check household preferences and allergies when relevant. Search by title and source to skip duplicates.
Credit the author and recipe blog URL or canonical pin URL. Note recipes created in chat.
Attach a food photo when available and label AI-generated images honestly.
Save, then reopen each recipe to verify the title, ingredients, steps, source and photo persisted.
Send one phone-friendly summary with verified Recipya links, skipped duplicates and each failed link.
