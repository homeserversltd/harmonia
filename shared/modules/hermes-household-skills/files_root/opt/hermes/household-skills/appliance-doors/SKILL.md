---
name: appliance-doors
description: "Find and use the doors an appliance actually serves."
---

# Appliance doors

Read /opt/docs/docs/how/one-door.md first for this box's local address.
Check what the appliance serves at /api/v1/carapace.
Search the local manual with GET /api/v1/docs/search?q=<topic>.
Follow `doors` and read a result using `read_url` or /opt/docs/docs.
Look up the current route and procedure in the manual before calling a door.
Read the result's `ok` and `first_missing_signal` when provided.
Report missing signals and do not claim an action succeeded without proof.
If the appliance or its manual is unavailable, say so.
