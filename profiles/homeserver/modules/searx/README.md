# Household search

SearXNG listens on `127.0.0.1:8888`; the HomeServer Nginx site serves it at `https://search.home.arpa`. The module compares the service configuration with the appliance and offers drift in managed settings and the unit for owner review. File proposals are whole-file changes, not field-level merges. Preserve the appliance's existing search secret before accepting a replacement settings file.

The ladder reconciles the Nginx site, reloads systemd when the module changes, and checks for the existing SearXNG runtime and source paths. Those checks do not prove that the service is active or reachable.
