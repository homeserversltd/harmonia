# HomeServer profile

Harmonia keeps HomeServer current by running the ordered modules of the `homeserver` profile. The modules cover the web entry point, firewall and LAN services, PostgreSQL, NAS integration, and household applications. Each module describes its targets and the evidence it records.

## Module updates

- `coronatio` updates the web front end, while `caduceus` maintains the local appliance control service.
- `nginx`, `firewall`, `tailscale`, and `samba` maintain web routing, network policy, remote access, and LAN discovery respectively.
- `postgres` maintains the shared database service configuration without taking ownership of live database contents.
- `synapse` maintains the chat server. `element` follows it and maintains the web client configuration for that endpoint.
- `udev` maintains the RAPL rule for reading CPU energy counters. `nas-units` maintains the mount and opener units for the primary and backup NAS roles.

## Managed files

The module declarations define what Harmonia compares against the appliance. For example, the `udev` module compares the declared rule with `/etc/udev/rules.d/99-rapl-permissions.rules`. Changes to recognized software files are gated by drift; owner-controlled configuration is offered for review instead of being silently overwritten. A systemd reload is a separate action from starting or restarting a service.

## Release artifacts

HomeServer defaults to artifact mode. Harmonia, Coronatio, and Caduceus use verified artifacts from their own Releases, without local compilation. Developer mode uses the configured source instead. See [Engine artifact selection](../../docs/engine-artifact-ratchet.md) for the engine update path.

## Receipts

A HomeServer run reports the selected profile, the modules that ran, whether anything changed, and the first missing signal if it could not finish. A successful run reports `ok=true` and `first_missing_signal=none`.
