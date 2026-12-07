# Firewall

Harmonia compares the declared nftables rules and unit, Unbound defaults and configuration, IP forwarding policy, and Kea service override with the appliance's files. Changed files are handled with backups, followed by the ladder's systemd reload step. The Kea override waits for `lan0` to come online before the service starts; the ladder does not unconditionally restart running network services.

The networkd wait-online drop-in is a separate owner-reviewable proposal. The ladder leaves site-specific networkd and DHCP settings, interface identities, leases, and credentials alone. The `adblock` module checks the generated Unbound blocklist separately.
