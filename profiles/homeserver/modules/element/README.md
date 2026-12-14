# Cinny (Agora)

This public HOMESERVER module maintains the Cinny Matrix web client and Agora portal at `https://agora.home.arpa`. The module keeps the directory and ID `element` for birth handoff and field compatibility.

The Agora nginx entry point serves Cinny from `/usr/share/cinny` and aliases `/config.json` to `/etc/cinny/config.json`. Cinny targets `matrix.home.arpa`, so Synapse must be converged first. The module also maintains local DNS records for `agora.home.arpa` and the Synapse-facing host, and retains legacy Element Web configuration for field compatibility.

Cinny replaced Element Web because its mobile browser PWA works with the household House CA: Element Web redirects mobile browsers to its mobile guide, while the Play Store Element X app blocks user-installed CA certificates on unrooted Android.

`chat.home.arpa` answers only as a 301 redirect to `agora.home.arpa` on the Agora leaf, and `agora.home.arpa` remains the one Agora address.

This module does not own the Synapse service, its systemd unit, its PostgreSQL declaration, or the Synapse convergence helper. Runtime assets and instance state remain outside public source.
