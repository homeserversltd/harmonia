# Tailscale

Harmonia compares `/etc/default/tailscaled` with the declared daemon defaults (`owner:owner`, mode `0644`) and backs up any replaced file. `harmonia validate-ladder` checks the module declaration, not the running daemon or its ability to use those defaults.

Tailscale's node identity, state under `/var/lib/tailscale`, route approvals, and tailnet policy remain outside this module.
