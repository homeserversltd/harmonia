# Forgejo

Harmonia maintains `forgejo.service` and its Nginx site for `git.home.arpa`. It reconciles `/opt/forgejo` and `/opt/forgejo/forgejo` to `root:root` and mode `0755` so SSH can use the `AuthorizedKeysCommand` binary. This metadata change is not recursive; it does not change ownership of repository data.

The ladder backs up replaced files, validates the unit when the module changes, and reloads systemd after the file steps. The appliance's `app.ini`, database, credential material, and repositories remain outside its write set.
