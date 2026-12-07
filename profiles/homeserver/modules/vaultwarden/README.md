# Vaultwarden

Harmonia maintains `vaultwarden.service` and its Nginx site for `vault.home.arpa`. The ladder backs up replaced files, validates the unit when the module changes, and reloads systemd after the file steps. The appliance's environment file, web vault, PostgreSQL data, attachments, and credentials are not changed by this module.
