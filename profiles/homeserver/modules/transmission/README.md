# Transmission

Harmonia maintains the legacy `transmissionPIA.service` VPN namespace configuration, the UDP buffer policy, and the Nginx site for Transmission. The ladder compares the declared files, backs up replacements, and reloads systemd after the file step. It does not change `settings.json`, VPN credentials, or downloads under `/mnt/nas/downloads`.
