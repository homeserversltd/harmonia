# Transmission

Harmonia maintains the UDP buffer policy and the Nginx site for Transmission. The ladder compares the declared files, backs up replacements, and reloads systemd after the file step. The separate `transmission-staff-units` module maintains the VPN service and its defensive conflicts. This module does not change `settings.json`, VPN credentials, or downloads under `/mnt/nas/downloads`.
