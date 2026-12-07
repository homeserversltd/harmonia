# Jellyfin

Harmonia compares `jellyfin.service` and its Nginx site with the declared files, backs up replacements, and runs the systemd reload step. Jellyfin's `system.xml`, database, cache, and media under `/mnt/nas/media` are not changed by this module.
