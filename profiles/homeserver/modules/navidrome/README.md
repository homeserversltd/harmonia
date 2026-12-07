# Navidrome

Harmonia maintains `navidrome.service` and its Nginx site. The ladder backs up replaced files, validates the unit when the module changes, and reloads systemd after the file steps. The service depends on an active `/mnt/nas` mount; the module does not change the owner-edited TOML, music under `/mnt/nas/music`, or Navidrome's mutable data.
