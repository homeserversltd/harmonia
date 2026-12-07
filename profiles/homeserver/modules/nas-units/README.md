# Fixed NAS units

Harmonia compares `homeserver-nas-open@.service`, `mnt-nas.mount`, and `mnt-nas_backup.mount` with the declared unit files. It offers changes to existing units for review; it does not start or stop either mount. The ladder checks that `/mnt/nas` and `/mnt/nas_backup` both have mode `0755` and ownership `root:root`. If those mountpoint directories differ, it reconciles them through systemd-tmpfiles and checks the metadata again.

The primary and backup mount each require their matching opener. Each opener waits for the disk with its own `homeserver-primary-nas` or `homeserver-backup-nas` partition label and orders after `vault.mount`, without requiring the vault or device unit. Both mounts order after the vault and their own opener, and retain explicit ordering for shutdown. Disk contents and NAS attach/detach operations are outside this module.
