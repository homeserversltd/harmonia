# PostgreSQL

Harmonia maintains `pg_hba.conf`, `postgresql.conf`, the declared `conf.d` files, and `postgresql.service`. The ladder backs up replaced files, masks `postgresql@.service` so that the HomeServer unit owns service management, and runs a systemd reload step. The `conf.d` files are compared as declared files; the main configuration does not include them.

The module does not modify database contents, roles, credentials, or NAS backups. The cluster and its tablespaces remain PostgreSQL's responsibility.
