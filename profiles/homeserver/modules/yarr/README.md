# Yarr

Harmonia selects a release from the configured Yarr sources, verifies the ZIP checksum, and extracts only the `yarr` executable. It leaves identical bytes alone. On a binary change it replaces the executable atomically, restarts `yarr.service`, and checks the running process image.

The ladder compares the service unit and Nginx site with the declared files, backs up replacements, validates the unit when the module changes, and runs a systemd reload step. The feed database at `/var/lib/yarr/yarr.db`, logs, and other application data remain untouched.
