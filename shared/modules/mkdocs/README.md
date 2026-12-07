# MkDocs

Harmonia maintains `mkdocs.service`, backing up a replaced unit, validating it with `systemd-analyze verify` when the module changes, and running the systemd reload step. The `documentation` module maintains the manual content under `/opt/docs/docs`; each profile's `manual-profile` module selects the appropriate configuration in `/opt/docs/mkdocs.yml`.

MkDocs serves the manual on `127.0.0.1:8005`. The HomeServer Nginx configuration provides LAN access. Generated site files, the Python environment, logs, and certificates are outside this module's write set.
