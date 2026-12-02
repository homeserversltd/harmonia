# MkDocs

This shared module configures the MkDocs unit on an already-born appliance. The shared `documentation` module owns the documentation bytes in `/opt/docs/docs`. Each profile's `manual-profile` module keeps `/opt/docs/mkdocs.yml` pointed at that profile's configuration in the documentation checkout. MkDocs serves the manual at loopback `127.0.0.1:8005`; only the HomeServer nginx concern publishes it to the LAN.

Harmonia does not install Python or other packages, create or install a virtual environment, install MkDocs, or acquire documentation source. Birth supplies these prerequisites.

The ladder:

- converges `files_root`'s `mkdocs.service`, backing up a replaced file;
- validates the systemd unit with `systemd-analyze verify` when the module has moved;
- reloads systemd after file convergence.

Generated site output under `/opt/docs/site`, the virtual environment under `/opt/docs/venv`, logs under `/var/log/mkdocs`, and runtime systemd state are instance artifacts, not carried by this module. The separate nginx concern owns the LAN reverse proxy and certificate paths; only its HomeServer configuration publishes the hub to the LAN.
