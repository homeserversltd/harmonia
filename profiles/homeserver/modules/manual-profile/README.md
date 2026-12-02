# Manual profile

This homeserver module keeps the birth-provided `/opt/docs/mkdocs.yml` pointed at `source/mkdocs.homeserver.yml` in the documentation checkout. It converges that one existing file as root, backing it up when replaced. It does not create a missing target or restart MkDocs.
