# Manual profile

This module keeps the existing `/opt/docs/mkdocs.yml` pointed at `source/mkdocs.homesi.yml` for the HomeSI manual. Harmonia compares and updates that file as root, with a backup if replaced. The module does not create a missing target or restart MkDocs.
