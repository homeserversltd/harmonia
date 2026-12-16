# Keyman runtime updates

Harmonia checks `sources.keyman` for a binary update. It verifies the release flag, asset, and checksum sidecar before promoting changed bytes or metadata to the existing `/vault/keyman/keyman` target. This module does not synchronize `/opt/keyman/source`.

An unchanged binary is not replaced, and a closed vault is skipped. The module leaves keys, PINs, accounts, and runtime support files untouched.
