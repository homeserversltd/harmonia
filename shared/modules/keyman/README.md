# Keyman runtime updates

Harmonia synchronizes the declared Keyman source for compatibility readers and checks `sources.keyman` for a binary update. It verifies the release flag, asset, and checksum sidecar before promoting changed bytes or metadata to the existing `/vault/keyman/keyman` target.

An unchanged binary is not replaced, and a closed vault is skipped. The module leaves keys, PINs, accounts, and runtime support files untouched.
