# Xenia

Harmonia reads the public `appliance.xenia.v1` guest register and updates enabled native process guests that already exist. Absent guests and clone entries are refused; own-service entries are skipped.

For entries with release candidates, the update walks the declared branch from newest commit to oldest. At each commit it checks the forge Release first, then the declared GitHub Releases in order. A Release tagged `latest` is eligible only when its target matches the commit being considered. A pinned SHA is checked directly. The routine records the selected source and URL.

Harmonia verifies the binary against the release flag and checksum before replacing the guest binary. It restarts the existing service on changed bytes or a stale running identity, then checks the runtime's health.
