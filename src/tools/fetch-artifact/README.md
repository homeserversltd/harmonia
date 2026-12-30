# fetch-artifact

Fetches a verified artifact from the configured registry or, when `release_repo` is present, from the component's Forgejo Releases. Native release selection uses the newest published Release, ordered by `created_at` and then release `id`, with the requested asset, checksum sidecar, and `release.flag`. A source head without a Release uses the newest eligible Release.

For a Caduceus Release, Harmonia validates all five profile checksum sidecars in publisher order and compares their aggregate digest with `release.flag.sha256`. It downloads only the binary named by the module and checks its file digest against that profile's sidecar.

If no eligible Release can be retrieved in artifact mode, the existing binary stays in place. Artifact mode does not fall back to another registry or a source build. Developer mode builds the resolved `main` head instead of selecting a Release.
