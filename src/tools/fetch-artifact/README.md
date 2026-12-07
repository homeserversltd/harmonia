# fetch-artifact

Fetches a verified artifact from the configured registry or, when `release_repo` is present, from the component's Forgejo Releases. Native release selection uses the newest published Release, ordered by `created_at` and then release `id`, with the requested asset, checksum sidecar, and `release.flag`. A source head without a Release uses the newest eligible Release.

For a Caduceus Release, verification uses the full set of profile asset and checksum-sidecar pairs, not just the binary named by the module. The selected asset supplies the candidate binary; `release.flag.sha256` must match the aggregate digest of the full set.

If no eligible Release can be retrieved in artifact mode, the existing binary stays in place. Artifact mode does not fall back to another registry or a source build. Developer mode builds the resolved `main` head instead of selecting a Release.
