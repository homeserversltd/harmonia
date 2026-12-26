# Engine Artifact Ratchet

Source declarations come from the appliance configuration; artifact and source
acquisition use those declarations and the configured forge. Artifact mode selects
the newest eligible engine Release from the configured repository, while
developer mode builds the remote `main` head.

## Compiled engine defaults

The engine uses compiled local defaults rather than an engine configuration
file. Harmonia updates the engine binary at `/usr/local/bin/harmonia`. It uses
`/var/lib/harmonia/engine-source` for builds in developer mode and for matching
profile content in artifact mode. It stages artifacts below that source root and
derives the profile index from the owned module root. Unit enablement is tracked
by systemd, not by a separate `enabled` setting.

Artifact mode selects the newest published engine Release in the configured
repository that carries the engine assets and `release.flag`, ordered by
`created_at` and then release `id`. It validates and stages that artifact without
compiling. When HEAD has no Release, it uses the newest eligible Release that
exists. If no eligible Release can be retrieved, preflight records a named
failure and preserves the existing engine; it never builds from source.

Developer mode bypasses Release selection even when a Release exists. It resolves
the remote `main` head, acquires the source pinned to that SHA, and builds it.

## Matching the engine and profile source

Harmonia verifies the profile source against a full commit SHA before promoting
an engine update. Artifact mode uses the selected Release's exact source commit,
not the latest `main`. Developer mode may request `main`, but verifies the
resolved commit. A failed acquisition or a mismatch leaves the preceding engine
and profile unchanged. An already-current binary still requires the source
check before an applied update; report-only records the result without changing
the source tree.

The `engine-preflight/content-seat.json` receipt records the expected commit,
the requested Git ref, and the observed commit. Its `attempts` record each
candidate's result, including Git errors. `engine-preflight/run.json` repeats
the selected commit as `source_head` and reports whether the source matched.

### When no eligible Release is available

Harmonia keeps the existing engine and records the failure. If the current
applied update verifies that all configured Release candidates were exhausted
and the engine source tree is absent, module updates may continue from the
existing `/etc/harmonia/profiles/<profile>` tree and its shared modules. The
receipt reports `source_kind=standing-profile` and the `source_profile_path`,
not a Git commit for that tree. This does not resolve the engine update failure
or trigger a source build. The exception does not apply in report-only mode or
to unrelated failures.

## Source authority

`/etc/appliance/config.json` is the source authority. Its `sources`
declaration supplies candidate URLs and refs for each source, and the forge
provides the release/source acquisition surface. The build requires an explicit
`HARMONIA_COMPONENT` and has no default. Set `HARMONIA_COMPONENT=harmonia` when
building this repository. The build embeds the chosen component identity in the
binary, and renew-self resolves the matching source entry.

If the compiled component has no matching source entry, acquisition, build,
and promotion are refused and the existing engine remains untouched. The
same preservation rule applies when the selected source declaration is
malformed or unusable.

For Git source candidates, `credential_selector` is validated and forwarded to
acquisition. The supported `owner-forge-ssh` selector is restricted to the estate
forge; SSH acquisition also requires a bound key. Credential material is not
written to receipts or observed state.

## Artifact trust

Artifact mode trusts a release only after the repository's published Release is
selected and its engine asset, checksum sidecar, and `release.flag` are verified.
Release order is publish time (`created_at`), then release `id`; neither the tag
string nor version ordering substitutes for publish order. A missing or
unretrievable eligible Release is recorded as a refusal, and the existing
engine remains untouched. Source compilation is not a fallback.

## Observed appliance state

`ruyi.json` is engine-maintained observed appliance state. Projection owns its
readback and writes; it is not a declaration, source authority, credential
authority, or replacement for `/etc/appliance/config.json`. Observed state can
describe what was seen on the appliance, but it cannot select a source or
authorize an engine change.

See [Harmonia update cadence](harmonia-update-cadence.md) for the schedule and
timer readback.
