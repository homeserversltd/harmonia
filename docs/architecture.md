# Harmonia architecture

Harmonia executes bounded operations through **ask → compare → do → attest**. The ritual is typed, profile-scoped, and quiet when current.

## Layering

Profiles declare ordered intents and appliance-wide adapter values. Intents supply concrete arguments and summon reusable bands or bounded tools. Bands sequence work, tools compose bounded capabilities, and atoms own observation, mutation, and attestation. The tool contract registry is `src/tools/index.json`.

The `ask` atom family observes; the closed `do` family carries authorized mutations; `attest` records results. Atom envelopes carry the comparison, action, verification, and stamp lifecycle.

## Engine breath and bands

The outer engine breath has four stages: renew the engine and re-execute on change; stage the active profile and its rollback shadow; walk enabled intents in profile order; and report the settled run. Scoped migrations run as a bounded gate during profile staging.

`src/bands/index.json` declares ten reusable bands: managed-files, service-runtime, package-set, aur-ratchet, dot-files, config-propose, systemd-units, hermes-maintenance, renew-self, and migrations. The `stage-profile` and `report-home` directories implement outer breath stages; `walk-intents` is an outer stage rather than a band directory. The index records the declaration, not a claim that every band runs on every press.

## Checkable sources

- `src/atoms/index.json` names the atom floor and keys.
- `src/atoms/do/index.json` describes the transactional operation family.
- `src/bands/index.json` names the engine breath and declared band archetypes.
- `src/tools/index.json` names the tool registry and composition entries.
