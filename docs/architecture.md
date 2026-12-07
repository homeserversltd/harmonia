# Harmonia architecture

Harmonia executes one bounded ritual: **ask → compare → do → attest**. The ritual is typed, profile-scoped, and quiet when current.

## One-way layering

Atoms host primitive operations and engines: comparison, command capture, AUR, Git artifact, systemd, package, declaration, and `declarations.json` handling. Tools hold composition: the managed-files dispatcher, ordered routines, virtual-environment work, household-time work, artifact-lock compatibility work, and re-export seats. Bands call tools, and tools call atoms.

The direct-atom exception is intentional and narrow: `renew-self` uses the `replace_process` atom path. Other bands do not call atoms directly. The `do` surface contains twenty true-named transactional atoms in one folder per atom. Mutating atoms require diff-minted `Authorization` and the exact `--apply-or-timer` invocation key.

## Bands

The eleven stages run in this order: engine renewal, migrations, profile
staging, source routines, comparison, package and module work, binary updates,
managed-file updates, service actions, configuration proposals, and reporting.
Rolling-update source acquisition runs in a prelude and does not change this
order.

## Checkable sources

- `src/atoms/index.json` names the atom floor and keys.
- `src/atoms/do/index.json` names the keyed transactional operation family.
- `src/bands/index.json` names the eleven bands and their charter order.
- `src/tools/index.json` names the tool registry and composition entries.

## Demo door

The single demo door is `harmonia demo [<name>|list]`; its only live entry is `quiescence`.
