# Synapse

Harmonia maintains the Synapse server and log configuration, the `matrix-synapse.service` drop-in, and the Nginx site for `matrix.home.arpa`. The ladder declares mode `0640` for `homeserver.yaml` and `log.yaml`. It requests the Synapse runtime convergence action only after a change in that run and has a separate systemd reload step.

Synapse listens on `127.0.0.1:8008` with federation disabled. Element is a separate client module that follows Synapse. Runtime credentials, signing keys, media, and logs are outside this module's write set.
