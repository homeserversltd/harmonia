# Transmission VPN units

Harmonia compares the existing `transmissionVPN.service` and `hold-port-forward@pia.service` unit definitions and offers changes for review. The systemd reload step is gated on a file change in that run, not on a proposal alone. The module does not enable, start, stop, or restart these services.

## Mount ordering

`transmissionVPN.service` is wanted by `vault.mount` and `mnt-nas.mount`: a systemd start of either mount requests the enabled service, while a mount made outside systemd does not. Both services order after those mounts, check that `/vault` and `/mnt/nas` are mount points, and want and order after `network-online.target`. The tripped marker under `/run` blocks a remount-triggered start until it is cleared by Start or a reboot.

## Readiness and lifecycle

`transmissionVPN.service` requires, binds to, and orders after `hold-port-forward@pia.service`. The hold reports readiness before Transmission starts; a failed or inactive hold stops Transmission. The hold does not restart itself. The singleton also uses `Type=notify`, with `NotifyAccess=all` and `TimeoutStartSec=180`; systemd runs the `ExecStartPost` settings command only after the daemon reports `READY=1`. File comparison does not verify that a running daemon issues that notification.

An explicit stop of Transmission propagates to the hold. A daemon-only restart leaves the hold and its forwarded port up. A daemon failure can trigger a restart after ten seconds; a dependency stop when the hold trips does not. Both units conflict with the legacy `transmissionPIA.service` and `transmission-daemon.service` and order after them so the conflicting services stop first. The separate legacy `transmission` module is not changed by these declarations.
