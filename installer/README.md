# Harmonia timer and service status

Harmonia uses `harmonia.timer` to schedule convergence through `harmonia.service`. On an appliance, check the units with `systemctl status harmonia.timer harmonia.service`.

A report-only `harmonia update` reports whether the timer differs from the appliance's declared schedule. Applying an update can reconcile the timer file; it does not change whether the timer is enabled or running. See [Harmonia update cadence](../docs/harmonia-update-cadence.md) for schedule syntax, drift handling, and receipt details.
