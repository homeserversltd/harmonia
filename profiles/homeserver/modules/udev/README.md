# Udev

Birth places `/etc/udev/rules.d/99-rapl-permissions.rules`; Harmonia keeps the recognized rule current and backs up any replacement, but never creates an absent file. The rule grants group `caduceus` read access to `/sys/class/powercap/%k/energy_uj` for CPU power monitoring without sudo.

The ladder reloads udev rules when the rule changes. If `/sys/class/powercap/intel-rapl:0/energy_uj` does not have group `caduceus`, it replays powercap `add` events, waits for udev to settle, and checks the group again.
