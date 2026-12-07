# Udev

Harmonia maintains `/etc/udev/rules.d/99-rapl-permissions.rules` and backs up any replacement. The rule grants group `caduceus` read access to the kernel's RAPL energy counters for CPU power monitoring. That limits access to the Caduceus service and the appliance owner via group membership.

The ladder reloads udev rules when the rule changes. If `/sys/class/powercap/intel-rapl:0/energy_uj` still has the wrong group, it replays powercap `add` events, waits for udev to settle, and checks the group again. An absent rule or a failed access check is reported; this module does not create the rule on an appliance where it is missing.
