# Udev

Birth places these HomeServer rules in `/etc/udev/rules.d/`. Harmonia keeps recognized rules current and backs up replacements, but never creates an absent file.

- `99-rapl-permissions.rules` grants group `caduceus` read access to `/sys/class/powercap/%k/energy_uj` for CPU power monitoring without sudo.
- `99-homeserver-usb-storage-no-autosuspend.rules` handles `add` and `change` events. It matches USB mass-storage and UAS interfaces (class `08`) and sets `power/control` to `on` on the parent USB device. It also sets `power/control` to `on` on block devices backed by those interfaces, where the attribute exists.

When the module changes, the ladder reloads udev rules, replays `change` events for USB interfaces of class `08`, and waits for udev to settle. Independently, if `/sys/class/powercap/intel-rapl:0/energy_uj` does not have group `caduceus`, the ladder replays powercap `add` events and waits for udev to settle.
