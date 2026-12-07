# Udev

Harmonia compares `/etc/udev/rules.d/99-rapl-permissions.rules` with the module's declared rule and backs up any replaced file. The rule grants `www-data` group read access to `/sys/class/powercap/%k/energy_uj` for CPU power monitoring. The power-monitoring application itself is outside this module.
