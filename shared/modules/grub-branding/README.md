# GRUB branding

Harmonia maintains the HomeServer GRUB theme. It validates the declared theme and background image, reconciles `GRUB_THEME` and `GRUB_GFXMODE=auto` in the existing GRUB defaults, and verifies the result. On the appliance root it regenerates GRUB configuration only after a change. If GRUB is absent, the module reports a skip without writing files.
