# Shared owner desktop streaming

HomeConsole selects this module to maintain the owner's Sunshine preferences, including `gamepad = ds5`, and compare the device-access rule. The profile selects no owner-unit or service action, so those steps leave any local Sunshine service alone.

HomeSI uses its separate `sunshine-homesi` module. That module maintains the owner's wlroots capture settings, keeps UPnP disabled, and maintains the owner unit template and session wiring without starting or enabling Sunshine. The Web UI is scoped to LAN origins; router forwarding is outside the module's scope.
