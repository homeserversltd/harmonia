# HomeConsole desktop upkeep

HomeConsole selects its package backend from `/etc/os-release`. The profile keeps package updates separate from desktop configuration. Platform fragments are used only by steps that declare them; Ubuntu-specific fragments take precedence over same-name Debian fallbacks.

## Ubuntu configuration

| Module | What Harmonia maintains |
|---|---|
| `homeconsole-netplan` | Offers a wired Netplan YAML change under `/etc/netplan`: `NetworkManager` is the renderer and wired `e*` interfaces use DHCP. The module is excluded outside Ubuntu. |
| `homeconsole-sddm-autologin` | Offers changes to `/etc/sddm.conf.d/10-homeconsole-autologin.conf` for the existing `owner` login (`User=owner`, `Relogin=true`). It does not select a session. |
| `homeconsole-sway-session` | Maintains the owner session entry at `/usr/share/wayland-sessions/homeconsole-sway.desktop`. The entry runs `/usr/bin/sway -c /etc/sway/config`. |

The Netplan and SDDM entries are separate owner-reviewable proposals; the Sway session entry is a software file. The modules back up existing files when replacing them.

## Owner desktop and streaming

The shared `sunshine` module manages owner streaming preferences, and `retroarch-input` manages controller profiles for the DualSense and Sunshine virtual controller. On Arch, HomeConsole also selects its owner Sway and WayVNC configuration fragments. The managed targets are declared by each module; Harmonia presents changes to owner configuration for review.
