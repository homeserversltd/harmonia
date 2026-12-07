# Rust build toolchain

Harmonia maintains the HomeConsole wrapper scripts `/usr/local/bin/rustc` and `/usr/local/bin/cargo`. They call the distribution's `/usr/bin` tools and set `RUSTUP_HOME=/opt/rustup` and `CARGO_HOME=/opt/cargo`.

The module declares `rust` on Arch and `rustc` and `cargo` on Debian and Ubuntu. Its update step compares the wrapper files. The separate `system-packages` module handles upgrades to existing distribution packages.
