// SPDX-License-Identifier: GPL-2.0-or-later

// The Windows service host (LocalSystem, named-pipe IPC server) comes later.

fn main() {
    println!("xsecure-service {}", env!("CARGO_PKG_VERSION"));
}
