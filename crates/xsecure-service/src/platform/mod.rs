// SPDX-License-Identifier: GPL-2.0-or-later

//! OS-specific service primitives (Windows active; Unix stubs for Linux/macOS readiness).

pub mod host;
pub mod killswitch;
pub mod secrets;
pub mod transport;
