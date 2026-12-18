// SPDX-License-Identifier: MIT

fn main() {
    // Re-run build script when the optional build-time Sentry DSN changes.
    println!("cargo:rerun-if-env-changed=XSECURE_SENTRY_DSN");
    tauri_build::build();
}
