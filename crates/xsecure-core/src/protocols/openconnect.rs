// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static OPENCONNECT: Legacy = Legacy {
    name: "openconnect",
    schemes: &["openconnect"],
};
