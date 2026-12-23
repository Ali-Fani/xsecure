// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static ANYTLS: Legacy = Legacy {
    name: "anytls",
    schemes: &["anytls"],
};

pub(super) static SHADOWTLS: Legacy = Legacy {
    name: "shadowtls",
    schemes: &["shadowtls"],
};
