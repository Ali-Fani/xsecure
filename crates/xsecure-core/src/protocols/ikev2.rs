// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static IKEV2: Legacy = Legacy {
    name: "ikev2",
    schemes: &["ikev2"],
};
