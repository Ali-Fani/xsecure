// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static TOR: Legacy = Legacy {
    name: "tor",
    schemes: &["tor"],
};
