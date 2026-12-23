// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static SHADOWSOCKS: Legacy = Legacy {
    name: "shadowsocks",
    schemes: &["ss"],
};
