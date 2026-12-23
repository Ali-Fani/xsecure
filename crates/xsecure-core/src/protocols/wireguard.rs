// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static WIREGUARD: Legacy = Legacy {
    name: "wireguard",
    schemes: &["wireguard", "wg"],
};

pub(super) static AMNEZIAWG: Legacy = Legacy {
    name: "amneziawg",
    schemes: &["awg", "vpn"],
};
