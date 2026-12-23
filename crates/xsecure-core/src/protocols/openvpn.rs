// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static OPENVPN: Legacy = Legacy {
    name: "openvpn",
    schemes: &["openvpn"],
};
