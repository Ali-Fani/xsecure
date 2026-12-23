// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static VLESS: Legacy = Legacy {
    name: "vless",
    schemes: &["vless"],
};

pub(super) static VMESS: Legacy = Legacy {
    name: "vmess",
    schemes: &["vmess"],
};

pub(super) static TROJAN: Legacy = Legacy {
    name: "trojan",
    schemes: &["trojan"],
};
