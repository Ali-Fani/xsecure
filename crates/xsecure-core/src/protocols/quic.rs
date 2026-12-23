// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static HYSTERIA2: Legacy = Legacy {
    name: "hysteria2",
    schemes: &["hysteria2", "hy2"],
};

pub(super) static HYSTERIA: Legacy = Legacy {
    name: "hysteria",
    schemes: &["hysteria"],
};

pub(super) static TUIC: Legacy = Legacy {
    name: "tuic",
    schemes: &["tuic"],
};
