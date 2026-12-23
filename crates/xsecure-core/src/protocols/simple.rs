// SPDX-License-Identifier: GPL-2.0-or-later

use super::Legacy;

pub(super) static SSH: Legacy = Legacy {
    name: "ssh",
    schemes: &["ssh"],
};

pub(super) static NAIVE: Legacy = Legacy {
    name: "naive",
    schemes: &["naive+https", "naive+quic"],
};

pub(super) static SOCKS: Legacy = Legacy {
    name: "socks",
    schemes: &["socks", "socks5"],
};

pub(super) static HTTP: Legacy = Legacy {
    name: "http",
    schemes: &["http", "https"],
};
