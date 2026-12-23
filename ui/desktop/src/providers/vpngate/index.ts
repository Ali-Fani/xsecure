// SPDX-License-Identifier: MIT

import { Globe } from "lucide-react";
import type { ProviderUi } from "../types";
import { VpnGateTab } from "./VpnGateTab";

const vpngate: ProviderUi = {
  id: "vpngate",
  addDescKey: "vpngate_add_desc",
  settingsTab: {
    id: "vpngate",
    group: "protocols",
    labelKey: "vpngate_title",
    icon: Globe,
    component: VpnGateTab,
  },
};

export default vpngate;
