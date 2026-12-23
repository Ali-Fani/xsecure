// SPDX-License-Identifier: MIT

import { Cloud } from "lucide-react";
import type { ProviderUi } from "../types";
import { WarpTab } from "./WarpTab";

const warp: ProviderUi = {
  id: "warp",
  settingsTab: { id: "warp", group: "protocols", labelKey: "warp_tab", icon: Cloud, component: WarpTab },
};

export default warp;
