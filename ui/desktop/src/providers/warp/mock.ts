// SPDX-License-Identifier: MIT

import type { ProviderStatus, WarpAction, WarpIdentity, WarpState } from "@/lib/ipc-types";

const emptyState = (): WarpState => ({
  main: null,
  outer: null,
  options: {
    endpoint: null,
    outer_endpoint: null,
    endpoint_family: "auto",
    tunnel_family: "both",
    mtu: null,
    keepalive: null,
    reserved: null,
  },
  scan: null,
});

const identity = (origin: WarpIdentity["origin"], outer: boolean): WarpIdentity => ({
  origin,
  server_id: outer ? "warp-outer" : "warp-main",
  endpoint: "engage.cloudflareclient.com:2408",
  account_type: origin === "registered" ? "free" : null,
  warp_plus: origin === "registered" ? false : null,
  premium_data: null,
  has_license: false,
});

/** Stand-in for the service's WARP source in the browser preview and in tests. */
export class MockWarp {
  private state = emptyState();
  private error: string | null = null;

  reset(): void {
    this.state = emptyState();
    this.error = null;
  }

  get(): ProviderStatus<WarpState> {
    return { busy: false, error: this.error, provider: "warp", state: structuredClone(this.state) };
  }

  run(action: WarpAction): void {
    this.error = null;
    const slot = "outer" in action && action.outer ? "outer" : "main";
    switch (action.type) {
      case "register":
        if (action.accept_terms) this.state[slot] = identity("registered", action.outer);
        else this.error = "accept Cloudflare's terms to register";
        break;
      case "import":
        this.state[slot] = identity("imported", action.outer);
        break;
      case "set_license":
        if (this.state.main) this.state.main = { ...this.state.main, has_license: true, warp_plus: true };
        break;
      case "set_options":
        this.state.options = action.options;
        break;
      case "scan":
        this.state.scan = { tested: 4, working: 1, endpoint: "162.159.192.1:2408", delay_ms: 80 };
        this.state.options.endpoint = "162.159.192.1:2408";
        break;
      case "remove":
        this.state[slot] = null;
        break;
      case "refresh":
        break;
    }
  }
}
