// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "@/App";
import { mockBackend } from "@/lib/ipc-mock";

describe("server list", () => {
  it("marks only chained servers with their first hop", async () => {
    await mockBackend.setProfileVia("nl-ams-02", "de-fra-01");
    render(<App />);
    fireEvent.click(await screen.findByTestId("nav-servers"));
    await waitFor(() =>
      expect(screen.getByTestId("server-card-nl-ams-02")).toHaveTextContent("via Frankfurt #1 (VLESS Reality)")
    );
    expect(screen.getByTestId("server-card-de-fra-01")).not.toHaveTextContent("via ");
  });
});
