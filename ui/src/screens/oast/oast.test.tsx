// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setFallback } from "@/api/client";
import { stubFetch } from "../settings/testkit";
import { OastScreen } from "./OastScreen";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setFallback(null);
});

const hit = { id: 1, token: "abc123abc123", ts: 1_700_000_000, method: "GET", host: "x", path: "/t/abc123abc123/beacon", peer: "198.51.100.4", user_agent: "curl/8" };

describe("OAST", () => {
  it("mints a token and then watches it", async () => {
    const calls = stubFetch((call) =>
      call.path === "/api/oast-mint"
        ? { body: { token: "abc123abc123", label: "ssrf", expires: 1_700_003_600, ttl_minutes: 60 } }
        : { body: { interactions: [hit], next_after_id: 1 } },
    );
    render(<OastScreen />);
    const mint = screen.getByRole("button", { name: "Mint token" }) as HTMLButtonElement;
    expect(mint.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "ssrf" } });
    fireEvent.click(mint);
    expect(await screen.findByText("/t/abc123abc123/beacon")).toBeTruthy();
    expect(calls[0].body).toEqual({ label: "ssrf", ttl_minutes: 60 });
    expect(calls[1].path).toBe("/api/oast-poll?token=abc123abc123&after=0");
    expect(screen.getByText("198.51.100.4")).toBeTruthy();
  });

  it("polls from where it left off", async () => {
    const calls = stubFetch((call) =>
      call.path === "/api/oast-mint"
        ? { body: { token: "abc123abc123", label: "ssrf", expires: 1_700_003_600, ttl_minutes: 60 } }
        : { body: { interactions: [hit], next_after_id: 1 } },
    );
    render(<OastScreen />);
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "ssrf" } });
    fireEvent.click(screen.getByRole("button", { name: "Mint token" }));
    await screen.findByText("/t/abc123abc123/beacon");
    fireEvent.click(screen.getByRole("button", { name: "Poll now" }));
    await waitFor(() => expect(calls.at(-1)?.path).toBe("/api/oast-poll?token=abc123abc123&after=1"));
  });

  it("shows a refusal to mint", async () => {
    stubFetch(() => ({ status: 400, body: { error: "A label is required." } }));
    render(<OastScreen />);
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Mint token" }));
    expect((await screen.findByRole("alert")).textContent).toContain("A label is required.");
  });

  it("names the listener command and starts with nothing watched", () => {
    stubFetch();
    render(<OastScreen />);
    expect(screen.getByText(/redteam-ai oast-serve/)).toBeTruthy();
    expect(screen.getByText("No token is being watched.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Poll now" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
