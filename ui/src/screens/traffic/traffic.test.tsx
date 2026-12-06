// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setFallback } from "@/api/client";
import type { TrafficExchange, TrafficRow } from "@/api/types";
import { stubFetch } from "../settings/testkit";
import { TrafficScreen } from "./TrafficScreen";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setFallback(null);
});

const row = (id: string, status = 200): TrafficRow => ({
  id,
  ts: 1_700_000_000,
  host: "lab.example",
  method: "GET",
  url: `https://lab.example/api/users/${id}`,
  url_template: "/api/users/{id}",
  status,
  content_type: "application/json",
  source: "repeater",
  request_truncated: false,
  response_truncated: false,
});

const detail = (id: string): TrafficExchange => ({
  ...row(id),
  request_head: "GET /api/users/1 HTTP/1.1\nHost: lab.example",
  request_body: "",
  response_head: "HTTP/1.1 200 OK",
  response_body: '{"id":1}',
});

describe("Traffic", () => {
  it("lists the recorded exchanges and opens one", async () => {
    const calls = stubFetch((call) =>
      call.path.startsWith("/api/traffic-exchange")
        ? { body: detail("a") }
        : { body: { exchanges: [row("a"), row("b", 403)], total: 2 } },
    );
    render(<TrafficScreen />);
    expect(await screen.findAllByText("https://lab.example/api/users/a")).not.toHaveLength(0);
    expect(screen.getByRole("status", { name: "" }).textContent).toContain("2 shown of 2 recorded");
    fireEvent.click(screen.getAllByRole("button", { name: "https://lab.example/api/users/a" })[0]);
    expect(await screen.findByLabelText("Exchange a")).toBeTruthy();
    expect(screen.getByText(/"id":1/)).toBeTruthy();
    expect(calls.some((call) => call.path === "/api/traffic-exchange?id=a")).toBe(true);
  });

  it("searches with the filters it was given", async () => {
    const calls = stubFetch(() => ({ body: { exchanges: [], total: 0 } }));
    render(<TrafficScreen />);
    await waitFor(() => expect(calls).toHaveLength(1));
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "lab.example" } });
    fireEvent.change(screen.getByLabelText("Body contains"), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1].path).toBe("/api/traffic?host=lab.example&body=secret");
  });

  it("shows the server's refusal when a search is rejected", async () => {
    stubFetch(() => ({ status: 400, body: { error: "Body search needs a term of at least three characters." } }));
    render(<TrafficScreen />);
    expect((await screen.findByRole("alert")).textContent).toContain("at least three characters");
  });

  it("sends a Repeater request and shows the recorded response", async () => {
    const calls = stubFetch((call) =>
      call.path === "/api/repeater-send"
        ? {
            body: {
              exchange_id: "x-1",
              status: 200,
              reason: "OK",
              elapsed_ms: 12.5,
              headers: [["Content-Type", "application/json"]],
              body: '{"ok":true}',
              truncated: false,
              content_type: "application/json",
            },
          }
        : { body: { exchanges: [], total: 0 } },
    );
    render(<TrafficScreen />);
    const send = screen.getByRole("button", { name: "Send request" }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "http://127.0.0.1:9/a/%2e%2e/b" } });
    fireEvent.change(screen.getByLabelText("Headers"), { target: { value: "X-Test: 1\n\nX-Two: 2" } });
    fireEvent.click(send);
    const response = await screen.findByLabelText("Repeater response");
    expect(response.textContent).toContain("x-1");
    const post = calls.find((call) => call.path === "/api/repeater-send");
    expect(post?.body).toEqual({
      method: "GET",
      url: "http://127.0.0.1:9/a/%2e%2e/b",
      headers: ["X-Test: 1", "X-Two: 2"],
      body: "",
      insecure: false,
    });
  });

  it("shows why a Repeater request was refused", async () => {
    stubFetch((call) =>
      call.path === "/api/repeater-send"
        ? { status: 400, body: { error: "198.51.100.9 is outside the authorized IPv4 scope." } }
        : { body: { exchanges: [], total: 0 } },
    );
    render(<TrafficScreen />);
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "http://198.51.100.9/" } });
    fireEvent.click(screen.getByRole("button", { name: "Send request" }));
    expect((await screen.findAllByRole("alert")).some((item) => item.textContent?.includes("outside the authorized"))).toBe(true);
  });

  it("compares two exchanges and shows the verdict", async () => {
    const calls = stubFetch((call) =>
      call.path === "/api/diff-identity"
        ? { body: { verdict: "candidate_bola", reason: "Different 200 body.", endpoint: "GET lab.example /api/users/1" } }
        : { body: { exchanges: [row("a"), row("b")], total: 2 } },
    );
    render(<TrafficScreen />);
    await screen.findAllByText("https://lab.example/api/users/a");
    const compare = screen.getByRole("button", { name: "Compare" }) as HTMLButtonElement;
    expect(compare.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Baseline exchange"), { target: { value: "a" } });
    fireEvent.change(screen.getByLabelText("Comparison exchange"), { target: { value: "b" } });
    fireEvent.click(compare);
    const verdict = await screen.findByLabelText("Identity diff verdict");
    expect(verdict.textContent).toContain("candidate_bola");
    expect(verdict.textContent).toContain("A person should confirm");
    expect(calls.find((call) => call.path === "/api/diff-identity")?.body).toEqual({ baseline: "a", comparison: "b" });
  });
});
