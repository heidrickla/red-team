// Test helpers for the F8 screens: a stand-in Shell context and a recording fetch.
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { vi } from "vitest";

import { setSessionToken } from "@/api/client";
import type { EngagementPayload } from "@/api/types";
import { ShellContext, type ShellContextValue } from "@/shell/context";

export function renderScreen(ui: ReactElement, payload: EngagementPayload) {
  const apply = vi.fn();
  const refresh = vi.fn();
  const notify = vi.fn();
  const go = vi.fn();
  const value: ShellContextValue = { engagement: { data: payload, error: undefined, refresh, apply }, go, notify };
  render(<ShellContext.Provider value={value}>{ui}</ShellContext.Provider>);
  return { apply, refresh, notify, go };
}

export interface Call {
  path: string;
  body: Record<string, unknown>;
}

type Answer = unknown | ((body: Record<string, unknown>) => unknown);

/** Replaces fetch: each POST is recorded and answered from `routes` (JSON), or 404 when the path is unknown. */
export function mockFetch(routes: Record<string, Answer>): Call[] {
  setSessionToken("");
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      calls.push({ path, body });
      if (!(path in routes)) {
        return new Response("Not found", { status: 404, statusText: "Not Found" });
      }
      const answer = routes[path];
      const value = typeof answer === "function" ? (answer as (b: Record<string, unknown>) => unknown)(body) : answer;
      return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
  return calls;
}
