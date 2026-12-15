// Test helpers for the F8 screens: a stand-in Shell context and a recording fetch.
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { vi } from "vitest";

import { setSessionToken } from "@/api/client";
import type { EngagementPayload } from "@/api/types";
import { ShellContext, type ShellContextValue } from "@/shell/context";

export interface TabSetup {
  /** The page URL; a hash names a finding. */
  url?: string;
  /** The history entry's state ({ fromReport: true } when the report opened it). */
  state?: unknown;
  /** Session storage to start from (anything else the tab remembered is cleared), or "keep" to leave it as it is. */
  session?: Record<string, string> | "keep";
}

/** Renders a screen inside a stand-in Shell, by default in a clean tab at "/". */
export function renderScreen(ui: ReactElement, payload: EngagementPayload, { url = "/", state = null, session = {} }: TabSetup = {}) {
  if (session !== "keep") {
    window.sessionStorage.clear();
    for (const [key, value] of Object.entries(session)) {
      window.sessionStorage.setItem(key, value);
    }
  }
  window.history.replaceState(state, "", url);
  const apply = vi.fn();
  const refresh = vi.fn();
  const notify = vi.fn();
  const go = vi.fn();
  const value: ShellContextValue = { engagement: { data: payload, error: undefined, refresh, apply }, go, notify };
  const view = render(<ShellContext.Provider value={value}>{ui}</ShellContext.Provider>);
  return { apply, refresh, notify, go, view };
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
