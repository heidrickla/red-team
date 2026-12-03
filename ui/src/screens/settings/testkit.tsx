// Test helpers for the admin screens: a shell context around a screen and a recording fetch.
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { vi } from "vitest";

import { setFallback, setSessionToken } from "@/api/client";
import { fixtures } from "@/api/fixtures";
import type { EngagementPayload } from "@/api/types";
import { ShellContext, type Notice } from "@/shell/context";

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export interface Call {
  method: string;
  path: string;
  body: unknown;
}

export interface Reply {
  status?: number;
  body: unknown;
}

/** Answers every request with `handler`'s reply (default `{}`), recording method, path and JSON body. */
export function stubFetch(handler: (call: Call) => Reply | undefined = () => undefined) {
  const calls: Call[] = [];
  setFallback(null);
  setSessionToken("");
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call: Call = {
        method: String(init.method),
        path,
        body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      };
      calls.push(call);
      const reply = handler(call) ?? { body: {} };
      return new Response(JSON.stringify(reply.body), {
        status: reply.status ?? 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return calls;
}

export function payloadWith(change: (payload: EngagementPayload) => void = () => undefined): EngagementPayload {
  const payload = clone(fixtures.engagement);
  change(payload);
  return payload;
}

export function renderScreen(element: ReactElement, payload: EngagementPayload = payloadWith()) {
  const notices: Notice[] = [];
  const refresh = vi.fn();
  const apply = vi.fn();
  const go = vi.fn();
  const view = render(
    <ShellContext.Provider
      value={{
        engagement: { data: payload, error: undefined, refresh, apply },
        go,
        notify: (notice) => notices.push(notice),
      }}
    >
      {element}
    </ShellContext.Provider>,
  );
  return { ...view, notices, refresh, apply, go };
}
