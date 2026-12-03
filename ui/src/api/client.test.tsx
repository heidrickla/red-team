// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, freeze, getEngagement, initSessionToken, setSessionToken, TOKEN_HEADER } from "./client";
import { fixtures } from "./fixtures";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json; charset=utf-8" } });
}

describe("request", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    setSessionToken("");
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("surfaces a 400's message from the server and does not retry it", async () => {
    fetchMock.mockResolvedValue(json(fixtures.error400.status, fixtures.error400.body));
    const failure = await freeze().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(400);
    expect((failure as ApiError).message).toBe("Cross-origin mutations are not accepted.");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("never retries a 4xx on a GET either", async () => {
    fetchMock.mockResolvedValue(json(fixtures.error401.status, fixtures.error401.body));
    await expect(getEngagement()).rejects.toThrow("Session token required.");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("retries a GET after a 5xx and returns the later answer", async () => {
    vi.useFakeTimers();
    fetchMock
      .mockResolvedValueOnce(new Response("upstream", { status: 503, statusText: "Service Unavailable" }))
      .mockResolvedValueOnce(json(200, fixtures.engagement));
    const pending = getEngagement();
    await vi.advanceTimersByTimeAsync(1_000);
    await expect(pending).resolves.toMatchObject({ engagement: { name: fixtures.engagement.engagement.name } });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("sends the session token in its header with the cookie credentials", async () => {
    setSessionToken("launch-token");
    fetchMock.mockResolvedValue(json(200, fixtures.engagement));
    await getEngagement();
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)[TOKEN_HEADER]).toBe("launch-token");
    expect(init.credentials).toBe("same-origin");
  });
});

describe("initSessionToken", () => {
  it("takes the token from the launch URL and removes it from the address bar", async () => {
    window.history.replaceState(null, "", "/runs?token=abc123&x=1");
    initSessionToken(window);
    expect(window.location.search).toBe("?x=1");
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(json(200, fixtures.engagement));
    vi.stubGlobal("fetch", fetchMock);
    await getEngagement();
    expect(((fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>)[TOKEN_HEADER]).toBe("abc123");
    vi.unstubAllGlobals();
  });
});
