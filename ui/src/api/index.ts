export * from "./client";
export * from "./poll";
export type * from "./types";
export { FIELD_KINDS } from "./types";

import { initSessionToken, setFallback, setReady } from "./client";

/**
 * Reads the session token. In development the captured fixtures answer whenever no console server is
 * behind the page; a build with VITE_API_FIXTURES=1 has no server at all, so they answer every request.
 */
export function initApi(): void {
  initSessionToken();
  if (import.meta.env.DEV || import.meta.env.VITE_API_FIXTURES === "1") {
    const scenario = new URLSearchParams(window.location.search).get("scenario") ?? "";
    if (scenario === "admin") {
      // admin-scenario.ts answers that scenario at the fetch level.
      return;
    }
    const only = !import.meta.env.DEV;
    setReady(import("./mock").then(({ createMockServer }) => setFallback(createMockServer(scenario), only)));
  }
}
