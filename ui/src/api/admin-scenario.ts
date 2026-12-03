// Serves the admin mock scenario when the page asks for `?scenario=admin` in development or in a
// VITE_API_FIXTURES=1 build, by answering /api requests at the fetch level, so it does not depend on
// when the client's own fallback gets installed. The shipped build drops all of this.
import { ApiError } from "./client";

if (
  (import.meta.env.DEV || import.meta.env.VITE_API_FIXTURES === "1") &&
  new URLSearchParams(window.location.search).get("scenario") === "admin"
) {
  const real = window.fetch.bind(window);
  const handler = import("./admin-mock").then(({ createAdminMock }) => createAdminMock());
  const answer = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.pathname + input.search : input.url;
    if (!url.startsWith("/api/")) {
      return real(input, init);
    }
    const handle = await handler;
    try {
      const body = typeof init?.body === "string" && init.body ? (JSON.parse(init.body) as unknown) : undefined;
      return answer(200, await handle(String(init?.method ?? "GET"), url, body));
    } catch (failure) {
      return failure instanceof ApiError ? answer(failure.status, { error: failure.message }) : answer(500, { error: String(failure) });
    }
  };
}
