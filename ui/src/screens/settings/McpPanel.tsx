// Access for external agents over MCP: off by default, its own tokens, a scope on each.
import { useEffect, useId, useState } from "react";

import { changeMcp, getMcp } from "@/api/client";
import type { McpAuditEntry, McpState } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { controlClass, useSave } from "./hooks";
import { CheckRow, Field } from "./parts";

const EMPTY: McpState = { enabled: false, allowed_sources: [], tokens: [] };

export function McpPanel() {
  const id = useId();
  const [state, setState] = useState<McpState>(EMPTY);
  const [audit, setAudit] = useState<McpAuditEntry[]>([]);
  const [sources, setSources] = useState("");
  const [draft, setDraft] = useState({ name: "", scope: "read", days: "30" });
  const [fresh, setFresh] = useState<string | null>(null);
  const save = useSave();

  useEffect(() => {
    let live = true;
    void getMcp().then(
      (value) => {
        if (!live) return;
        setState(value.mcp);
        setAudit(value.audit);
        setSources(value.mcp.allowed_sources.join(", "));
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, []);

  const change = (body: Record<string, unknown>, message: string) =>
    save.run(async () => {
      const out = await changeMcp(body);
      setState(out.mcp);
      setFresh(out.token ?? null);
    }, message);

  return (
    <div>
      <p className="mb-3 text-[12px] text-muted-foreground">
        The /mcp endpoint lets an outside agent read this engagement and prepare work. It is off by default and has its own tokens, which are
        shown once and kept only as hashes. A control token can prepare a run, send one scoped request, compare exchanges, mint a callback
        token and freeze. It cannot approve a run, resume, stop, or change scope, controls or rules.
      </p>
      <CheckRow
        id={`${id}-on`}
        label="Serve /mcp"
        hint="While off, the endpoint answers as if it did not exist."
        checked={state.enabled}
        onChange={(value) => void change({ action: value ? "enable" : "disable" }, value ? "MCP on." : "MCP off.")}
      />
      <form
        aria-label="Allowed sources"
        className="mt-4 flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          void change({ action: "sources", sources: sources.split(",").map((item) => item.trim()).filter(Boolean) }, "Sources saved.");
        }}
      >
        <Field label="Allowed sources" htmlFor={`${id}-src`} hint="Addresses or ranges, comma separated. Empty allows any source that can reach the console.">
          <Input id={`${id}-src`} value={sources} onChange={(event) => setSources(event.target.value)} />
        </Field>
        <Button type="submit" size="sm" variant="secondary" disabled={save.saving}>
          Save sources
        </Button>
      </form>
      <ul aria-label="MCP tokens" className="my-4 flex flex-col gap-2">
        {state.tokens.map((token) => (
          <li key={token.id} className="flex flex-wrap items-center gap-3 rounded-button border border-border px-3 py-2">
            <span className="font-medium">{token.name}</span>
            <span className="font-mono text-[12px] text-muted-foreground">
              {token.scope}, {token.revoked ? "revoked" : token.expires_at ? `expires ${token.expires_at}` : "no expiry"}
            </span>
            <span className="min-w-0 flex-1 truncate text-[12px] text-subtle">last used {token.last_used || "never"}</span>
            {token.revoked ? null : (
              <Button type="button" size="sm" variant="ghost" disabled={save.saving} onClick={() => void change({ action: "revoke-token", id: token.id }, `Revoked ${token.name}.`)}>
                Revoke {token.name}
              </Button>
            )}
          </li>
        ))}
        {state.tokens.length === 0 ? <li className="text-subtle">No token has been created.</li> : null}
      </ul>
      <form
        aria-label="Create an MCP token"
        className="grid gap-4 md:grid-cols-3"
        onSubmit={(event) => {
          event.preventDefault();
          void change({ action: "create-token", name: draft.name.trim(), scope: draft.scope, days: Number(draft.days) || 30 }, "Token created.");
          setDraft({ name: "", scope: draft.scope, days: draft.days });
        }}
      >
        <Field label="Token name" htmlFor={`${id}-name`}>
          <Input id={`${id}-name`} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} />
        </Field>
        <Field label="Scope" htmlFor={`${id}-scope`}>
          <select id={`${id}-scope`} className={controlClass} value={draft.scope} onChange={(event) => setDraft({ ...draft, scope: event.target.value })}>
            <option value="read">Read</option>
            <option value="control">Control</option>
          </select>
        </Field>
        <Field label="Days valid" htmlFor={`${id}-days`} hint="1 to 365.">
          <Input id={`${id}-days`} inputMode="numeric" value={draft.days} onChange={(event) => setDraft({ ...draft, days: event.target.value })} />
        </Field>
        <div className="flex flex-wrap items-center gap-3 md:col-span-3">
          <Button type="submit" size="sm" disabled={save.saving || !draft.name.trim()}>
            Create token
          </Button>
          {save.error ? (
            <p role="alert" className="text-[12px] text-serious">
              {save.error}
            </p>
          ) : save.saved ? (
            <p role="status" className="text-[12px] text-ok">
              {save.saved}
            </p>
          ) : null}
        </div>
      </form>
      {fresh ? (
        <p role="status" aria-label="New token" className="mt-3 break-all rounded-button border border-border px-3 py-2 font-mono text-[12px]">
          {fresh}
          <span className="mt-1 block font-sans text-subtle">Copy it now. It is not shown again.</span>
        </p>
      ) : null}
      {audit.length > 0 ? (
        <ul aria-label="Recent MCP calls" className="mt-4 flex flex-col gap-1 text-[12px] text-muted-foreground">
          {audit.map((entry, index) => (
            <li key={`${entry.at}-${index}`}>
              {entry.at} {entry.token} {entry.tool} {entry.ok ? "ok" : "refused"} from {entry.remote}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
