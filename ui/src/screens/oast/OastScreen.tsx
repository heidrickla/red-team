import { useEffect, useId, useState } from "react";

import { mintOastToken, pollOast } from "@/api/client";
import type { OastInteraction, OastToken } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { Card, CheckRow, Field, Page } from "../settings/parts";
import { messageOf, useSave } from "../settings/hooks";
import { formatStamp } from "../traffic/verdict";

const AUTO_POLL_MS = 5000;

export function OastScreen() {
  const id = useId();
  const [label, setLabel] = useState("");
  const [ttl, setTtl] = useState("60");
  const [tokens, setTokens] = useState<OastToken[]>([]);
  const [active, setActive] = useState("");
  const [hits, setHits] = useState<OastInteraction[]>([]);
  const [cursor, setCursor] = useState(0);
  const [auto, setAuto] = useState(false);
  const [pollError, setPollError] = useState<string | null>(null);
  const mint = useSave();

  const poll = async (token: string, after: number) => {
    try {
      const result = await pollOast(token, after);
      if (result.interactions.length) {
        setHits((current) => [...current, ...result.interactions]);
      }
      setCursor(result.next_after_id);
      setPollError(null);
    } catch (failure) {
      setPollError(messageOf(failure));
    }
  };

  const choose = (token: string) => {
    setActive(token);
    setHits([]);
    setCursor(0);
    setPollError(null);
    if (token) {
      void poll(token, 0);
    }
  };

  useEffect(() => {
    if (!auto || !active) {
      return undefined;
    }
    const timer = window.setInterval(() => void poll(active, cursor), AUTO_POLL_MS);
    return () => window.clearInterval(timer);
  }, [auto, active, cursor]);

  const submit = () =>
    mint.run(async () => {
      const minted = await mintOastToken(label.trim(), Number(ttl) || 60);
      setTokens((current) => [minted, ...current]);
      setLabel("");
      choose(minted.token);
    }, "Token minted.");

  return (
    <Page title="OAST" subtitle="Out-of-band callbacks. Plant a token's URL in a payload; a hit proves the target made an outbound request.">
      <Card
        title="Listener"
        hint="The callback listener is a separate process that binds loopback only. Run it, and expose it through a tunnel you control."
      >
        <pre className="rounded-button border border-border bg-page p-2 font-mono text-[12px] whitespace-pre-wrap">
          redteam-ai oast-serve &lt;workspace&gt; --public-url https://your-tunnel.example
        </pre>
        <p className="mt-2 text-[12px] text-subtle">
          A callback URL is the public URL, then <span className="font-mono">/t/&lt;token&gt;</span>. Unknown or expired tokens are ignored.
        </p>
      </Card>
      <Card title="Tokens">
        <form
          aria-label="Mint a token"
          className="flex flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <Field label="Label" htmlFor={`${id}-label`} hint="What you are testing, such as blind-ssrf-upload.">
            <Input id={`${id}-label`} className="w-64" value={label} onChange={(event) => setLabel(event.target.value)} />
          </Field>
          <Field label="Lifetime (minutes)" htmlFor={`${id}-ttl`} hint="1 to 1440.">
            <Input id={`${id}-ttl`} inputMode="numeric" className="w-28" value={ttl} onChange={(event) => setTtl(event.target.value)} />
          </Field>
          <Button type="submit" size="sm" disabled={mint.saving || !label.trim()}>
            Mint token
          </Button>
          {mint.error ? (
            <p role="alert" className="text-[12px] text-serious">
              {mint.error}
            </p>
          ) : null}
        </form>
        <Table aria-label="Tokens" className="mt-4">
          <TableHeader>
            <TableRow>
              <TableHead>Label</TableHead>
              <TableHead>Token</TableHead>
              <TableHead className="w-44">Expires</TableHead>
              <TableHead className="w-24" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {tokens.map((item) => (
              <TableRow key={item.token} aria-selected={item.token === active}>
                <TableCell>{item.label}</TableCell>
                <TableCell className="font-mono text-[12px]">{item.token}</TableCell>
                <TableCell className="tabular-nums text-muted-foreground">{formatStamp(item.expires)}</TableCell>
                <TableCell>
                  <Button type="button" size="sm" variant="secondary" onClick={() => choose(item.token)}>
                    Watch
                  </Button>
                </TableCell>
              </TableRow>
            ))}
            {tokens.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-6 text-center text-subtle">
                  No token minted in this session.
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
      </Card>
      <Card title="Callbacks" hint={active ? `Token ${active}` : "Watch a token to see its callbacks."}>
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <Button type="button" size="sm" variant="secondary" disabled={!active} onClick={() => void poll(active, cursor)}>
            Poll now
          </Button>
          <CheckRow id={`${id}-auto`} label="Poll every 5 seconds" checked={auto} onChange={setAuto} />
          {pollError ? (
            <p role="alert" className="text-[12px] text-serious">
              {pollError}
            </p>
          ) : null}
        </div>
        <Table aria-label="Callbacks">
          <TableHeader>
            <TableRow>
              <TableHead className="w-44">Time</TableHead>
              <TableHead className="w-20">Method</TableHead>
              <TableHead>Path</TableHead>
              <TableHead className="w-36">From</TableHead>
              <TableHead>User agent</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {hits.map((hit) => (
              <TableRow key={hit.id}>
                <TableCell className="whitespace-nowrap tabular-nums text-muted-foreground">{formatStamp(hit.ts)}</TableCell>
                <TableCell className="font-mono text-[12px]">{hit.method}</TableCell>
                <TableCell className="max-w-0 truncate font-mono text-[12px]" title={hit.path}>
                  {hit.path}
                </TableCell>
                <TableCell>{hit.peer}</TableCell>
                <TableCell className="max-w-0 truncate text-muted-foreground" title={hit.user_agent}>
                  {hit.user_agent || "none"}
                </TableCell>
              </TableRow>
            ))}
            {hits.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-6 text-center text-subtle">
                  {active ? "No callback yet." : "No token is being watched."}
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
      </Card>
    </Page>
  );
}
