import { useEffect, useId, useMemo, useState } from "react";

import { diffIdentity, getExchange, getTraffic, sendRepeater } from "@/api/client";
import type { IdentityDiff, RepeaterResult, TrafficExchange, TrafficRow } from "@/api/types";
import { cn } from "@/lib/utils";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { Card, CheckRow, Field, Page } from "../settings/parts";
import { controlClass, messageOf, textareaClass, useSave } from "../settings/hooks";
import { VERDICT_NOTE, formatStamp } from "./verdict";

const NO_FILTER = { host: "", contains: "", body: "" };

function ExchangeDetail({ exchange }: { exchange: TrafficExchange }) {
  return (
    <div className="grid gap-3 md:grid-cols-2" aria-label={`Exchange ${exchange.id}`}>
      <div>
        <h3 className="mb-1 text-[12px] font-medium">Request</h3>
        <pre className="max-h-64 overflow-auto rounded-button border border-border bg-page p-2 font-mono text-[12px] whitespace-pre-wrap">
          {exchange.request_head}
          {exchange.request_body ? `\n\n${exchange.request_body}` : ""}
        </pre>
      </div>
      <div>
        <h3 className="mb-1 text-[12px] font-medium">Response</h3>
        <pre className="max-h-64 overflow-auto rounded-button border border-border bg-page p-2 font-mono text-[12px] whitespace-pre-wrap">
          {exchange.response_head}
          {exchange.response_body ? `\n\n${exchange.response_body}` : ""}
        </pre>
        {exchange.response_truncated ? (
          <p className="mt-1 text-[12px] text-subtle">The stored response body was cut at the size limit.</p>
        ) : null}
      </div>
    </div>
  );
}

function RepeaterCard({ onSent }: { onSent: () => void }) {
  const id = useId();
  const [form, setForm] = useState({ method: "GET", url: "", headers: "", body: "", insecure: false });
  const [result, setResult] = useState<RepeaterResult | null>(null);
  const save = useSave();
  const set = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));

  const submit = () =>
    save.run(async () => {
      setResult(await sendRepeater(form));
      onSent();
    }, "Request sent and recorded.");

  return (
    <Card
      title="Repeater"
      hint="Sends one request exactly as typed, to a target inside the authorized scope. The admin starts it and it is recorded above."
    >
      <form
        aria-label="Repeater"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
        className="grid gap-3"
      >
        <div className="grid gap-3 md:grid-cols-[8rem_1fr]">
          <Field label="Method" htmlFor={`${id}-method`}>
            <Input id={`${id}-method`} value={form.method} onChange={(event) => set({ method: event.target.value })} />
          </Field>
          <Field label="URL" htmlFor={`${id}-url`} hint="An absolute http or https URL; the path and query are sent unchanged.">
            <Input id={`${id}-url`} value={form.url} onChange={(event) => set({ url: event.target.value })} />
          </Field>
        </div>
        <Field label="Headers" htmlFor={`${id}-headers`} hint="One 'Name: value' per line.">
          <textarea id={`${id}-headers`} className={textareaClass} value={form.headers} onChange={(event) => set({ headers: event.target.value })} />
        </Field>
        <Field label="Body" htmlFor={`${id}-body`}>
          <textarea id={`${id}-body`} className={textareaClass} value={form.body} onChange={(event) => set({ body: event.target.value })} />
        </Field>
        <CheckRow
          id={`${id}-insecure`}
          label="Skip TLS verification"
          hint="For a lab host with a self-signed certificate."
          checked={form.insecure}
          onChange={(value) => set({ insecure: value })}
        />
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" size="sm" disabled={save.saving || !form.url.trim()}>
            {save.saving ? "Sending" : "Send request"}
          </Button>
          {save.error ? (
            <p role="alert" className="text-[12px] text-serious">
              {save.error}
            </p>
          ) : null}
        </div>
      </form>
      {result ? (
        <div className="mt-4" aria-label="Repeater response">
          <p role="status" className="mb-2 text-[13px]">
            <b>{result.status}</b> {result.reason} in {result.elapsed_ms} ms, recorded as <span className="font-mono">{result.exchange_id}</span>
          </p>
          <pre className="max-h-64 overflow-auto rounded-button border border-border bg-page p-2 font-mono text-[12px] whitespace-pre-wrap">
            {result.headers.map(([name, value]) => `${name}: ${value}`).join("\n")}
            {result.body ? `\n\n${result.body}` : ""}
          </pre>
          {result.truncated ? <p className="mt-1 text-[12px] text-subtle">The response was longer than the 2 MiB read limit.</p> : null}
        </div>
      ) : null}
    </Card>
  );
}

function DiffCard({ rows }: { rows: TrafficRow[] }) {
  const id = useId();
  const [baseline, setBaseline] = useState("");
  const [comparison, setComparison] = useState("");
  const [diff, setDiff] = useState<IdentityDiff | null>(null);
  const save = useSave();

  const options = rows.map((row) => (
    <option key={row.id} value={row.id}>
      {row.id}: {row.status} {row.method} {row.url}
    </option>
  ));

  const run = () =>
    save.run(async () => {
      setDiff(await diffIdentity(baseline, comparison));
    }, "Compared.");

  return (
    <Card
      title="Identity diff"
      hint="Pick the same request made as two identities. A different 200 body for one endpoint is a candidate BOLA/IDOR for a person to review."
    >
      <form
        aria-label="Identity diff"
        onSubmit={(event) => {
          event.preventDefault();
          void run();
        }}
        className="grid gap-3 md:grid-cols-2"
      >
        <Field label="Baseline exchange" htmlFor={`${id}-base`}>
          <select id={`${id}-base`} className={controlClass} value={baseline} onChange={(event) => setBaseline(event.target.value)}>
            <option value="">Choose an exchange</option>
            {options}
          </select>
        </Field>
        <Field label="Comparison exchange" htmlFor={`${id}-comp`}>
          <select id={`${id}-comp`} className={controlClass} value={comparison} onChange={(event) => setComparison(event.target.value)}>
            <option value="">Choose an exchange</option>
            {options}
          </select>
        </Field>
        <div className="flex flex-wrap items-center gap-3 md:col-span-2">
          <Button type="submit" size="sm" disabled={save.saving || !baseline || !comparison}>
            Compare
          </Button>
          {save.error ? (
            <p role="alert" className="text-[12px] text-serious">
              {save.error}
            </p>
          ) : null}
        </div>
      </form>
      {diff ? (
        <div className="mt-3 rounded-button border border-border p-3" role="status" aria-label="Identity diff verdict">
          <p className={cn("font-mono text-[13px] font-semibold", diff.verdict === "candidate_bola" && "text-serious")}>{diff.verdict}</p>
          <p className="mt-1 text-[13px]">{diff.reason}</p>
          <p className="mt-1 text-[12px] text-subtle">{VERDICT_NOTE[diff.verdict]}</p>
          <p className="mt-1 font-mono text-[12px] text-muted-foreground">{diff.endpoint}</p>
        </div>
      ) : null}
    </Card>
  );
}

export function TrafficScreen() {
  const [filter, setFilter] = useState(NO_FILTER);
  const [applied, setApplied] = useState(NO_FILTER);
  const [rows, setRows] = useState<TrafficRow[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<TrafficExchange | null>(null);

  const [reload, setReload] = useState(0);

  useEffect(() => {
    let live = true;
    getTraffic(applied).then(
      (payload) => {
        if (live) {
          setRows(payload.exchanges);
          setTotal(payload.total);
          setError(null);
        }
      },
      (failure: unknown) => {
        if (live) {
          setError(messageOf(failure));
        }
      },
    );
    return () => {
      live = false;
    };
  }, [applied, reload]);

  const open = async (row: TrafficRow) => {
    try {
      setSelected(await getExchange(row.id));
    } catch (failure) {
      setError(messageOf(failure));
    }
  };

  const filtered = useMemo(() => filter.host || filter.contains || filter.body, [filter]);

  return (
    <Page title="Traffic" subtitle="HTTP exchanges the Repeater recorded, searchable by host, URL and body text.">
      <Card>
        <form
          aria-label="Search traffic"
          className="mb-3 flex flex-wrap items-center gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            setApplied(filter);
          }}
        >
          <Input aria-label="Host" placeholder="Host" className="max-w-48" value={filter.host} onChange={(event) => setFilter({ ...filter, host: event.target.value })} />
          <Input aria-label="URL contains" placeholder="URL contains" className="max-w-56" value={filter.contains} onChange={(event) => setFilter({ ...filter, contains: event.target.value })} />
          <Input aria-label="Body contains" placeholder="Body contains (3+ characters)" className="max-w-64" value={filter.body} onChange={(event) => setFilter({ ...filter, body: event.target.value })} />
          <Button type="submit" size="sm">
            Search
          </Button>
          {filtered ? (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => {
                setFilter(NO_FILTER);
                setApplied(NO_FILTER);
              }}
            >
              Clear
            </Button>
          ) : null}
          <p role="status" className="ml-auto text-[12px] text-subtle">
            {rows.length} shown of {total} recorded
          </p>
        </form>
        {error ? (
          <p role="alert" className="mb-2 text-[12px] text-serious">
            {error}
          </p>
        ) : null}
        <Table aria-label="Recorded exchanges">
          <TableHeader>
            <TableRow>
              <TableHead className="w-44">Time</TableHead>
              <TableHead className="w-16">Status</TableHead>
              <TableHead className="w-20">Method</TableHead>
              <TableHead>URL</TableHead>
              <TableHead className="w-24">Source</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.id} className="cursor-pointer" onClick={() => void open(row)} aria-selected={selected?.id === row.id}>
                <TableCell className="whitespace-nowrap tabular-nums text-muted-foreground">{formatStamp(row.ts)}</TableCell>
                <TableCell className="tabular-nums">{row.status}</TableCell>
                <TableCell className="font-mono text-[12px]">{row.method}</TableCell>
                <TableCell className="max-w-0 truncate font-mono text-[12px]" title={row.url}>
                  <button type="button" className="text-left normal-case tracking-normal underline-offset-2 hover:underline" onClick={() => void open(row)}>
                    {row.url}
                  </button>
                </TableCell>
                <TableCell className="text-muted-foreground">{row.source}</TableCell>
              </TableRow>
            ))}
            {rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-6 text-center text-subtle">
                  {total ? "No exchange matches this search." : "No exchange has been recorded. Send one with the Repeater below."}
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
        {selected ? (
          <div className="mt-4 border-t border-border pt-3">
            <ExchangeDetail exchange={selected} />
          </div>
        ) : null}
      </Card>
      <RepeaterCard onSent={() => setReload((count) => count + 1)} />
      <DiffCard rows={rows} />
    </Page>
  );
}
