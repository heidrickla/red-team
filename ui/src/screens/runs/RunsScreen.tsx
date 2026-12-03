import { useState } from "react";

import type { ToolRun } from "@/api/types";
import { useNow, useRuns } from "@/screens/runs/data";
import { FILTERS, filterOf, matchesFilter, runResult, showElapsed, startedLabel, type StateFilter } from "@/screens/runs/format";
import { ResultPill, StatePill } from "@/screens/runs/parts";
import { useShell } from "@/shell/context";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/vendor/table/table";

function RunRow({ run, now, open }: { run: ToolRun; now: number; open: (id: string) => void }) {
  const href = `/runs/${run.id}`;
  return (
    <TableRow data-testid="run-row" data-status={run.status}>
      <TableCell className="font-medium">{run.tool}</TableCell>
      <TableCell className="text-muted-foreground">{run.host || "console host"}</TableCell>
      <TableCell>
        <StatePill status={run.status} />
      </TableCell>
      <TableCell className="text-muted-foreground">{startedLabel(run.started_at || run.created_at)}</TableCell>
      <TableCell className="text-muted-foreground tabular-nums">{showElapsed(run, now)}</TableCell>
      <TableCell className="max-w-[320px]">
        <ResultPill result={runResult(run)} />
      </TableCell>
      <TableCell className="text-right">
        <a
          href={href}
          aria-label={`${run.status === "running" ? "Watch" : "Open"} ${run.tool} run ${run.id.slice(0, 8)}`}
          onClick={(event) => {
            if (event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey) {
              event.preventDefault();
              open(run.id);
            }
          }}
          className="text-[13px] text-foreground underline-offset-2 hover:underline"
        >
          {run.status === "running" || run.status === "paused" ? "Watch" : "Open"}
        </a>
      </TableCell>
    </TableRow>
  );
}

/** Every run of the engagement, filterable by state, each linking to its run page. */
export function RunsScreen() {
  const { go } = useShell();
  const { runs, loaded } = useRuns();
  const [filter, setFilter] = useState<StateFilter>("all");
  const live = runs?.some((run) => filterOf(run.status) === "live") ?? false;
  const now = useNow(live);
  const shown = (runs ?? []).filter((run) => matchesFilter(run, filter));

  return (
    <section aria-labelledby="screen-title" className="grid gap-4">
      <div>
        <h1 id="screen-title" className="text-[20px] font-semibold">
          Runs
        </h1>
        <p className="mt-0.5 text-muted-foreground">Every tool run in this engagement, newest first.</p>
      </div>
      <div role="group" aria-label="Filter by state" className="chips">
        {FILTERS.map(({ id, label }) => {
          const count = (runs ?? []).filter((run) => matchesFilter(run, id)).length;
          return (
            <button
              key={id}
              type="button"
              aria-pressed={filter === id}
              onClick={() => setFilter(id)}
            >
              {label}
              <span className="n tabular-nums">{count}</span>
            </button>
          );
        })}
      </div>
      <div className="card rounded-card border border-border bg-card p-2">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Tool</TableHead>
              <TableHead>Host</TableHead>
              <TableHead>State</TableHead>
              <TableHead>Started</TableHead>
              <TableHead>Elapsed</TableHead>
              <TableHead>Result</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Run page</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((run) => (
              <RunRow key={run.id} run={run} now={now} open={(id) => go(`/runs/${id}`)} />
            ))}
          </TableBody>
        </Table>
        {loaded && shown.length === 0 ? (
          <p className="p-4 text-[13px] text-muted-foreground">
            {filter === "all" ? "No tool has run in this engagement yet." : "No run is in this state."}
          </p>
        ) : null}
      </div>
    </section>
  );
}
