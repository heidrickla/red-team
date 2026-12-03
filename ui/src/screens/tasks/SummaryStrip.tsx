import type { ReactNode } from "react";

import { formatAge, type Summary } from "./model";
import { Dot } from "./parts";

function Card({ label, children, testId }: { label: string; children: ReactNode; testId: string }) {
  return (
    <div className="card min-w-0 rounded-card border border-border bg-card px-4 py-3.5" data-testid={testId}>
      <div className="card-title mb-1">
        <i aria-hidden="true" />
        {label}
      </div>
      {children}
    </div>
  );
}

function Value({ value, of }: { value: number | string; of?: string }) {
  return (
    <div className="mt-0.5 font-mono text-[22px] font-semibold tabular-nums">
      {value}
      {of ? <small className="ml-1.5 text-[13px] font-normal text-muted-foreground">{of}</small> : null}
    </div>
  );
}

function Line({ children }: { children: ReactNode }) {
  return <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] text-muted-foreground">{children}</div>;
}

function Item({ dot, children }: { dot?: string; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1">
      {dot ? <Dot className={dot} /> : null}
      {children}
    </span>
  );
}

function checkedLine(age: string): string {
  return age === "just now" ? "checked just now" : `checked ${age} ago`;
}

export function SummaryStrip({ summary, now }: { summary: Summary; now: number }) {
  const { results } = summary;
  return (
    <div className="mb-4 grid grid-cols-[1.4fr_repeat(4,minmax(0,1fr))] gap-3" aria-label="Engagement summary" role="group">
      <Card label="Objective" testId="summary-objective">
        <div className="mt-1 line-clamp-2 font-medium">{summary.objective || <span className="text-subtle">No objective set</span>}</div>
        <Line>
          <span className="truncate">
            {summary.scope.length ? `Scope: ${summary.scope.join(", ")}` : "No authorized targets yet"}
          </span>
        </Line>
      </Card>
      <Card label="Tasks done" testId="summary-done">
        <Value value={summary.done} of={`of ${summary.total}`} />
        <Line>
          <Item dot={summary.running ? "bg-primary" : undefined}>{summary.running} running</Item>
          <Item>{summary.awaiting} awaiting you</Item>
        </Line>
      </Card>
      <Card label="Results" testId="summary-results">
        <Value value={summary.resultCount} />
        <Line>
          <Item dot="bg-serious">
            <span aria-label={`${results.serious} serious`}>{results.serious}</span>
          </Item>
          <Item dot="bg-warn">
            <span aria-label={`${results.attention} worth a look`}>{results.attention}</span>
          </Item>
          <Item dot="bg-ok">
            <span aria-label={`${results.ok} nothing found`}>{results.ok}</span>
          </Item>
          <Item dot="bg-subtle">
            <span aria-label={`${results.info} informational`}>{results.info}</span>
          </Item>
        </Line>
      </Card>
      <Card label="Evidence and findings" testId="summary-evidence">
        <Value value={summary.evidence} of="evidence" />
        <Line>
          <span>
            {summary.findings} finding{summary.findings === 1 ? "" : "s"}
            {summary.severe ? `, ${summary.severe} high or critical` : ""}
          </span>
        </Line>
      </Card>
      <Card label="Hosts" testId="summary-hosts">
        <Value value={summary.hostsReady} of={`of ${summary.hostsTotal} ready`} />
        <Line>
          {summary.hostsTotal === 1 ? (
            <span>Console host only; no execution nodes</span>
          ) : summary.lastCheck ? (
            <Item dot={summary.hostsReady === summary.hostsTotal ? "bg-ok" : "bg-warn"}>{checkedLine(formatAge(summary.lastCheck, now))}</Item>
          ) : (
            <Item dot="bg-warn">nodes not checked yet</Item>
          )}
        </Line>
      </Card>
    </div>
  );
}
