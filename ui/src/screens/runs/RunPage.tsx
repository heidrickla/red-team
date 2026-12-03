import { Download, Pause, Play } from "lucide-react";
import { useState } from "react";

import { ApiError, freeze, resume, stopRun, toolFileUrl } from "@/api/client";
import type { Tool, ToolRun } from "@/api/types";
import { cn } from "@/lib/utils";
import { useNow, useRuns } from "@/screens/runs/data";
import {
  canStop,
  clockTime,
  commandLine,
  currentStepIndex,
  formatCap,
  optionText,
  outputRows,
  runResult,
  showElapsed,
  elapsedSeconds,
  startedLabel,
  stepTimeout,
  timeline,
} from "@/screens/runs/format";
import { Card, Meter, ResultPill, StatePill } from "@/screens/runs/parts";
import { useShell } from "@/shell/context";
import { formatBytes, formatElapsed } from "@/shell/derive";
import { HoldToStop } from "@/shell/HoldToStop";
import type { ScreenProps } from "@/shell/Placeholder";

function message(error: unknown): string {
  return error instanceof ApiError ? error.message : String(error);
}

function fieldLabels(tool: Tool | undefined, run: ToolRun): Map<string, string> {
  const fields = tool?.runtime.fields[run.action] ?? [];
  return new Map(fields.map((field) => [field.name, field.label]));
}

function Progress({ run, now }: { run: ToolRun; now: number }) {
  const seconds = elapsedSeconds(run, now) ?? 0;
  const timeout = stepTimeout(run);
  const rows = outputRows(run);
  const total = rows.reduce((sum, row) => sum + (row.bytes ?? 0), 0);
  const steps = Math.max(1, run.steps.length);
  return (
    <Card title="Progress" aside={`Step ${currentStepIndex(run) + 1} of ${steps}`}>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <div className="text-[12px] text-muted-foreground">Elapsed</div>
          <div className="flex items-baseline gap-2">
            <span className="text-[28px] font-semibold tabular-nums" data-testid="elapsed">
              {formatElapsed(seconds)}
            </span>
            {timeout ? <span className="text-muted-foreground">of {formatElapsed(timeout)} limit</span> : null}
          </div>
          {timeout ? (
            <div className="mt-1.5">
              <Meter value={seconds} max={timeout} label="Elapsed against the timeout" />
            </div>
          ) : null}
        </div>
        <div>
          <div className="text-[12px] text-muted-foreground">Output so far</div>
          <div className="flex items-baseline gap-2">
            <span className="text-[28px] font-semibold tabular-nums" data-testid="output-total">
              {formatBytes(total)}
            </span>
            <span className="text-muted-foreground">
              {rows.length} {rows.length === 1 ? "file" : "files"}
            </span>
          </div>
        </div>
      </div>
    </Card>
  );
}

function Outputs({ run }: { run: ToolRun }) {
  const rows = outputRows(run);
  const running = run.status === "running" || run.status === "paused";
  return (
    <Card title={running ? "Live output sizes" : "Output files"} aside={running ? "The run stops if a file passes its cap" : undefined}>
      {rows.length === 0 ? (
        <p className="text-[13px] text-muted-foreground">This run has written no output.</p>
      ) : (
        <table className="w-full border-collapse text-[13px]">
          <tbody>
            {rows.map((row) => (
              <tr key={row.name} className="border-t border-border first:border-t-0" data-testid="output-row">
                <td className="w-[30%] py-2 font-mono text-[12.5px]">{row.name}</td>
                <td className="px-3">
                  {row.cap ? <Meter value={row.bytes ?? 0} max={row.cap} label={`${row.name} against its cap`} /> : null}
                </td>
                <td className="w-[28%] py-2 text-right text-muted-foreground tabular-nums" data-testid={`size-${row.name}`}>
                  {row.bytes === undefined ? "no size yet" : formatBytes(row.bytes)}
                  {row.cap ? ` of ${formatCap(row.cap)}` : ""}
                </td>
                <td className="w-[8%] py-2 text-right">
                  {row.download ? (
                    <a
                      href={toolFileUrl(run.id, row.name)}
                      download={row.name}
                      aria-label={`Download ${row.name}`}
                      className="inline-flex text-muted-foreground hover:text-foreground"
                    >
                      <Download className="size-3.5" aria-hidden="true" />
                    </a>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function Command({ run, tool }: { run: ToolRun; tool: Tool | undefined }) {
  const labels = fieldLabels(tool, run);
  const options = Object.entries(run.options).filter(([name]) => name !== "node_id");
  return (
    <Card title="Command as approved" aside="Fixed at prepare; start runs exactly this">
      {run.argv.length === 0 ? (
        <p className="text-[13px] text-muted-foreground">A built-in tool: it ran inside the console, and no external program started.</p>
      ) : (
        <div className="grid gap-2">
          {run.argv.map((argv, index) => (
            <div key={index}>
              {run.argv.length > 1 ? <div className="mb-1 text-[12px] text-muted-foreground">Step {index + 1}</div> : null}
              <pre
                data-testid="argv"
                className="overflow-x-auto rounded-button bg-page p-3 font-mono text-[12.5px] leading-relaxed whitespace-pre-wrap break-all"
              >
                {commandLine(argv)}
              </pre>
            </div>
          ))}
        </div>
      )}
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
        {options.map(([name, value]) => (
          <div key={name} className="contents">
            <dt className="text-muted-foreground">{labels.get(name) ?? name}</dt>
            <dd className="break-all">{optionText(value)}</dd>
          </div>
        ))}
        <dt className="text-muted-foreground">Run</dt>
        <dd className="font-mono text-[12.5px] break-all">{run.id}</dd>
        <dt className="text-muted-foreground">Host</dt>
        <dd>{run.host || "console host"}</dd>
      </dl>
    </Card>
  );
}

function Timeline({ run, audit }: { run: ToolRun; audit: Parameters<typeof timeline>[1] }) {
  const entries = timeline(run, audit);
  return (
    <Card title="Timeline">
      <ol className="grid">
        {entries.map((entry, index) => (
          <li key={entry.key} className="relative grid grid-cols-[18px_1fr_auto] gap-2 py-1.5 text-[12.5px]" data-tone={entry.tone}>
            {index < entries.length - 1 ? <span aria-hidden="true" className="absolute top-6 -bottom-2 left-2 w-px bg-border" /> : null}
            <span
              aria-hidden="true"
              className={cn(
                "mt-1 ml-1 size-2.5 rounded-full",
                entry.tone === "done" && "bg-ok",
                entry.tone === "now" && "bg-primary shadow-[0_0_8px_var(--cyan)]",
                entry.tone === "next" && "bg-raised-hover",
              )}
            />
            <div>
              <div className="font-medium">{entry.title}</div>
              {entry.note ? <div className="text-muted-foreground">{entry.note}</div> : null}
            </div>
            <span className="text-subtle tabular-nums">{entry.tone === "now" ? "now" : clockTime(entry.at)}</span>
          </li>
        ))}
      </ol>
    </Card>
  );
}

export function RunPage({ route }: ScreenProps) {
  const { engagement, go, notify } = useShell();
  const { runs, loaded } = useRuns();
  const [busy, setBusy] = useState(false);
  const run = runs?.find((item) => item.id === route.id);
  const live = run?.status === "running" || run?.status === "paused";
  const now = useNow(Boolean(live));
  const payload = engagement.data;

  if (!run) {
    return (
      <section aria-labelledby="screen-title" className="grid gap-2">
        <h1 id="screen-title" className="text-[20px] font-semibold">
          {loaded ? "No such run" : "Loading the run"}
        </h1>
        {loaded ? (
          <p className="text-muted-foreground">
            This engagement has no run {route.id ?? ""}.{" "}
            <a
              href="/runs"
              className="text-foreground underline"
              onClick={(event) => {
                event.preventDefault();
                go("/runs");
              }}
            >
              Back to Runs
            </a>
          </p>
        ) : null}
      </section>
    );
  }

  const tool = payload?.tools.find((item) => item.name === run.tool);
  const frozen = payload?.engagement.agent_controls.frozen ?? false;
  const earlier = (runs ?? []).filter((item) => item.tool === run.tool && item.id !== run.id).slice(0, 5);
  const target = run.targets.map((item) => item.value).join(", ");
  const result = runResult(run);
  const approved = run.approved_by ? `Approved by ${run.approved_by}${run.started_at ? ` at ${clockTime(run.started_at)}` : ""}.` : "Not approved yet.";

  const attempt = async (action: () => Promise<unknown>, refused: string) => {
    setBusy(true);
    try {
      await action();
    } catch (error) {
      notify({ title: refused, body: message(error), tone: "error" });
    } finally {
      setBusy(false);
      engagement.refresh();
    }
  };

  return (
    <section aria-labelledby="screen-title" className="grid gap-4">
      <div className="flex flex-wrap items-start gap-4">
        <div className="min-w-0">
          <div className="text-[12.5px] text-muted-foreground">
            <a
              href="/runs"
              className="hover:text-foreground"
              onClick={(event) => {
                event.preventDefault();
                go("/runs");
              }}
            >
              Runs
            </a>{" "}
            / {run.tool} / run {run.id.slice(0, 8)}
          </div>
          <h1 id="screen-title" className="flex items-center gap-2.5 text-[20px] font-semibold">
            <span className="font-mono">{run.tool}</span>
            {/* The pill keeps its own type, not the heading's spaced capitals. */}
            <span className="font-sans tracking-normal normal-case [text-shadow:none]">
              <StatePill status={run.status} />
            </span>
          </h1>
          <p className="mt-0.5 text-muted-foreground">
            On {run.host || "the console host"}
            {target ? ` against ${target}` : ""}. {approved} Started {startedLabel(run.started_at)}.
          </p>
          {!live && result ? (
            <p className="mt-1 text-[13px]">
              <ResultPill result={result} />
            </p>
          ) : null}
        </div>
        {canStop(run) ? (
          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void attempt(frozen ? resume : freeze, frozen ? "Resume refused" : "Freeze refused")}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-raised px-3 text-[12.5px] font-medium hover:bg-raised-hover disabled:opacity-45"
            >
              {frozen ? <Play className="size-3.5" aria-hidden="true" /> : <Pause className="size-3.5" aria-hidden="true" />}
              {frozen ? "Resume engagement" : "Freeze engagement"}
            </button>
            <HoldToStop
              label="Hold to stop this run"
              confirmLabel="Confirm stop this run"
              disabled={busy}
              onConfirm={() => void attempt(() => stopRun(run.id), "Run not stopped")}
            />
          </div>
        ) : null}
      </div>

      {run.status === "failed" || run.status === "interrupted" ? (
        <p role="alert" className="rounded-card border border-warn/30 bg-warn/10 px-4 py-3 text-[13px] text-warn" data-testid="run-error">
          {run.error || "The run did not finish and recorded no reason."}
        </p>
      ) : null}

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_380px]">
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-3">
          {live ? <Progress run={run} now={now} /> : null}
          <Outputs run={run} />
          <Command run={run} tool={tool} />
        </div>
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-3">
          <Timeline run={run} audit={payload?.engagement.audit_log ?? []} />
          <Card title="Freeze and Stop on this run">
            <div className="grid gap-2 text-[12.5px] text-muted-foreground">
              <div>
                <b className="font-medium text-foreground">Freeze</b> lets the running process finish, then pauses before parsing; queued runs wait. Resume continues.
              </div>
              <div>
                <b className="font-medium text-foreground">Stop this run</b> ends the process{run.host ? ` on ${run.host}` : ""} now and marks the run cancelled; the engagement stays active.
              </div>
              <div>
                <b className="font-medium text-foreground">Stop</b> in the status island is terminal for every action in this engagement.
              </div>
            </div>
          </Card>
          <Card title={`Earlier ${run.tool} runs`}>
            {earlier.length === 0 ? (
              <p className="text-[12.5px] text-muted-foreground">No earlier run of this tool.</p>
            ) : (
              <ul className="grid grid-cols-[minmax(0,1fr)] gap-2 text-[12.5px]">
                {earlier.map((item) => (
                  <li key={item.id} className="flex items-center gap-2" data-testid="earlier-run">
                    <a
                      href={`/runs/${item.id}`}
                      className="min-w-0 flex-1 truncate hover:underline"
                      onClick={(event) => {
                        event.preventDefault();
                        go(`/runs/${item.id}`);
                      }}
                    >
                      <ResultPill result={runResult(item) ?? { level: "info", headline: item.status }} />
                    </a>
                    <span className="shrink-0 text-subtle tabular-nums">{showElapsed(item, now)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </section>
  );
}
