import { SquareTerminal } from "lucide-react";

import { approveRuns, discardRun } from "@/api/client";
import type { ApprovalRequest, ToolRun } from "@/api/types";
import { Card, Empty, GhostButton, Pill, PrimaryButton, ScreenHeader } from "@/screens/report/shared";
import { formatTime, gateReason, shellQuote, useAction } from "@/screens/report/lib";
import { useShell } from "@/shell/context";

/** The run's place in the start queue; runs the server has not numbered sort last. */
function queuePosition(run: ToolRun): number {
  return run.queue ?? Number.MAX_SAFE_INTEGER;
}

/** The command a run executes, one line per process step. */
function resolvedCommand(run: ToolRun): string {
  const steps = run.steps.length ? run.steps.map((step) => step.argv) : run.argv;
  return steps.map((argv) => argv.map(shellQuote).join(" ")).join("\n");
}

function inputSummary(run: ToolRun): string {
  const targets = run.targets.map((target) => target.value).join(", ");
  const options = Object.entries(run.options)
    .filter(([key, value]) => key !== "node_id" && !run.targets.some((target) => target.value === String(value)))
    .map(([key, value]) => `${key} ${String(value)}`);
  return [targets && `Target ${targets}`, ...options].filter(Boolean).join(" · ");
}

interface ApprovalCardProps {
  run: ToolRun;
  blocked: string;
  busy: boolean;
  onApprove: (run: ToolRun) => void;
  onDiscard: (run: ToolRun) => void;
}

/** A prepared run with the exact command it would execute (AI Tool Approval's card pattern). */
export function ApprovalCard({ run, blocked, busy, onApprove, onDiscard }: ApprovalCardProps) {
  const titleId = `approval-${run.id}`;
  const timeout = run.steps.reduce((sum, step) => sum + step.timeout, 0);
  return (
    <section aria-labelledby={titleId} data-run-id={run.id} className="card rounded-card border border-border bg-card p-4">
      <header className="mb-2.5 flex flex-wrap items-center gap-2">
        <span className="grid size-7 shrink-0 place-items-center rounded-md bg-raised text-muted-foreground">
          <SquareTerminal aria-hidden="true" className="size-4" />
        </span>
        <h3 id={titleId} className="text-[14px] font-medium">
          {run.tool} {run.action}
        </h3>
        <span className="font-mono text-[12px] text-subtle">{run.host || "console host"}</span>
        <span className="ml-auto text-[12px] text-subtle">
          Prepared {formatTime(run.created_at)} by {run.requested_by}
        </span>
      </header>
      <pre
        aria-label={`Command for ${run.tool}`}
        className="overflow-x-auto rounded-lg bg-page px-3 py-2.5 font-mono text-[13px] leading-relaxed whitespace-pre-wrap break-all ring-1 ring-border"
      >
        {resolvedCommand(run)
          .split("\n")
          .map((line, index) => (
            <span key={index} className="block">
              <span aria-hidden="true" className="select-none text-subtle">
                ${" "}
              </span>
              {line}
            </span>
          ))}
      </pre>
      <p className="mt-2 text-[12px] leading-relaxed text-muted-foreground">
        {[inputSummary(run), timeout ? `${timeout} s limit` : ""].filter(Boolean).join(" · ") || "No inputs recorded."}
      </p>
      <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
        {blocked ? <span className="mr-auto text-[12px] text-muted-foreground">{blocked}</span> : null}
        <GhostButton disabled={busy} onClick={() => onDiscard(run)}>
          Discard
        </GhostButton>
        <PrimaryButton disabled={busy || Boolean(blocked)} onClick={() => onApprove(run)}>
          Approve
        </PrimaryButton>
      </div>
    </section>
  );
}

function LegacyRow({ request }: { request: ApprovalRequest }) {
  const superseded = request.status === "superseded in 0.7.0";
  return (
    <li className="rounded-lg border border-border px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[12px] text-subtle">{request.id}</span>
        <span className="font-mono text-[12px] text-muted-foreground">{request.node_id}</span>
        <Pill>{superseded ? "Superseded in 0.7.0" : request.status}</Pill>
        <span className="ml-auto text-[12px] text-subtle">
          {formatTime(request.requested_at)} by {request.requested_by}
        </span>
      </div>
      <code className="mt-1.5 block overflow-x-auto font-mono text-[12.5px] break-all whitespace-pre-wrap text-muted-foreground">
        {request.command}
      </code>
    </li>
  );
}

export function ApprovalsScreen() {
  const { engagement } = useShell();
  const { data } = engagement;
  const { busy, run } = useAction();
  const blocked = gateReason(data);

  if (!data) {
    return <ScreenHeader title="Approvals" subtitle="Loading." />;
  }

  const prepared = data.tool_runs.filter((item) => item.status === "pending");
  const queued = data.tool_runs.filter((item) => item.status === "approved").sort((a, b) => queuePosition(a) - queuePosition(b));
  const running = data.tool_runs.find((item) => item.status === "running" || item.status === "paused");
  const legacy = data.engagement.approval_requests;

  const approve = (items: ToolRun[]) =>
    void run("approve", items.length > 1 ? "Approve refused" : `Approve ${items[0].tool} refused`, () =>
      approveRuns(items.map((item) => item.id)),
    );
  const discard = (item: ToolRun) => void run(`discard-${item.id}`, `Discard ${item.tool} refused`, () => discardRun(item.id));

  return (
    <section aria-labelledby="screen-title" className="space-y-6">
      <ScreenHeader
        title="Approvals"
        subtitle={prepared.length ? `${prepared.length} prepared ${prepared.length === 1 ? "run waits" : "runs wait"} for approval.` : "Nothing waits for approval."}
        actions={
          prepared.length > 1 ? (
            <PrimaryButton disabled={Boolean(busy) || Boolean(blocked)} onClick={() => approve(prepared)}>
              Approve all ({prepared.length})
            </PrimaryButton>
          ) : null
        }
      />

      <div className="space-y-3">
        <h2 className="card-title">
            <i aria-hidden="true" />Prepared runs</h2>
        {prepared.length ? (
          prepared.map((item) => (
            <ApprovalCard key={item.id} run={item} blocked={blocked} busy={Boolean(busy)} onApprove={(r) => approve([r])} onDiscard={discard} />
          ))
        ) : (
          <Empty>No prepared runs. Prepare one from a task; its exact command appears here for approval.</Empty>
        )}
      </div>

      {queued.length ? (
        <Card aria-label="Queued runs">
          <h2 className="card-title">
            <i aria-hidden="true" />Queued, in start order</h2>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            {running ? `Each starts when ${running.tool} on ${running.host || "the console host"} finishes.` : "The first starts as soon as the slot is free."}
          </p>
          <ol className="mt-3 space-y-2">
            {queued.map((item, index) => (
              <li key={item.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-border px-3 py-2">
                <span className="grid size-5 place-items-center rounded-full bg-raised text-[11.5px] font-semibold">{index + 1}</span>
                <span className="font-medium">
                  {item.tool} {item.action}
                </span>
                <span className="font-mono text-[12px] text-subtle">{item.host || "console host"}</span>
                <code className="min-w-0 flex-1 truncate font-mono text-[12px] text-muted-foreground">{resolvedCommand(item).split("\n")[0]}</code>
                <span className="text-[12px] text-subtle">Approved by {item.approved_by}</span>
              </li>
            ))}
          </ol>
        </Card>
      ) : null}

      {legacy.length ? (
        <Card aria-label="Node commands">
          <h2 className="card-title">
            <i aria-hidden="true" />Earlier node commands</h2>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            Free-text node commands were replaced by managed runs in 0.7.0. These records are kept for the audit trail and cannot be decided.
          </p>
          <ul className="mt-3 space-y-2">
            {legacy.map((item) => (
              <LegacyRow key={item.id} request={item} />
            ))}
          </ul>
        </Card>
      ) : null}
    </section>
  );
}
