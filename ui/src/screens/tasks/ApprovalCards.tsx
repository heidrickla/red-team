// Prepared runs waiting for the admin, each with the exact command (AI Tool Approval's card, as the mockup draws it).
import { SquareTerminal } from "lucide-react";

import type { TaskGroup, ToolRun } from "@/api/types";

import { commandOf, formatAge, groupOf, inConsoleOf, type Host } from "./model";
import { Btn } from "./parts";

export interface ApprovalCardsProps {
  runs: ToolRun[];
  groups: TaskGroup[];
  hosts: Host[];
  /** The run holding the one slot, so a card can say it will queue behind it. */
  running?: ToolRun;
  now: number;
  busy: boolean;
  onApprove: (ids: string[]) => void;
  onDiscard: (id: string) => void;
}

function hostName(run: ToolRun, hosts: Host[]): string {
  const id = run.node_id || "console";
  return hosts.find((host) => host.id === id)?.name ?? (run.host || "Console host");
}

export function ApprovalCards({ runs, groups, hosts, running, now, busy, onApprove, onDiscard }: ApprovalCardsProps) {
  if (!runs.length) {
    return null;
  }
  return (
    <section aria-label="Awaiting approval" className="mb-4">
      {runs.length > 1 ? (
        <div className="mb-2 flex items-center gap-2 text-[12.5px] text-muted-foreground">
          <span>{runs.length} prepared runs wait for the admin</span>
          <Btn className="ml-auto" disabled={busy} onClick={() => onApprove(runs.map((run) => run.id))} variant="raised">
            Approve all
          </Btn>
        </div>
      ) : null}
      <div className="grid grid-cols-2 gap-3">
        {runs.map((run) => {
          const group = groupOf(groups, run.tool)?.label;
          const verb = run.action === "import" ? "Import" : "Run";
          const title = `${verb} ${run.tool} on ${hostName(run, hosts)}`;
          const age = formatAge(run.created_at, now);
          const when = age === "just now" ? "just now" : age ? `${age} ago` : "";
          const command = commandOf(run);
          return (
            <article aria-label={title} className="card min-w-0 rounded-card border border-border bg-card p-3" data-run={run.id} key={run.id}>
              <header className="mb-2.5 flex items-center gap-2">
                <span className="grid size-7 flex-none place-items-center rounded-md bg-raised text-muted-foreground">
                  <SquareTerminal aria-hidden className="size-4" />
                </span>
                <span className="truncate font-medium">{title}</span>
                {group ? <span className="ml-auto truncate font-mono text-[12px] text-subtle">{group}</span> : null}
              </header>
              <pre className="m-0 whitespace-pre-wrap break-all rounded-button border border-border bg-sunken px-2.5 py-2 font-mono text-[12px] leading-normal">
                {command ? (
                  command.split("\n").map((line, index) => (
                    <span className="block" key={index}>
                      <span className="text-subtle">$ </span>
                      {line}
                    </span>
                  ))
                ) : (
                  inConsoleOf(run).map((line, index) => (
                    <span className={index === 0 ? "block text-subtle" : "block"} key={index}>
                      {line}
                    </span>
                  ))
                )}
              </pre>
              <div className="mt-2.5 flex items-center gap-2">
                <span className="min-w-0 truncate text-[12px] text-subtle">
                  Prepared by {run.requested_by || "the operator"}
                  {when ? ` ${when}` : ""}
                  {running ? `; starts when ${running.tool} ends` : ""}
                </span>
                <div className="ml-auto flex gap-1.5">
                  <Btn disabled={busy} onClick={() => onDiscard(run.id)} variant="ghost">
                    Discard
                  </Btn>
                  <Btn disabled={busy} onClick={() => onApprove([run.id])} variant="primary">
                    Approve
                  </Btn>
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}
