// A row's inline form: action, host choice with readiness, the adapter's typed fields through FieldForm, Prepare,
// then the prepared command with Discard and Approve (design section 3, screen 2).
import { useRef, useState } from "react";

import type { EngagementPayload, ToolAction, ToolRun } from "@/api/types";
import { FieldForm, type FieldFormHandle } from "@/fields";
import type { AssetOption, FieldSpec, RunOption } from "@/fields/types";
import { cn } from "@/lib/utils";

import { CONSOLE_HOST, commandOf, formatAge, inConsoleOf, type Host, type TaskRow } from "./model";
import { Btn, HostCell } from "./parts";

export interface RowFormProps {
  row: TaskRow;
  payload: EngagementPayload;
  hosts: Host[];
  running?: ToolRun;
  now: number;
  busy: boolean;
  /** Posts the prepare; rejects with the server's refusal, which the form shows inline. */
  onPrepare: (tool: string, action: ToolAction, options: Record<string, string>, nodeId: string) => Promise<void>;
  onApprove: (ids: string[]) => void;
  onDiscard: (id: string) => void;
  onWatch: (id: string) => void;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function assetsOf(payload: EngagementPayload): AssetOption[] {
  return payload.engagement.attack_surface.assets.map((asset) => ({
    id: String(asset.id ?? ""),
    name: typeof asset.name === "string" ? asset.name : undefined,
    address: typeof asset.address === "string" ? asset.address : undefined,
  }));
}

function runsOf(payload: EngagementPayload): RunOption[] {
  return payload.tool_runs.map((run) => ({ id: run.id, tool: run.tool, status: run.status, outputs: run.outputs, created_at: run.created_at }));
}

function hostChoices(row: TaskRow, action: ToolAction, hosts: Host[]): Array<{ host: Host; enabled: boolean }> {
  if (action === "import") {
    return hosts.map((host) => ({ host, enabled: host.id === CONSOLE_HOST }));
  }
  return hosts.map((host) => ({ host, enabled: row.runHosts.includes(host.id) }));
}

export function RowForm({ row, payload, hosts, running, now, busy, onPrepare, onApprove, onDiscard, onWatch }: RowFormProps) {
  const tool = row.tool!;
  const actions = tool.runtime.actions;
  const [action, setAction] = useState<ToolAction>(
    actions.includes("run") && (row.runHosts.length > 0 || !row.canImport) ? "run" : "import",
  );
  const choices = hostChoices(row, action, hosts);
  const [hostId, setHostId] = useState<string>(() => choices.find((choice) => choice.enabled)?.host.id ?? CONSOLE_HOST);
  const [error, setError] = useState("");
  const [preparing, setPreparing] = useState(false);
  const form = useRef<FieldFormHandle>(null);

  const host = hosts.find((item) => item.id === hostId) ?? hosts[0];
  const hostEnabled = choices.some((choice) => choice.host.id === hostId && choice.enabled);
  const fields: FieldSpec[] = (tool.runtime.fields[action] ?? []) as FieldSpec[];
  const pending = row.run?.status === "pending" ? row.run : undefined;
  const thisRunning = row.run && (row.run.status === "running" || row.run.status === "paused") ? row.run : undefined;

  const switchAction = (next: ToolAction) => {
    setAction(next);
    setError("");
    const nextChoices = hostChoices(row, next, hosts);
    if (!nextChoices.some((choice) => choice.host.id === hostId && choice.enabled)) {
      setHostId(nextChoices.find((choice) => choice.enabled)?.host.id ?? CONSOLE_HOST);
    }
  };

  const prepare = async () => {
    const errors = form.current?.check() ?? {};
    if (Object.keys(errors).length) {
      setError("Correct the fields marked above, then prepare again.");
      return;
    }
    setError("");
    setPreparing(true);
    try {
      await onPrepare(tool.name, action, form.current?.values() ?? {}, host.id === CONSOLE_HOST ? "" : host.id);
    } catch (failure) {
      setError(message(failure));
    } finally {
      setPreparing(false);
    }
  };

  return (
    <div
      aria-label={`${tool.name} form`}
      className="grid grid-cols-[240px_minmax(0,1fr)_340px] gap-5 rounded-card border border-border bg-page p-4"
      role="region"
    >
      <div>
        <h4 className="mb-2 text-[12px] font-medium text-muted-foreground">Action</h4>
        <div className="flex h-[34px] overflow-hidden rounded-button border border-border" role="group" aria-label="Action">
          {(["run", "import"] as const)
            .filter((item) => actions.includes(item))
            .map((item) => (
              <button
                aria-pressed={action === item}
                className={cn(
                  "flex-1 border-r border-border text-[12.5px] last:border-r-0",
                  action === item ? "bg-primary font-semibold text-primary-foreground" : "text-muted-foreground hover:text-foreground",
                )}
                key={item}
                onClick={() => switchAction(item)}
                type="button"
              >
                {item === "run" ? "Run" : "Import file"}
              </button>
            ))}
        </div>
        <h4 className="mb-2 mt-3.5 text-[12px] font-medium text-muted-foreground" id={`${row.id}-hosts`}>
          Host
        </h4>
        <div aria-labelledby={`${row.id}-hosts`} className="grid gap-1.5" role="radiogroup">
          {choices.map(({ host: item, enabled }) => (
            <label
              className={cn(
                "flex cursor-pointer items-center gap-2 rounded-button border border-border px-2.5 py-[7px] text-[12.5px]",
                item.id === hostId && "border-raised-hover bg-card",
                !enabled && "cursor-default opacity-50",
              )}
              key={item.id}
              title={row.readiness[item.id]?.reason}
            >
              <input
                checked={item.id === hostId}
                className="size-3.5 accent-foreground"
                disabled={!enabled}
                name={`${row.id}-host`}
                onChange={() => setHostId(item.id)}
                type="radio"
                value={item.id}
              />
              <span className="truncate">{item.name}</span>
              <span className="ml-auto">
                <HostCell readiness={row.readiness[item.id]} />
              </span>
            </label>
          ))}
        </div>
      </div>

      <div className="min-w-0">
        {fields.length ? (
          <FieldForm
            allowedAssets={payload.engagement.rules_of_engagement.allowed_assets}
            assets={assetsOf(payload)}
            fields={fields}
            hostLabel={host.name}
            key={`${tool.name}-${action}-${host.id}`}
            nodeDataRoot={host.node?.data_root ?? ""}
            ref={form}
            runs={runsOf(payload)}
            workingTarget={payload.working_target}
          />
        ) : (
          <p className="text-[12.5px] text-muted-foreground">This task takes no inputs; it works on the engagement's own records.</p>
        )}
        {row.needsInstall ? (
          <div className="mt-3 text-[12px] text-subtle">
            <div className="mb-1 font-medium text-muted-foreground">How to install</div>
            {tool.prerequisites.length ? (
              <ul className="list-disc pl-4">
                {tool.prerequisites.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            ) : (
              <p>{tool.runtime.status}</p>
            )}
            <p className="mt-1">Install it on a node, then use Check hosts so the node's health check verifies it.</p>
          </div>
        ) : null}
      </div>

      <div className="flex min-w-0 flex-col gap-2.5">
        {pending ? (
          <>
            <h4 className="text-[12px] font-medium text-muted-foreground">
              Prepared {formatAge(pending.created_at, now) || "earlier"}
              {formatAge(pending.created_at, now) === "just now" ? "" : " ago"}; waiting for the admin
            </h4>
            <pre className="m-0 whitespace-pre-wrap break-all rounded-button border border-border bg-card px-2.5 py-2 font-mono text-[11.8px] leading-normal">
              {commandOf(pending) || inConsoleOf(pending).join("\n")}
            </pre>
            {running && running.id !== pending.id ? (
              <div className="text-[12px] text-muted-foreground">One run at a time: starts after {running.tool}</div>
            ) : null}
            <div className="mt-auto flex gap-2">
              <Btn disabled={busy} onClick={() => onDiscard(pending.id)} variant="ghost">
                Discard
              </Btn>
              <Btn className="ml-auto" disabled={busy} onClick={() => onApprove([pending.id])} variant="primary">
                Approve
              </Btn>
            </div>
          </>
        ) : (
          <>
            <h4 className="text-[12px] font-medium text-muted-foreground">
              {thisRunning ? `A ${tool.name} run is running now` : action === "import" ? "Import saved output" : `Run on ${host.name}`}
            </h4>
            <div className="text-[12px] text-muted-foreground">
              {running
                ? "Prepare it now; it waits for approval, and once approved it starts when the running task ends."
                : "Prepare resolves the exact command and checks scope; nothing runs until the admin approves it."}
            </div>
            {!hostEnabled ? <div className="text-[12px] text-warn">{row.readiness[hostId]?.reason || "No host can take this run."}</div> : null}
            {error ? (
              <div className="text-[12px] text-serious" role="alert">
                {error}
              </div>
            ) : null}
            <div className="mt-auto flex gap-2">
              {thisRunning ? (
                <Btn onClick={() => onWatch(thisRunning.id)} variant="ghost">
                  Watch the running one
                </Btn>
              ) : null}
              <Btn className="ml-auto" disabled={busy || preparing || !hostEnabled} onClick={() => void prepare()} variant="primary">
                Prepare
              </Btn>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
