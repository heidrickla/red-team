import { Download, Pencil, RefreshCw, Trash2 } from "lucide-react";

import type { ExecutionNode, NodeStatus } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { cn } from "@/lib/utils";
import { Card } from "../settings/parts";
import { HealthBars } from "./HealthBars";

const STATUS: Record<NodeStatus, { label: string; tone: string }> = {
  ready: { label: "READY", tone: "text-ok border-ok/30 bg-ok/10" },
  mismatch: { label: "MISMATCH", tone: "text-warn border-warn/30 bg-warn/10" },
  unreachable: { label: "UNREACHABLE", tone: "text-serious border-serious/30 bg-serious/10" },
  disabled: { label: "DISABLED", tone: "text-subtle border-border bg-raised" },
  planned: { label: "NOT CHECKED", tone: "text-subtle border-border bg-raised" },
};

export function StatusBadge({ status }: { status: NodeStatus }) {
  const view = STATUS[status] ?? STATUS.planned;
  return (
    <span data-status={status} className={cn("inline-flex h-5 items-center rounded-full border px-2 text-[11px] font-medium tracking-wide", view.tone)}>
      {view.label}
    </span>
  );
}

function lastCheck(node: ExecutionNode): string {
  const at = node.health_history.at(-1)?.at ?? String(node.last_health_check?.checked_at ?? "");
  if (!at) return "never";
  const date = new Date(at);
  return Number.isNaN(date.getTime()) ? at : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function NodeCard({
  node,
  checking,
  onCheck,
  onEdit,
  onUpdate,
  onRemove,
}: {
  node: ExecutionNode;
  checking: boolean;
  onCheck: () => void;
  onEdit: () => void;
  onUpdate: () => void;
  onRemove: () => void;
}) {
  const history = node.health_history;
  const matched = Object.keys(node.available_tools ?? {}).length;
  const missing = (node.missing_tools ?? []).length;
  const passed = history.filter((entry) => entry.ok).length;

  return (
    <Card className="flex flex-col gap-3">
      <article aria-label={node.name} className="flex flex-col gap-3">
        <header className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 text-[15px] font-semibold">
              <span className="truncate">{node.name}</span>
              <StatusBadge status={node.status} />
            </h2>
            <p className="mt-0.5 font-mono text-[12px] wrap-anywhere text-muted-foreground">
              {node.id} · {node.username}@{node.address}:{node.port} · {node.os_label}
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap justify-end gap-2">
            <Button type="button" size="sm" variant="secondary" disabled={checking} onClick={onCheck} aria-label={`Check ${node.name} now`}>
              <RefreshCw className={cn("size-3.5", checking && "animate-spin")} aria-hidden="true" />
              {checking ? "Checking" : "Check now"}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={onEdit} aria-label={`Edit ${node.name}`}>
              <Pencil className="size-3.5" aria-hidden="true" />
              Edit
            </Button>
            <Button type="button" size="sm" variant={node.status === "mismatch" ? "default" : "outline"} onClick={onUpdate} aria-label={`Update ${node.name}`}>
              <Download className="size-3.5" aria-hidden="true" />
              Update
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={onRemove} aria-label={`Remove ${node.name}`}>
              <Trash2 className="size-3.5" aria-hidden="true" />
              Remove
            </Button>
          </div>
        </header>
        <HealthBars history={history} />
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[12px] md:grid-cols-4">
          <div>
            <dt className="text-subtle">Last check</dt>
            <dd>{lastCheck(node)}</dd>
          </div>
          <div>
            <dt className="text-subtle">Checks passed</dt>
            <dd>{history.length ? `${passed} of ${history.length}` : "none yet"}</dd>
          </div>
          <div>
            <dt className="text-subtle">Tools matched</dt>
            <dd>
              {matched}
              {missing ? <span className="text-subtle"> of {matched + missing}</span> : null}
            </dd>
          </div>
          <div>
            <dt className="text-subtle">Run user</dt>
            <dd className="font-mono">{node.run_user || "unknown"}</dd>
          </div>
        </dl>
        {missing ? (
          <p className="text-[12px] text-subtle">Missing: {node.missing_tools.join(", ")}. Update installs the versions this console expects.</p>
        ) : null}
      </article>
    </Card>
  );
}
