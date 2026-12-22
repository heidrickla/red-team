import { Plus } from "lucide-react";
import { useCallback, useState } from "react";

import { checkNode } from "@/api/client";
import type { ExecutionNode, NodeRemoved, NodeSetup } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { useShell } from "@/shell/context";
import { Card, Page } from "../settings/parts";
import { messageOf } from "../settings/hooks";
import { AddNode } from "./AddNode";
import { NodeCard } from "./NodeCard";
import { LeftCard, RemoveNode, SetupCard, UpdateNode } from "./NodeChanges";
import { NodeForm } from "./NodeForm";

type Editing = { kind: "add" | "byhand" } | { kind: "edit" | "update" | "remove"; id: string } | null;

export function NodesScreen() {
  const { engagement, notify, go } = useShell();
  const [editing, setEditing] = useState<Editing>(null);
  const [checking, setChecking] = useState<string | null>(null);
  const nodes = engagement.data?.engagement.execution_nodes ?? [];
  const [started, setStarted] = useState<NodeSetup | null>(null);
  const [dismissed, setDismissed] = useState("");
  const [removed, setRemoved] = useState<NodeRemoved | null>(null);
  // The payload names a setup started before this page was opened; one started here is polled and newer.
  const known = started ?? engagement.data?.node_setup ?? null;
  const job = known && known.started_at !== dismissed ? known : null;
  const running = job?.state === "running";
  const chosen = editing && "id" in editing ? nodes.find((node) => node.id === editing.id) : undefined;

  const refresh = engagement.refresh;
  const onJob = useCallback(
    (next: NodeSetup) => {
      setStarted(next);
      if (next.state === "running") return;
      refresh();
      // A machine that was registered has its own card now; one that was not keeps the form for another try.
      if (next.node_id) setEditing(null);
    },
    [refresh],
  );
  const begin = (next: NodeSetup) => {
    setStarted(next);
    setRemoved(null);
    if (next.kind === "update") setEditing(null);
  };

  const check = async (node: ExecutionNode) => {
    setChecking(node.id);
    try {
      const { node: checked, result } = await checkNode(node.id);
      notify({
        title: `${checked.name} checked`,
        body: result.ok ? `${Object.keys(result.available_tools).length} tools found.` : (result.warnings[0] ?? `Status ${checked.status}.`),
        tone: result.ok ? "info" : "error",
      });
    } catch (failure) {
      notify({ title: `${node.name} not checked`, body: messageOf(failure), tone: "error" });
    } finally {
      setChecking(null);
      engagement.refresh();
    }
  };

  return (
    <Page
      title="Nodes"
      subtitle="Hosts that run approved tools. Each card shows the last 30 health checks."
      actions={
        <Button type="button" size="sm" onClick={() => setEditing({ kind: "add" })} disabled={editing?.kind === "add" || running}>
          <Plus className="size-3.5" aria-hidden="true" />
          Add node
        </Button>
      }
    >
      {job ? <SetupCard job={job} onChange={onJob} onDismiss={() => setDismissed(job.started_at)} onSettings={() => go("/settings")} /> : null}
      {removed ? <LeftCard removed={removed} onDismiss={() => setRemoved(null)} /> : null}
      {editing?.kind === "add" ? (
        <AddNode
          hidden={running}
          onStarted={begin}
          onByHand={() => setEditing({ kind: "byhand" })}
          onCancel={() => setEditing(null)}
        />
      ) : null}
      {editing?.kind === "byhand" ? (
        <NodeForm
          key="add"
          onCancel={() => setEditing(null)}
          onSaved={(saved) => {
            setEditing(null);
            notify({ title: `${saved.name} added`, body: "Check it now to see which tools it has." });
            engagement.refresh();
          }}
        />
      ) : null}
      {editing?.kind === "update" && chosen ? <UpdateNode key={chosen.id} node={chosen} onStarted={begin} onCancel={() => setEditing(null)} /> : null}
      {editing?.kind === "remove" && chosen ? (
        <RemoveNode
          key={chosen.id}
          node={chosen}
          onCancel={() => setEditing(null)}
          onRemoved={(result) => {
            setEditing(null);
            setRemoved(result);
            engagement.refresh();
          }}
        />
      ) : null}
      {editing?.kind === "edit" && chosen ? (
        <NodeForm
          key={chosen.id}
          node={chosen}
          onCancel={() => setEditing(null)}
          onSaved={(saved) => {
            setEditing(null);
            notify({ title: `${saved.name} saved`, body: "A changed connection needs a new health check." });
            engagement.refresh();
          }}
        />
      ) : null}
      {nodes.length ? (
        <div className="grid gap-4 xl:grid-cols-2">
          {nodes.map((node) => (
            <NodeCard
              key={node.id}
              node={node}
              checking={checking === node.id}
              onCheck={() => void check(node)}
              onEdit={() => setEditing({ kind: "edit", id: node.id })}
              onUpdate={() => setEditing({ kind: "update", id: node.id })}
              onRemove={() => setEditing({ kind: "remove", id: node.id })}
            />
          ))}
        </div>
      ) : (
        <Card>
          <p className="text-[13px] text-muted-foreground">
            {engagement.data ? "No execution node is registered. Add one to run tools anywhere but the console host." : "Loading nodes."}
          </p>
        </Card>
      )}
    </Page>
  );
}
