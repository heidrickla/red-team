import { Plus } from "lucide-react";
import { useState } from "react";

import { checkNode } from "@/api/client";
import type { ExecutionNode } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { useShell } from "@/shell/context";
import { Card, Page } from "../settings/parts";
import { messageOf } from "../settings/hooks";
import { NodeCard } from "./NodeCard";
import { NodeForm } from "./NodeForm";

type Editing = { kind: "add" } | { kind: "edit"; id: string } | null;

export function NodesScreen() {
  const { engagement, notify } = useShell();
  const [editing, setEditing] = useState<Editing>(null);
  const [checking, setChecking] = useState<string | null>(null);
  const nodes = engagement.data?.engagement.execution_nodes ?? [];
  const editNode = editing?.kind === "edit" ? nodes.find((node) => node.id === editing.id) : undefined;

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
        <Button type="button" size="sm" onClick={() => setEditing({ kind: "add" })} disabled={editing?.kind === "add"}>
          <Plus className="size-3.5" aria-hidden="true" />
          Add node
        </Button>
      }
    >
      {editing?.kind === "add" ? (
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
      {editNode ? (
        <NodeForm
          key={editNode.id}
          node={editNode}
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
