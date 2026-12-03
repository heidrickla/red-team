import { useMemo, useState } from "react";

import { cn } from "@/lib/utils";

import type { Tool } from "@/api/types";
import { Input } from "@/libs/origin/ui/input";
import { useShell } from "@/shell/context";
import { Card, Page } from "../settings/parts";
import { controlClass } from "../settings/hooks";

function List({ title, items }: { title: string; items: readonly string[] }) {
  if (!items.length) {
    return null;
  }
  return (
    <div>
      <h4 className="mb-1 text-[12px] font-medium">{title}</h4>
      <ul className="list-disc space-y-0.5 pl-4 text-[12px] text-muted-foreground">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function ToolEntry({ tool, group }: { tool: Tool; group: string }) {
  return (
    <details className="card group rounded-card border border-border bg-card p-0" data-tool={tool.name}>
      <summary className="flex cursor-pointer list-none items-start gap-3 p-3">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[13px] font-medium">{tool.name}</span>
            <span className="rounded-full border border-border px-2 text-[11px] text-muted-foreground">{group}</span>
            <span className="rounded-full border border-border px-2 text-[11px] text-muted-foreground">risk: {tool.risk}</span>
            {tool.actions.map((action) => (
              <span key={action} className="rounded-full bg-raised px-2 text-[11px]">
                {action}
              </span>
            ))}
          </p>
          <p className="mt-1 text-[13px] text-muted-foreground">{tool.summary}</p>
        </div>
      </summary>
      <div className="grid gap-4 border-t border-border p-3 md:grid-cols-3">
        <List title="Prerequisites" items={tool.prerequisites} />
        <List title="Safety notes" items={tool.safety_notes} />
        <List title="Evidence outputs" items={tool.evidence_outputs} />
      </div>
    </details>
  );
}

export function LibraryScreen() {
  const { engagement } = useShell();
  const tools = useMemo(() => engagement.data?.tools ?? [], [engagement.data]);
  const groups = useMemo(() => engagement.data?.task_groups ?? [], [engagement.data]);
  const [search, setSearch] = useState("");
  const [group, setGroup] = useState("");

  // The task groups in their display order, each with the tools it lists that match the search.
  const byGroup = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const named = new Map(tools.map((tool) => [tool.name, tool]));
    return groups
      .filter((item) => !group || item.id === group)
      .map((item) => ({
        ...item,
        members: item.tools
          .flatMap((name) => named.get(name) ?? [])
          .filter((tool) => !needle || `${tool.name} ${tool.summary} ${item.label}`.toLowerCase().includes(needle)),
      }))
      .filter((item) => item.members.length);
  }, [tools, groups, search, group]);
  const shown = byGroup.reduce((sum, item) => sum + item.members.length, 0);

  return (
    <Page title="Library" subtitle="Reference for every tool in the catalog. Nothing here runs anything.">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="search"
          aria-label="Search the library"
          placeholder="Search tools"
          className="max-w-xs"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
        <select aria-label="Filter by group" className={cn(controlClass, "w-56")} value={group} onChange={(event) => setGroup(event.target.value)}>
          <option value="">All groups</option>
          {groups.map((item) => (
            <option key={item.id} value={item.id}>
              {item.label}
            </option>
          ))}
        </select>
        <p role="status" className="ml-auto text-[12px] text-subtle">
          {shown} of {tools.length} tools
        </p>
      </div>
      {byGroup.map((item) => (
        <section key={item.id} aria-label={item.label} className="flex flex-col gap-2">
          <h2 className="text-[13px] font-semibold text-muted-foreground">
            {item.label} <span className="font-normal text-subtle">({item.members.length})</span>
          </h2>
          {item.members.map((tool) => (
            <ToolEntry key={tool.name} tool={tool} group={item.label} />
          ))}
        </section>
      ))}
      {!shown ? (
        <Card>
          <p className="text-[13px] text-muted-foreground">{tools.length ? "No tool matches." : "Loading the catalog."}</p>
        </Card>
      ) : null}
    </Page>
  );
}
