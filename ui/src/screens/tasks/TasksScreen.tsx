// The home screen (F6): summary strip, approval cards, filter bar and the grouped task list.
import type { RowSelectionState } from "@tanstack/react-table";
import { Search } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { approveRuns, checkNode, discardRun, prepareTool } from "@/api/client";
import type { EngagementPayload, ToolAction } from "@/api/types";
import { formErrors, formValues, initialValues } from "@/fields";
import type { FieldContext, FieldSpec } from "@/fields/types";
import { useShell } from "@/shell/context";
import { currentRun } from "@/shell/derive";

import { ApprovalCards } from "./ApprovalCards";
import { buildRows, CONSOLE_HOST, FILTERS, hostsOf, matchesFilter, matchesSearch, summarize, type TaskFilter, type TaskRow } from "./model";
import { Btn } from "./parts";
import { RowForm } from "./RowForm";
import { SummaryStrip } from "./SummaryStrip";
import { TaskTable } from "./TaskTable";

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The clock for ages and elapsed times: every second while a run is live, else every half minute. */
function useNow(fast: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), fast ? 1_000 : 30_000);
    return () => clearInterval(timer);
  }, [fast]);
  return now;
}

function fieldContext(payload: EngagementPayload, hostLabel: string, dataRoot: string): FieldContext {
  return {
    workingTarget: payload.working_target,
    allowedAssets: payload.engagement.rules_of_engagement.allowed_assets,
    assets: [],
    runs: [],
    nodeDataRoot: dataRoot,
    hostLabel,
  };
}

export function TasksScreen() {
  const { engagement, go, notify } = useShell();
  const payload = engagement.data;
  if (!payload) {
    return (
      <section aria-labelledby="screen-title">
        <h1 className="text-[20px] font-semibold" id="screen-title">
          Tasks
        </h1>
        <p className="mt-0.5 text-muted-foreground">{engagement.error ? message(engagement.error) : "Loading the engagement."}</p>
      </section>
    );
  }
  return <Tasks go={go} notify={notify} payload={payload} refresh={engagement.refresh} />;
}

interface TasksProps {
  payload: EngagementPayload;
  refresh: () => void;
  go: (path: string) => void;
  notify: ReturnType<typeof useShell>["notify"];
}

function Tasks({ payload, refresh, go, notify }: TasksProps) {
  const running = currentRun(payload.tool_runs);
  const now = useNow(Boolean(running));
  const hosts = useMemo(() => hostsOf(payload), [payload]);
  const rows = useMemo(() => buildRows(payload, now), [payload, now]);
  const summary = useMemo(() => summarize(payload, rows), [payload, rows]);
  const pending = useMemo(
    () =>
      payload.tool_runs
        .filter((run) => run.status === "pending")
        .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at)),
    [payload],
  );

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<TaskFilter>("all");
  const [selection, setSelection] = useState<RowSelectionState>({});
  const [openRow, setOpenRow] = useState("");
  const [busy, setBusy] = useState(false);

  const counts = useMemo(() => {
    const searched = rows.filter((row) => matchesSearch(row, search));
    return Object.fromEntries(FILTERS.map((item) => [item.id, searched.filter((row) => matchesFilter(row, item.id)).length])) as Record<
      TaskFilter,
      number
    >;
  }, [rows, search]);
  const selected = rows.filter((row) => selection[row.id] && row.runHosts.length > 0);

  const act = useCallback(
    async (work: () => Promise<void>, refusal: string) => {
      setBusy(true);
      try {
        await work();
      } catch (failure) {
        notify({ title: refusal, body: message(failure), tone: "error" });
      } finally {
        setBusy(false);
        refresh();
      }
    },
    [notify, refresh],
  );

  const approve = useCallback(
    (ids: string[]) =>
      void act(async () => {
        const jobs = await approveRuns(ids);
        const started = jobs.filter((job) => job.status === "running").map((job) => job.tool);
        const queued = jobs.length - started.length;
        notify({
          title: ids.length === 1 ? "Run approved" : `${ids.length} runs approved`,
          body: [started.length ? `${started.join(", ")} started` : "", queued ? `${queued} queued behind the running one` : ""]
            .filter(Boolean)
            .join("; "),
        });
      }, "Approval refused"),
    [act, notify],
  );

  const discard = useCallback(
    (id: string) =>
      void act(async () => {
        const job = await discardRun(id);
        notify({ title: `${job.tool} discarded`, body: "The prepared run will not start." });
      }, "Discard refused"),
    [act, notify],
  );

  const prepare = useCallback(
    async (tool: string, action: ToolAction, options: Record<string, string>, nodeId: string) => {
      await prepareTool(tool, action, options, nodeId);
      notify({ title: `${tool} prepared`, body: "It waits for the admin's approval." });
      refresh();
    },
    [notify, refresh],
  );

  const prepareSelected = () =>
    void act(async () => {
      const prepared: string[] = [];
      const skipped: string[] = [];
      for (const row of selected) {
        const tool = row.tool!;
        const hostId = row.runHosts[0];
        const host = hosts.find((item) => item.id === hostId);
        const fields = (tool.runtime.fields.run ?? []) as FieldSpec[];
        const context = fieldContext(payload, host?.name ?? "", host?.node?.data_root ?? "");
        const state = initialValues(fields, context);
        if (Object.keys(formErrors(fields, state, context)).length) {
          skipped.push(tool.name);
          continue;
        }
        try {
          await prepareTool(tool.name, "run", formValues(fields, state, context), hostId === CONSOLE_HOST ? "" : hostId);
          prepared.push(tool.name);
        } catch (failure) {
          skipped.push(`${tool.name} (${message(failure)})`);
        }
      }
      setSelection({});
      notify({
        title: `${prepared.length} prepared`,
        body: [
          prepared.length ? `${prepared.join(", ")} wait for approval` : "",
          skipped.length ? `Not prepared, open its form: ${skipped.join(", ")}` : "",
        ]
          .filter(Boolean)
          .join(". "),
        tone: skipped.length && !prepared.length ? "error" : "info",
      });
    }, "Prepare selected refused");

  const checkHosts = () =>
    void act(async () => {
      const nodes = payload.engagement.execution_nodes;
      if (!nodes.length) {
        notify({ title: "No nodes to check", body: "Only the console host is configured; add an execution node under Nodes." });
        return;
      }
      for (const node of nodes) {
        await checkNode(node.id);
      }
      notify({ title: "Hosts checked", body: `${nodes.length} node${nodes.length === 1 ? "" : "s"} checked` });
    }, "Host check refused");

  const toggleRow = useCallback((id: string) => setOpenRow((current) => (current === id ? "" : id)), []);

  const renderAction = useCallback(
    (row: TaskRow) => {
      if (row.kind === "checkpoint") {
        const review = row.state.kind === "ready" || row.state.kind === "stale";
        const done = row.state.kind === "done";
        return (
          <Btn disabled={!review && !done} onClick={() => go(row.checkpoint!.path)} variant={review ? "primary" : "ghost"}>
            {review ? "Review" : "Open"}
          </Btn>
        );
      }
      const run = row.run;
      if (run && (run.status === "running" || run.status === "paused")) {
        return (
          <Btn onClick={() => go(`/runs/${encodeURIComponent(run.id)}`)} variant="raised">
            Watch
          </Btn>
        );
      }
      if (run?.status === "pending") {
        return (
          <Btn disabled={busy} onClick={() => approve([run.id])} variant="primary">
            Approve
          </Btn>
        );
      }
      if (row.needsInstall && !row.canImport) {
        return (
          <Btn onClick={() => toggleRow(row.id)} variant="ghost">
            How to install
          </Btn>
        );
      }
      return (
        <Btn onClick={() => toggleRow(row.id)} variant="raised">
          {row.runHosts.length ? "Run" : "Import"}
        </Btn>
      );
    },
    [approve, busy, go, toggleRow],
  );

  const renderForm = useCallback(
    (row: TaskRow) => (
      <RowForm
        busy={busy}
        hosts={hosts}
        now={now}
        onApprove={approve}
        onDiscard={discard}
        onPrepare={prepare}
        onWatch={(id) => go(`/runs/${encodeURIComponent(id)}`)}
        payload={payload}
        row={row}
        running={running}
      />
    ),
    [approve, busy, discard, go, hosts, now, payload, prepare, running],
  );

  return (
    <section aria-labelledby="screen-title">
      <h1 className="sr-only" id="screen-title">
        Tasks
      </h1>
      <SummaryStrip now={now} summary={summary} />
      <ApprovalCards
        busy={busy}
        hosts={hosts}
        now={now}
        onApprove={approve}
        onDiscard={discard}
        groups={payload.task_groups}
        runs={pending}
        running={running}
      />
      <div className="mb-3 flex items-center gap-2">
        <label className="flex h-8 w-[260px] items-center gap-2 rounded-button border border-border px-2.5 text-[13px] text-subtle focus-within:border-ring">
          <Search aria-hidden className="size-4 flex-none" />
          <input
            aria-label="Find a task or tool"
            className="min-w-0 flex-1 bg-transparent text-foreground outline-none placeholder:text-subtle"
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Find a task or tool"
            type="search"
            value={search}
          />
        </label>
        <div aria-label="Filter tasks" className="chips" role="group">
          {FILTERS.map((item) => (
            <button
              aria-pressed={filter === item.id}
              key={item.id}
              onClick={() => setFilter(item.id)}
              type="button"
            >
              {item.label}
              <em className="n not-italic">{counts[item.id]}</em>
            </button>
          ))}
        </div>
        <div className="ml-auto flex gap-2">
          <Btn disabled={busy || selected.length === 0} onClick={prepareSelected} variant="raised">
            Prepare selected{selected.length ? ` (${selected.length})` : ""}
          </Btn>
          <Btn disabled={busy} onClick={checkHosts} variant="ghost">
            Check hosts
          </Btn>
        </div>
      </div>
      <TaskTable
        groups={payload.task_groups}
        hosts={hosts}
        onOpenCheckpoint={(row) => {
          if (row.state.kind !== "waiting") go(row.checkpoint!.path);
        }}
        onSelectionChange={setSelection}
        onToggleRow={toggleRow}
        openRow={openRow}
        query={{ search, filter }}
        renderAction={renderAction}
        renderForm={renderForm}
        rows={rows}
        selection={selection}
      />
    </section>
  );
}
