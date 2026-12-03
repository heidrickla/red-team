// The grouped task list on TanStack Table: search and the four filters as its global filter, row selection
// for Prepare selected, and row expansion for the inline form. Group headers follow the payload's task_groups.
import {
  type ColumnDef,
  columnFilteringFeature,
  createFilteredRowModel,
  type FilterFn,
  flexRender,
  globalFilteringFeature,
  type Row,
  type RowSelectionState,
  rowExpandingFeature,
  rowSelectionFeature,
  tableFeatures,
  useTable,
} from "@tanstack/react-table";
import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, type MouseEvent, type ReactNode, useMemo } from "react";

import type { TaskGroup } from "@/api/types";
import { Checkbox } from "@/libs/origin/ui/checkbox";
import { cn } from "@/lib/utils";

import { colourOf, type Host, matchesFilter, matchesSearch, type TaskFilter, type TaskRow } from "./model";
import { Dot, HostCell, ResultPill, StateCell } from "./parts";

const features = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  filteredRowModel: createFilteredRowModel(),
  rowSelectionFeature,
  rowExpandingFeature,
});

type Features = typeof features;

export interface TableQuery {
  search: string;
  filter: TaskFilter;
}

const queryFilter: FilterFn<Features, TaskRow> = (row, _columnId, query: TableQuery) =>
  matchesFilter(row.original, query.filter) && matchesSearch(row.original, query.search);

const DOT: Record<ReturnType<typeof colourOf>, string> = {
  serious: "bg-serious",
  attention: "bg-warn",
  ok: "bg-ok",
  info: "bg-subtle",
};

export interface TaskTableProps {
  rows: TaskRow[];
  groups: TaskGroup[];
  hosts: Host[];
  query: TableQuery;
  selection: RowSelectionState;
  onSelectionChange: (next: RowSelectionState) => void;
  /** The row whose form is open, by row id. */
  openRow: string;
  onToggleRow: (id: string) => void;
  /** Renders the inline form under an open tool row. */
  renderForm: (row: TaskRow) => ReactNode;
  renderAction: (row: TaskRow) => ReactNode;
  onOpenCheckpoint: (row: TaskRow) => void;
}

function stop(event: MouseEvent) {
  event.stopPropagation();
}

export function TaskTable({
  rows,
  groups,
  hosts,
  query,
  selection,
  onSelectionChange,
  openRow,
  onToggleRow,
  renderForm,
  renderAction,
  onOpenCheckpoint,
}: TaskTableProps) {
  const columns = useMemo<ColumnDef<Features, TaskRow>[]>(
    () => [
      {
        id: "select",
        header: () => <span className="sr-only">Select</span>,
        cell: ({ row }) =>
          row.getCanSelect() ? (
            <Checkbox
              aria-label={`Select ${row.original.name}`}
              checked={row.getIsSelected()}
              onCheckedChange={(value) => row.toggleSelected(value === true)}
              onClick={stop}
              className="p-0"
            />
          ) : null,
      },
      {
        id: "task",
        accessorFn: (row) => row.name,
        header: () => "Task",
        cell: ({ row }) => (
          <span className="flex min-w-0 items-baseline">
            <span className={cn("font-semibold", row.original.kind === "tool" && "font-mono text-[13px]")}>{row.original.name}</span>
            <span className="ml-2.5 truncate text-[12.5px] text-muted-foreground">{row.original.summary}</span>
          </span>
        ),
      },
      ...hosts.map<ColumnDef<Features, TaskRow>>((host) => ({
        id: `host:${host.id}`,
        header: () => (
          <span className="block font-sans leading-tight tracking-normal normal-case">
            <b className="block truncate font-medium text-muted-foreground">{host.name}</b>
            <small className="block truncate text-[11px] font-normal text-subtle">{host.detail}</small>
          </span>
        ),
        cell: ({ row }) => <HostCell readiness={row.original.readiness[host.id]} />,
      })),
      {
        id: "state",
        header: () => "State",
        cell: ({ row }) => <StateCell state={row.original.state} />,
      },
      {
        id: "result",
        header: () => "Result",
        cell: ({ row }) => <ResultPill result={row.original.result} />,
      },
      {
        id: "action",
        header: () => <span className="sr-only">Action</span>,
        cell: ({ row }) => (
          <span className="flex justify-end" onClick={stop}>
            {renderAction(row.original)}
          </span>
        ),
      },
      {
        id: "chevron",
        header: () => null,
        cell: ({ row }) =>
          row.original.id === openRow ? (
            <ChevronDown aria-hidden className="size-4 text-subtle" />
          ) : (
            <ChevronRight aria-hidden className="size-4 text-subtle" />
          ),
      },
    ],
    [hosts, openRow, renderAction],
  );

  const table = useTable(
    {
      features,
      columns,
      data: rows,
      getRowId: (row) => row.id,
      state: { globalFilter: query, rowSelection: selection, expanded: openRow ? { [openRow]: true } : {} },
      globalFilterFn: queryFilter,
      getColumnCanGlobalFilter: (column) => column.id === "task",
      enableRowSelection: (row: Row<Features, TaskRow>) => row.original.kind === "tool" && row.original.runHosts.length > 0,
      onRowSelectionChange: (updater) => onSelectionChange(typeof updater === "function" ? updater(selection) : updater),
      getRowCanExpand: (row: Row<Features, TaskRow>) => row.original.kind === "tool",
      autoResetExpanded: false,
    },
    (state) => state,
  );

  const visible = table.getRowModel().rows;
  const width = hosts.length ? `${Math.max(7, Math.min(10, 36 / hosts.length))}%` : "0";
  const span = 6 + hosts.length;

  return (
    <div className="card overflow-hidden rounded-card border border-border bg-card p-0">
      <table className="w-full table-fixed border-collapse text-[13.5px]">
        <colgroup>
          <col className="w-9" />
          <col />
          {hosts.map((host) => (
            <col key={host.id} style={{ width }} />
          ))}
          <col className="w-[12%]" />
          <col className="w-[17%]" />
          <col className="w-[132px]" />
          <col className="w-7" />
        </colgroup>
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => (
                <th
                  className="h-9 whitespace-nowrap border-b border-border px-3 text-left text-[11px] font-medium tracking-[.1em] text-subtle"
                  key={header.id}
                  scope="col"
                >
                  {flexRender(header.column.columnDef.header, header.getContext())}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {groups.map((group) => {
            const members = visible.filter((row) => row.original.group === group.id);
            if (!members.length) {
              return null;
            }
            const all = rows.filter((row) => row.group === group.id);
            const done = all.filter((row) => row.state.kind === "done").length;
            return (
              <Fragment key={group.id}>
                <tr aria-label={group.label} data-group={group.id}>
                  <td className="h-10 border-b border-border bg-page px-3 text-[13px]" colSpan={span}>
                    <b className="font-semibold">{group.label}</b>
                    <span className="ml-2.5 text-[12px] text-subtle">
                      {all.length} task{all.length === 1 ? "" : "s"}, {done} done
                    </span>
                    <span className="ml-2.5 inline-flex gap-1 align-middle">
                      {all
                        .filter((row) => row.result)
                        .map((row) => (
                          <Dot className={DOT[colourOf(row.result!.level)]} key={row.id} />
                        ))}
                    </span>
                  </td>
                </tr>
                {members.map((row) => {
                  const open = row.getIsExpanded();
                  return (
                    <Fragment key={row.id}>
                      <tr
                        aria-expanded={row.original.kind === "tool" ? open : undefined}
                        className={cn("cursor-pointer hover:bg-primary/[0.035]", open && "bg-primary/[0.05]")}
                        data-row={row.original.name}
                        data-state={row.getIsSelected() ? "selected" : undefined}
                        onClick={() => (row.original.kind === "tool" ? onToggleRow(row.id) : onOpenCheckpoint(row.original))}
                      >
                        {row.getAllCells().map((cell) => (
                          <td
                            className={cn(
                              "h-11 overflow-hidden text-ellipsis whitespace-nowrap border-b border-border px-3 align-middle",
                              open && "border-b-transparent",
                              cell.column.id === "chevron" && "overflow-visible pl-0 pr-2",
                              cell.column.id === "action" && "overflow-visible pl-0",
                            )}
                            key={cell.id}
                          >
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                      {open ? (
                        <tr>
                          <td className="border-b border-border bg-primary/[0.05] px-3 pb-3.5" colSpan={span}>
                            {renderForm(row.original)}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })}
              </Fragment>
            );
          })}
          {visible.length === 0 ? (
            <tr>
              <td className="h-16 px-3 text-center text-[13px] text-muted-foreground" colSpan={span}>
                No task matches this search and filter.
              </td>
            </tr>
          ) : null}
        </tbody>
      </table>
    </div>
  );
}

