import {
  type ColumnDef,
  createSortedRowModel,
  flexRender,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_text,
  tableFeatures,
  useTable,
} from "@tanstack/react-table";
import { ChevronDown, ChevronUp } from "lucide-react";
import { useMemo, useState } from "react";

import { workflowCommand } from "@/api/client";
import type { Evidence, Finding, FindingCase, FindingRetest } from "@/api/types";
import { cn } from "@/lib/utils";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { Card, Empty, Pill, PrimaryButton, ScreenHeader, SeverityBadge } from "@/screens/report/shared";
import { checkpointActions, gateReason, severityRank, useAction } from "@/screens/report/lib";
import { type Label, type MappingLabels, mappingLabels, severityCounts } from "@/screens/findings/mappings";
import { CasePanel } from "@/screens/findings/CasePanel";
import { RetestPanel } from "@/screens/findings/RetestPanel";
import { useShell } from "@/shell/context";

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, text: sortFn_text },
});

function MappingGroup({ title, ids, known }: { title: string; ids: string[]; known: Label[] }) {
  return (
    <div>
      <h4 className="text-[12px] font-medium text-subtle">{title}</h4>
      {ids.length ? (
        <ul className="mt-1 flex flex-wrap gap-1.5">
          {ids.map((id) => {
            const label = known.find((item) => item.id === id);
            return (
              <li key={id}>
                <Pill>
                  <span className="font-mono">{id}</span>
                  {label ? <span className="ml-1.5">{label.name}</span> : <span className="ml-1.5 text-subtle">label unavailable</span>}
                </Pill>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="mt-1 text-[13px] text-muted-foreground">None mapped.</p>
      )}
    </div>
  );
}

function Detail({ finding, evidence, labels, cases, retests, onChanged }: { finding: Finding; evidence: Evidence[]; labels: MappingLabels; cases: FindingCase[]; retests: FindingRetest[]; onChanged: () => void }) {
  return (
    <Card aria-label="Finding detail" className="min-w-0 self-start">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <Pill>{finding.status}</Pill>
        <span className="font-mono text-[12px] text-subtle">{finding.id}</span>
      </div>
      <h2 className="mt-2 font-sans text-[16px] font-semibold tracking-normal text-foreground normal-case">{finding.title}</h2>
      <dl className="mt-3 space-y-3 text-[13px]">
        <div>
          <dt className="text-[12px] font-medium text-subtle">Summary</dt>
          <dd className="mt-0.5">{finding.summary || "Not written."}</dd>
        </div>
        <div>
          <dt className="text-[12px] font-medium text-subtle">Impact</dt>
          <dd className="mt-0.5">{finding.impact || "Not written."}</dd>
        </div>
        <div>
          <dt className="text-[12px] font-medium text-subtle">Remediation</dt>
          <dd className="mt-0.5">{finding.remediation || "Not written."}</dd>
        </div>
        {finding.reproduction_steps.length ? (
          <div>
            <dt className="text-[12px] font-medium text-subtle">Reproduction steps</dt>
            <dd>
              <ol className="mt-0.5 list-decimal pl-5">
                {finding.reproduction_steps.map((step, index) => (
                  <li key={index}>{step}</li>
                ))}
              </ol>
            </dd>
          </div>
        ) : null}
        {finding.retest_notes ? (
          <div>
            <dt className="text-[12px] font-medium text-subtle">Retest notes</dt>
            <dd className="mt-0.5">{finding.retest_notes}</dd>
          </div>
        ) : null}
        <div>
          <dt className="text-[12px] font-medium text-subtle">Evidence</dt>
          <dd>
            <ul className="mt-0.5 space-y-1">
              {finding.evidence_ids.map((id) => {
                const record = evidence.find((item) => item.id === id);
                return (
                  <li key={id} className={cn(!record && "text-serious")}>
                    <span className="font-mono text-[12px] text-subtle">{id}</span>{" "}
                    {record ? record.title : "Missing: this link points at no evidence record."}
                  </li>
                );
              })}
              {finding.evidence_ids.length ? null : <li className="text-serious">No evidence is linked.</li>}
            </ul>
          </dd>
        </div>
      </dl>
      <div className="mt-4 space-y-3 border-t border-border pt-3">
        <MappingGroup title="MITRE ATT&CK" ids={finding.attack_technique_ids} known={labels.attack} />
        <MappingGroup title="OWASP" ids={finding.owasp_category_ids} known={labels.owasp} />
        <MappingGroup title="CIS Controls" ids={finding.cis_control_ids} known={labels.cis} />
      </div>
      <RetestPanel finding={finding} retests={retests} onChanged={onChanged} />
      <CasePanel finding={finding} cases={cases} onChanged={onChanged} />
    </Card>
  );
}

const columns: ColumnDef<typeof features, Finding>[] = [
  {
    id: "severity",
    header: "Severity",
    accessorFn: (row) => severityRank(row.severity),
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
    sortUndefined: "last",
  },
  { id: "id", header: "ID", accessorFn: (row) => row.id, cell: ({ row }) => <span className="font-mono text-[12px] whitespace-nowrap text-subtle">{row.original.id}</span> },
  { id: "title", header: "Title", accessorFn: (row) => row.title, cell: ({ row }) => <span className="font-medium">{row.original.title}</span> },
  { id: "status", header: "Status", accessorFn: (row) => row.status, cell: ({ row }) => <Pill>{row.original.status}</Pill> },
  {
    id: "evidence",
    header: "Evidence",
    accessorFn: (row) => row.evidence_ids.length,
    cell: ({ row }) => <span className="tabular-nums">{row.original.evidence_ids.length}</span>,
  },
  {
    id: "mappings",
    header: "Mappings",
    accessorFn: (row) => row.attack_technique_ids.length + row.owasp_category_ids.length + row.cis_control_ids.length,
    cell: ({ row }) => (
      <span className="tabular-nums">
        {row.original.attack_technique_ids.length + row.original.owasp_category_ids.length + row.original.cis_control_ids.length}
      </span>
    ),
  },
];

export function FindingsScreen() {
  const { engagement } = useShell();
  const { data } = engagement;
  const { busy, run } = useAction();
  const [selectedId, setSelectedId] = useState("");
  const findings = useMemo(() => data?.engagement.findings ?? [], [data]);

  const table = useTable(
    {
      columns,
      data: findings,
      features,
      enableSortingRemoval: false,
      initialState: { sorting: [{ id: "severity", desc: true }] },
    },
    (state) => ({ sorting: state.sorting }),
  );

  if (!data) {
    return <ScreenHeader title="Findings" subtitle="Loading." />;
  }

  const blocked = gateReason(data);
  const rows = table.getRowModel().rows;
  const selected = findings.find((item) => item.id === selectedId) ?? rows[0]?.original;
  const counts = severityCounts(findings);
  const cased = new Set((data.engagement.finding_cases ?? []).flatMap((item) => item.member_ids));
  const defects = findings.filter((item) => !cased.has(item.id)).length + (data.engagement.finding_cases ?? []).length;
  const caseNote = (data.engagement.finding_cases ?? []).length ? ` ${defects} distinct ${defects === 1 ? "defect" : "defects"}.` : "";
  const checkpoint = checkpointActions(data, ["/review-findings", "/no-findings"]);

  return (
    <section aria-labelledby="screen-title">
      <ScreenHeader
        title="Findings"
        subtitle={
          findings.length
            ? `${findings.length} ${findings.length === 1 ? "finding" : "findings"}: ${counts.map(([level, count]) => `${count} ${level.toLowerCase()}`).join(", ")}.${caseNote}`
            : "No findings drafted."
        }
        actions={checkpoint.map((action, index) => (
          <PrimaryButton
            key={action.command}
            className={index ? "bg-transparent text-foreground ring-1 ring-border hover:bg-raised" : undefined}
            disabled={Boolean(busy) || Boolean(blocked)}
            title={blocked || undefined}
            onClick={() => void run("checkpoint", `${action.label} refused`, () => workflowCommand(action.command))}
          >
            {action.label}
          </PrimaryButton>
        ))}
      />
      {!selected ? (
        <Empty>Draft a finding from a piece of evidence; it appears here with its mappings.</Empty>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,460px)]">
          <div className="card min-w-0 self-start overflow-hidden rounded-card border border-border bg-card p-0">
            <Table aria-label="Findings">
              <TableHeader>
                {table.getHeaderGroups().map((group) => (
                  <TableRow key={group.id} className="hover:bg-transparent">
                    {group.headers.map((header) => {
                      const sorted = header.column.getIsSorted();
                      return (
                        <TableHead
                          key={header.id}
                          aria-sort={sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : "none"}
                          className="h-10"
                        >
                          <button
                            type="button"
                            onClick={header.column.getToggleSortingHandler()}
                            className="bare inline-flex cursor-pointer items-center gap-1 outline-none select-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {flexRender(header.column.columnDef.header, header.getContext())}
                            {sorted === "asc" ? <ChevronUp aria-hidden="true" className="size-3.5 opacity-70" /> : null}
                            {sorted === "desc" ? <ChevronDown aria-hidden="true" className="size-3.5 opacity-70" /> : null}
                          </button>
                        </TableHead>
                      );
                    })}
                  </TableRow>
                ))}
              </TableHeader>
              <TableBody>
                {rows.map((row) => (
                  <TableRow
                    key={row.id}
                    data-testid="finding-row"
                    data-finding-id={row.original.id}
                    aria-selected={row.original.id === selected.id}
                    tabIndex={0}
                    onClick={() => setSelectedId(row.original.id)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        setSelectedId(row.original.id);
                      }
                    }}
                    className={cn("cursor-pointer", row.original.id === selected.id && "bg-raised")}
                  >
                    {row.getAllCells().map((cell) => (
                      <TableCell key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          <Detail
            finding={selected}
            evidence={data.engagement.evidence}
            labels={mappingLabels(data)}
            cases={data.engagement.finding_cases ?? []}
            retests={data.engagement.finding_retests ?? []}
            onChanged={engagement.refresh}
          />
        </div>
      )}
    </section>
  );
}
