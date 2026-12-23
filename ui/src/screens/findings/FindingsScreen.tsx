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
import { type MouseEvent, type RefObject, useEffect, useMemo, useRef, useState } from "react";

import { workflowCommand } from "@/api/client";
import type { CaseEvidenceContext, Evidence, Finding, FindingCase, FindingRetest } from "@/api/types";
import { cn } from "@/lib/utils";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { Card, Empty, FieldLabel, GhostButton, Pill, PrimaryButton, ScreenHeader, SeverityBadge, StatusPill } from "@/screens/report/shared";
import { checkpointActions, formatTime, gateReason, severityRank, useAction } from "@/screens/report/lib";
import { type Label, type MappingLabels, mappingLabels, severityCounts } from "@/screens/findings/mappings";
import { CasePanel } from "@/screens/findings/CasePanel";
import { RetestPanel } from "@/screens/findings/RetestPanel";
import {
  latestRetest,
  REMEDIATION_GROUPS,
  type RemediationGroup,
  remediationCounts,
  remediationGroup,
  remediationLabel,
  statusMeaning,
} from "@/screens/findings/status";
import { loadFindingsView, saveFindingsView, type StatusFilter } from "@/screens/findings/view";
import {
  backToReport,
  cameFromReport,
  findingFromHash,
  findingHref,
  hasReportPlace,
  plainClick,
  prefersReducedMotion,
  replaceFindingHash,
} from "@/screens/report/reading";
import { useShell } from "@/shell/context";

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, text: sortFn_text },
});

function MappingGroup({ title, ids, known }: { title: string; ids: string[]; known: Label[] }) {
  return (
    <div>
      <FieldLabel as="h4">{title}</FieldLabel>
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

/** The finding's remediation state in words: its status, what that means, and the newest retest. */
function RemediationState({ finding, retests }: { finding: Finding; retests: FindingRetest[] }) {
  const group = remediationGroup(finding.status);
  const retest = latestRetest(finding.id, retests);
  return (
    <section aria-labelledby="finding-remediation" className="mt-3 rounded-button border border-border bg-raised/40 p-3">
      <FieldLabel as="h3">
        <span id="finding-remediation">Remediation status</span>
      </FieldLabel>
      <p className="mt-1.5 flex flex-wrap items-center gap-2 text-[13.5px]">
        <StatusPill status={finding.status} />
        <span className="font-medium">{remediationLabel(group)}.</span>
        <span className="text-muted-foreground">{statusMeaning(finding.status)}</span>
      </p>
      <p className="mt-1.5 text-[13px] text-muted-foreground">
        {retest ? (
          <>
            Last retest {formatTime(retest.created_at)}: <span className="font-medium text-foreground">{retest.verdict}</span>. {retest.summary}
          </>
        ) : (
          "No retest recorded."
        )}
      </p>
    </section>
  );
}

function Detail({
  finding,
  evidence,
  labels,
  cases,
  caseEvidence,
  retests,
  onChanged,
  headingRef,
  onBackToList,
}: {
  finding: Finding;
  evidence: Evidence[];
  labels: MappingLabels;
  cases: FindingCase[];
  caseEvidence?: Record<string, CaseEvidenceContext>;
  retests: FindingRetest[];
  onChanged: () => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
  onBackToList: () => void;
}) {
  return (
    <Card aria-label="Finding detail" className="min-w-0 self-start">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <StatusPill status={finding.status} />
        <span className="font-mono text-[12px] text-subtle">{finding.id}</span>
        <button type="button" className="bare ml-auto rounded-sm text-[12.5px] text-primary underline-offset-4 hover:underline xl:hidden" onClick={onBackToList}>
          Back to the list
        </button>
      </div>
      <h2
        ref={headingRef}
        tabIndex={-1}
        className="mt-2 scroll-mt-24 font-sans text-[17px] leading-snug font-semibold tracking-normal text-foreground normal-case focus:outline-none focus-visible:outline-2"
      >
        {finding.title}
      </h2>
      <RemediationState finding={finding} retests={retests} />
      <dl className="mt-4 space-y-3 text-[13.5px] leading-relaxed">
        <div>
          <FieldLabel>Summary</FieldLabel>
          <dd className="mt-0.5">{finding.summary || "Not written."}</dd>
        </div>
        <div>
          <FieldLabel>Impact</FieldLabel>
          <dd className="mt-0.5">{finding.impact || "Not written."}</dd>
        </div>
        <div>
          <FieldLabel>Remediation</FieldLabel>
          <dd className="mt-0.5">{finding.remediation || "Not written."}</dd>
        </div>
        {finding.reproduction_steps.length ? (
          <div>
            <FieldLabel>Reproduction steps</FieldLabel>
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
            <FieldLabel>Retest notes</FieldLabel>
            <dd className="mt-0.5">{finding.retest_notes}</dd>
          </div>
        ) : null}
        <div>
          <FieldLabel>Evidence</FieldLabel>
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
      <CasePanel finding={finding} cases={cases} caseEvidence={caseEvidence} onChanged={onChanged} />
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
  { id: "status", header: "Status", accessorFn: (row) => row.status, cell: ({ row }) => <StatusPill status={row.original.status} /> },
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

const COLUMN_LABELS: Record<string, string> = { severity: "Severity", id: "ID", title: "Title", status: "Status", evidence: "Evidence", mappings: "Mappings" };

/** Whether the detail sits under the table (one column, below the xl breakpoint) rather than beside it. */
function stacked(): boolean {
  return typeof window.matchMedia === "function" && !window.matchMedia("(min-width: 1280px)").matches;
}

export function FindingsScreen() {
  const { engagement, go } = useShell();
  const { data } = engagement;
  const { busy, run } = useAction();
  // The finding the URL names (a link from the report) is the first one shown.
  const [arrival] = useState(() => findingFromHash());
  const [selectedId, setSelectedId] = useState(arrival);
  // The remembered sort and filter, except that a finding named by the URL is never hidden by the filter.
  const [view, setView] = useState(() => {
    const remembered = loadFindingsView();
    const named = data?.engagement.findings.find((item) => item.id === arrival);
    return named && remembered.filter !== "all" && remediationGroup(named.status) !== remembered.filter ? { ...remembered, filter: "all" as const } : remembered;
  });
  const findings = useMemo(() => data?.engagement.findings ?? [], [data]);
  const [fromReport] = useState(() => cameFromReport() || hasReportPlace());
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusPending = useRef(Boolean(arrival));

  const filter: StatusFilter = view.filter;
  const visible = useMemo(() => (filter === "all" ? findings : findings.filter((item) => remediationGroup(item.status) === filter)), [findings, filter]);

  const changeView = (next: Partial<typeof view>) =>
    setView((current) => {
      const value = { ...current, ...next };
      saveFindingsView(value);
      return value;
    });

  const table = useTable(
    {
      columns,
      data: visible,
      features,
      enableSortingRemoval: false,
      state: { sorting: view.sorting },
      onSortingChange: (updater) => changeView({ sorting: typeof updater === "function" ? updater(view.sorting) : updater }),
    },
    (state) => ({ sorting: state.sorting }),
  );

  const rows = table.getRowModel().rows;
  const selected = visible.find((item) => item.id === selectedId) ?? rows[0]?.original;

  const revealDetail = () => {
    const heading = headingRef.current;
    if (!heading) {
      return;
    }
    if (stacked()) {
      heading.scrollIntoView({ block: "start", behavior: prefersReducedMotion() ? "auto" : "smooth" });
    } else {
      window.scrollTo({ top: 0, behavior: "instant" });
    }
    heading.focus({ preventScroll: true });
  };

  // Arriving from a report link: the detail heading takes focus, so the status is the next thing read.
  const loaded = Boolean(data && selected);
  useEffect(() => {
    if (loaded && focusPending.current) {
      focusPending.current = false;
      revealDetail();
    }
  });

  if (!data) {
    return <ScreenHeader title="Findings" subtitle="Loading." />;
  }

  const select = (id: string, reveal: boolean) => {
    setSelectedId(id);
    replaceFindingHash(id);
    if (reveal && stacked()) {
      focusPending.current = true;
    }
  };

  const backToList = () => {
    if (!selected) {
      return;
    }
    const link = Array.from(document.querySelectorAll<HTMLElement>("[data-finding-link]")).find((item) => item.dataset.findingLink === selected.id);
    link?.scrollIntoView({ block: "center", behavior: prefersReducedMotion() ? "auto" : "smooth" });
    link?.focus({ preventScroll: true });
  };

  const blocked = gateReason(data);
  const counts = severityCounts(findings);
  const groupCounts = remediationCounts(findings);
  const cased = new Set((data.engagement.finding_cases ?? []).flatMap((item) => item.member_ids));
  const defects = findings.filter((item) => !cased.has(item.id)).length + (data.engagement.finding_cases ?? []).length;
  const caseNote = (data.engagement.finding_cases ?? []).length ? ` ${defects} distinct ${defects === 1 ? "defect" : "defects"}.` : "";
  const checkpoint = checkpointActions(data, ["/review-findings", "/no-findings"]);
  const filters: Array<{ id: StatusFilter; label: string; count: number }> = [
    { id: "all", label: "All", count: findings.length },
    ...REMEDIATION_GROUPS.map((group) => ({ id: group.id as RemediationGroup, label: group.label, count: groupCounts[group.id] })),
  ];

  return (
    <section aria-labelledby="screen-title">
      {fromReport ? (
        <a
          href="/report"
          className="mb-3 inline-flex items-center rounded-sm font-mono text-[12px] font-semibold tracking-[.12em] text-primary uppercase underline-offset-4 hover:underline"
          onClick={(event: MouseEvent<HTMLAnchorElement>) => {
            if (plainClick(event)) {
              event.preventDefault();
              backToReport(go);
            }
          }}
        >
          Back to report
        </a>
      ) : null}
      <ScreenHeader
        title="Findings"
        subtitle={
          findings.length
            ? `${findings.length} ${findings.length === 1 ? "finding" : "findings"}: ${counts.map(([level, count]) => `${count} ${level.toLowerCase()}`).join(", ")}.${caseNote}`
            : "No findings drafted."
        }
        actions={checkpoint.map((action, index) =>
          index ? (
            <GhostButton
              key={action.command}
              disabled={Boolean(busy) || Boolean(blocked)}
              title={blocked || undefined}
              onClick={() => void run("checkpoint", `${action.label} refused`, () => workflowCommand(action.command))}
            >
              {action.label}
            </GhostButton>
          ) : (
            <PrimaryButton
              key={action.command}
              disabled={Boolean(busy) || Boolean(blocked)}
              title={blocked || undefined}
              onClick={() => void run("checkpoint", `${action.label} refused`, () => workflowCommand(action.command))}
            >
              {action.label}
            </PrimaryButton>
          ),
        )}
      />
      {!findings.length ? (
        <Empty>Draft a finding from a piece of evidence; it appears here with its mappings.</Empty>
      ) : (
        <>
          <div role="group" aria-label="Show findings by remediation status" className="chips mb-3 flex flex-wrap gap-2">
            {filters.map((item) => (
              <button key={item.id} type="button" aria-pressed={filter === item.id} onClick={() => changeView({ filter: item.id })}>
                {item.label} ({item.count})
              </button>
            ))}
          </div>
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,460px)]">
            <div className="card min-w-0 self-start overflow-hidden rounded-card border border-border bg-card p-0">
              {rows.length ? (
                <Table aria-label="Findings" className="reflow-findings">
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
                                className="bare inline-flex cursor-pointer items-center gap-1 rounded-sm select-none"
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
                    {rows.map((row) => {
                      const isSelected = selected?.id === row.original.id;
                      return (
                        <TableRow
                          key={row.id}
                          data-testid="finding-row"
                          data-finding-id={row.original.id}
                          aria-current={isSelected ? "true" : undefined}
                          onClick={() => select(row.original.id, true)}
                          className={cn("cursor-pointer", isSelected && "bg-raised shadow-[inset_3px_0_0_var(--cyan)]")}
                        >
                          {row.getAllCells().map((cell) => (
                            <TableCell key={cell.id} data-l={COLUMN_LABELS[cell.column.id]} data-col={cell.column.id}>
                              {cell.column.id === "title" ? (
                                <a
                                  href={findingHref(row.original.id)}
                                  data-finding-link={row.original.id}
                                  className="rounded-sm font-medium text-foreground underline-offset-4 hover:text-primary hover:underline"
                                  onClick={(event: MouseEvent<HTMLAnchorElement>) => {
                                    event.stopPropagation();
                                    if (plainClick(event)) {
                                      event.preventDefault();
                                      select(row.original.id, true);
                                    }
                                  }}
                                >
                                  {row.original.title}
                                  {isSelected ? <span className="sr-only"> (shown in the detail)</span> : null}
                                </a>
                              ) : (
                                flexRender(cell.column.columnDef.cell, cell.getContext())
                              )}
                            </TableCell>
                          ))}
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              ) : (
                <p className="p-4 text-[13px] text-muted-foreground">No finding has this status. Choose All to see every finding.</p>
              )}
            </div>
            {selected ? (
              <Detail
                finding={selected}
                evidence={data.engagement.evidence}
                labels={mappingLabels(data)}
                cases={data.engagement.finding_cases ?? []}
                caseEvidence={data.case_evidence}
                retests={data.engagement.finding_retests ?? []}
                onChanged={engagement.refresh}
                headingRef={headingRef}
                onBackToList={backToList}
              />
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}
