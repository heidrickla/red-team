import { AnimatePresence } from "motion/react";
import { Download, FilePlus2 } from "lucide-react";
import { useMemo, useState } from "react";

import { saveWorkflowCard, toolFileUrl, workflowCommand } from "@/api/client";
import type { Evidence, Severity } from "@/api/types";
import { AnimatedListItem } from "@/components/vendor/animated-list/animated-list";
import { cn } from "@/lib/utils";
import { Card, Empty, GhostButton, Pill, PrimaryButton, ScreenHeader } from "@/screens/report/shared";
import { checkpointActions, formatTime, gateReason, newestFirst, SEVERITY_ORDER, useAction } from "@/screens/report/lib";
import { artifactsFor, linkOf } from "@/screens/evidence/link";
import { useShell } from "@/shell/context";

interface DraftFormProps {
  evidence: Evidence;
  busy: boolean;
  onSave: (title: string, severity: Severity) => void;
  onCancel: () => void;
}

function DraftForm({ evidence, busy, onSave, onCancel }: DraftFormProps) {
  const [title, setTitle] = useState(evidence.title);
  const [severity, setSeverity] = useState<Severity>("Medium");
  return (
    <form
      aria-label="Draft finding"
      className="mt-3 grid gap-3 rounded-lg border border-border bg-page p-3 sm:grid-cols-[1fr_140px]"
      onSubmit={(event) => {
        event.preventDefault();
        onSave(title.trim(), severity);
      }}
    >
      <label className="grid gap-1 text-[12px] text-muted-foreground">
        Finding title
        <input
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          required
          className="h-8 rounded-button border border-border bg-card px-2 text-[13px] text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
      </label>
      <label className="grid gap-1 text-[12px] text-muted-foreground">
        Severity
        <select
          value={severity}
          onChange={(event) => setSeverity(event.target.value as Severity)}
          className="h-8 rounded-button border border-border bg-card px-2 text-[13px] text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {SEVERITY_ORDER.map((level) => (
            <option key={level} value={level}>
              {level}
            </option>
          ))}
        </select>
      </label>
      <p className="text-[12px] text-muted-foreground sm:col-span-2">
        Saves a draft linked to {evidence.id}. A draft does not confirm a vulnerability; review it on Findings.
      </p>
      <div className="flex justify-end gap-2 sm:col-span-2">
        <GhostButton onClick={onCancel}>Cancel</GhostButton>
        <PrimaryButton type="submit" disabled={busy || !title.trim()}>
          Save draft finding
        </PrimaryButton>
      </div>
    </form>
  );
}

export function EvidenceScreen() {
  const { engagement, go, notify } = useShell();
  const { data, apply } = engagement;
  const { busy, run } = useAction();
  const [selectedId, setSelectedId] = useState("");
  const [drafting, setDrafting] = useState(false);
  const items = useMemo(() => newestFirst(data?.engagement.evidence ?? []), [data]);

  if (!data) {
    return <ScreenHeader title="Evidence" subtitle="Loading." />;
  }

  const blocked = gateReason(data);
  const selected = items.find((item) => item.id === selectedId) ?? items[0];
  const included = new Set(data.engagement.guided_workflow.report_evidence_ids);
  const checkpoint = checkpointActions(data, ["/review-evidence"])[0];

  const draftFinding = (evidence: Evidence, title: string, severity: Severity) =>
    void run("draft", "Draft finding refused", async () => {
      const result = await saveWorkflowCard("finding", { title, severity, evidence_ids: [evidence.id] });
      apply(result);
      setDrafting(false);
      notify({ title: result.saved_id ? `Draft finding ${result.saved_id} saved` : "Draft finding saved", body: "Review it on Findings; a draft does not confirm a vulnerability." });
    });

  const toggleIncluded = (evidence: Evidence, value: boolean) =>
    void run(`include-${evidence.id}`, "Report selection refused", async () => {
      apply(await saveWorkflowCard("report-evidence", { evidence_id: evidence.id, included: value }));
    });

  const link = selected ? linkOf(data, selected) : {};
  const findings = selected ? data.engagement.findings.filter((finding) => finding.evidence_ids.includes(selected.id)) : [];
  const artifacts = selected ? artifactsFor(data, selected.id) : [];

  return (
    <section aria-labelledby="screen-title">
      <ScreenHeader
        title="Evidence"
        subtitle={items.length ? `${items.length} records, newest first. ${included.size} go in the report.` : "No evidence recorded."}
        actions={
          checkpoint ? (
            <PrimaryButton
              disabled={Boolean(busy) || Boolean(blocked)}
              title={blocked || undefined}
              onClick={() => void run("checkpoint", `${checkpoint.label} refused`, () => workflowCommand(checkpoint.command))}
            >
              {checkpoint.label}
            </PrimaryButton>
          ) : null
        }
      />
      {!selected ? (
        <Empty>Evidence appears here when a run publishes output or when you save a record from the guide.</Empty>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,380px)_minmax(0,1fr)]">
          <ul aria-label="Evidence records" className="flex flex-col gap-2 self-start">
            <AnimatePresence initial={false}>
              {items.map((item) => {
                const itemLink = linkOf(data, item);
                const active = item.id === selected.id;
                return (
                  <AnimatedListItem key={item.id}>
                    <li>
                      <button
                        type="button"
                        aria-current={active ? "true" : undefined}
                        onClick={() => {
                          setSelectedId(item.id);
                          setDrafting(false);
                        }}
                        className={cn(
                          "bare w-full rounded-card border bg-card p-3 text-left outline-none transition-colors hover:bg-raised focus-visible:ring-2 focus-visible:ring-ring",
                          active ? "border-primary/60" : "border-border",
                        )}
                      >
                        <span className="flex items-center gap-2">
                          <span className="shrink-0 font-mono text-[12px] text-subtle">{item.id}</span>
                          <span className="truncate text-[13.5px] font-medium">{item.title}</span>
                          {included.has(item.id) ? <Pill tone="ok">In report</Pill> : null}
                        </span>
                        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted-foreground">
                          <span>{item.source}</span>
                          {itemLink.run ? (
                            <span>
                              run {itemLink.run.tool} on {itemLink.run.host || "console host"}
                            </span>
                          ) : null}
                          {itemLink.asset ? <span>{itemLink.asset}</span> : null}
                          <span className="text-subtle">{formatTime(item.created_at)}</span>
                        </span>
                      </button>
                    </li>
                  </AnimatedListItem>
                );
              })}
            </AnimatePresence>
          </ul>

          <Card aria-label="Evidence detail" className="min-w-0 self-start">
            <div className="flex flex-wrap items-start gap-2">
              <div className="min-w-0 flex-1">
                <h2 className="text-[16px] font-semibold">{selected.title}</h2>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {selected.id} · {selected.source} · {formatTime(selected.created_at)}
                </p>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="size-4 accent-white"
                  checked={included.has(selected.id)}
                  disabled={Boolean(busy) || Boolean(blocked)}
                  onChange={(event) => toggleIncluded(selected, event.target.checked)}
                />
                Include in report
              </label>
            </div>

            <dl className="mt-3 grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5 text-[13px]">
              <dt className="text-subtle">Tags</dt>
              <dd>{selected.tags.length ? selected.tags.join(", ") : "none"}</dd>
              <dt className="text-subtle">Asset</dt>
              <dd>{link.asset ?? "not recorded against a target"}</dd>
              <dt className="text-subtle">Linked run</dt>
              <dd>
                {link.run ? (
                  <button type="button" className="bare text-primary underline-offset-2 hover:underline" onClick={() => go(`/runs/${link.run?.id}`)}>
                    {link.run.tool} {link.run.action} on {link.run.host || "console host"}
                  </button>
                ) : (
                  "entered by hand"
                )}
              </dd>
              <dt className="text-subtle">Findings</dt>
              <dd>{findings.length ? findings.map((finding) => `${finding.id} ${finding.title}`).join("; ") : "none yet"}</dd>
            </dl>

            <h3 className="mt-4 mb-1.5 text-[13px] font-semibold">Content</h3>
            <pre className="max-h-[320px] overflow-auto rounded-lg bg-page px-3 py-2.5 font-mono text-[12.5px] leading-relaxed whitespace-pre-wrap break-words ring-1 ring-border">
              {selected.content}
            </pre>

            {link.run?.files.length || artifacts.length ? (
              <>
                <h3 className="mt-4 mb-1.5 text-[13px] font-semibold">Files</h3>
                <ul className="space-y-1 text-[13px]">
                  {link.run?.files.map((file) => (
                    <li key={file}>
                      <a
                        href={toolFileUrl(link.run?.id ?? "", file)}
                        download
                        className="inline-flex items-center gap-1.5 text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
                      >
                        <Download aria-hidden="true" className="size-3.5" />
                        {file}
                        <span className="font-mono text-[11.5px] text-subtle">{link.run?.outputs[file]?.sha256.slice(0, 12)}</span>
                      </a>
                    </li>
                  ))}
                  {artifacts.map((artifact) => (
                    <li key={artifact.id} className="text-muted-foreground">
                      {artifact.title} <span className="text-subtle">({artifact.artifact_type})</span>{" "}
                      <span className="font-mono text-[11.5px] text-subtle">{artifact.sha256.slice(0, 12)}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}

            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-3">
              <GhostButton disabled={Boolean(busy) || Boolean(blocked)} title={blocked || undefined} onClick={() => setDrafting(true)}>
                <FilePlus2 aria-hidden="true" className="size-4" />
                Draft finding from this evidence
              </GhostButton>
              {blocked ? <span className="text-[12px] text-muted-foreground">{blocked}</span> : null}
            </div>
            {drafting ? (
              <DraftForm
                key={selected.id}
                evidence={selected}
                busy={Boolean(busy)}
                onSave={(title, severity) => draftFinding(selected, title, severity)}
                onCancel={() => setDrafting(false)}
              />
            ) : null}
          </Card>
        </div>
      )}
    </section>
  );
}
