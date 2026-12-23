import { Download } from "lucide-react";
import { type MouseEvent, useEffect, useRef } from "react";

import { saveWorkflowCard, sendChat, workflowCommand } from "@/api/client";
import type { Finding } from "@/api/types";
import { REMEDIATION_GROUPS, remediationGroup, remediationSummary } from "@/screens/findings/status";
import { MarkdownPreview } from "@/screens/report/markdown";
import { Card, Empty, FieldLabel, GhostButton, Pill, PrimaryButton, ScreenHeader, SeverityBadge, StatusPill } from "@/screens/report/shared";
import { checkpointActions, formatTime, gateReason, severityRank, useAction } from "@/screens/report/lib";
import { currentReport, downloadReport } from "@/screens/report/download";
import { findingHref, openFindingFromReport, plainClick, takeReportPlace } from "@/screens/report/reading";
import { useShell } from "@/shell/context";

/** Every finding under its remediation group, most severe first, each linking to its status in Findings. */
function RemediationStatus({ findings, onOpen }: { findings: Finding[]; onOpen: (id: string, key: string) => void }) {
  return (
    <Card aria-labelledby="remediation-title">
      <h2 id="remediation-title" className="card-title mb-2">
        <i aria-hidden="true" />
        Remediation status
      </h2>
      <p className="text-[13px] text-muted-foreground">{findings.length ? `${remediationSummary(findings)}.` : "No findings drafted."}</p>
      {REMEDIATION_GROUPS.map((group) => {
        const members = findings.filter((item) => remediationGroup(item.status) === group.id);
        if (!members.length) {
          return null;
        }
        return (
          <section key={group.id} aria-labelledby={`remediation-${group.id}`} className="mt-3">
            <FieldLabel as="h3" className="mb-1.5">
              <span id={`remediation-${group.id}`}>
                {group.label} ({members.length})
              </span>
            </FieldLabel>
            <ul className="divide-y divide-border/60">
              {members.map((finding) => {
                const key = `status:${finding.id}`;
                return (
                  <li key={finding.id} className="py-2">
                    <a
                      href={findingHref(finding.id)}
                      data-return-key={key}
                      className="block rounded-sm text-[13.5px] leading-snug text-foreground underline-offset-4 hover:text-primary hover:underline"
                      onClick={(event: MouseEvent<HTMLAnchorElement>) => {
                        if (plainClick(event)) {
                          event.preventDefault();
                          onOpen(finding.id, key);
                        }
                      }}
                    >
                      <span className="font-mono text-[12px] text-subtle">{finding.id}</span> {finding.title}
                    </a>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      <SeverityBadge severity={finding.severity} />
                      <StatusPill status={finding.status} />
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>
        );
      })}
    </Card>
  );
}

export function ReportScreen() {
  const { engagement, go } = useShell();
  const { data, apply } = engagement;
  const { busy, run } = useAction();
  const restored = useRef(false);
  const loaded = Boolean(data);

  // Back from a finding: the line the reader left and the link they followed, once the report is drawn.
  useEffect(() => {
    if (!loaded || restored.current) {
      return;
    }
    restored.current = true;
    const place = takeReportPlace();
    if (!place) {
      return;
    }
    window.scrollTo({ top: place.scrollY, behavior: "instant" });
    const link = Array.from(document.querySelectorAll<HTMLElement>("[data-return-key]")).find((item) => item.dataset.returnKey === place.key);
    link?.focus({ preventScroll: true });
  }, [loaded]);

  const openFinding = (id: string, key: string) => openFindingFromReport(go, id, key);

  if (!data) {
    return <ScreenHeader title="Report" subtitle="Loading." />;
  }

  const blocked = gateReason(data);
  const preview = currentReport(data);
  const stale = !preview;
  const workflow = data.engagement.guided_workflow;
  const included = new Set(workflow.report_evidence_ids);
  const evidence = data.engagement.evidence;
  const findings = [...data.engagement.findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  const reviewAction = checkpointActions(data, ["/review-report"])[0];
  const reviewed = data.workflow.complete;

  const generate = () =>
    void run("generate", "Generate refused", async () => {
      const { response } = await sendChat("/generate-report");
      if (response.mode !== "report") {
        throw new Error([response.summary, ...response.warnings].join(" "));
      }
    });

  const toggle = (id: string, value: boolean) =>
    void run(`include-${id}`, "Report selection refused", async () => {
      apply(await saveWorkflowCard("report-evidence", { evidence_id: id, included: value }));
    });

  const redactHeaders = (value: boolean) =>
    void run("report-options", "Report option refused", async () => {
      apply(await saveWorkflowCard("report-options", { redact_report_headers: value }));
    });

  return (
    <section aria-labelledby="screen-title">
      <ScreenHeader
        title="Report"
        subtitle={
          stale
            ? "No current report. Generate one to preview it; any change to evidence, findings or the redaction option makes the last one stale."
            : "Preview of the generated Markdown."
        }
        actions={
          <>
            <GhostButton disabled={stale || Boolean(busy)} onClick={() => downloadReport(preview)}>
              <Download aria-hidden="true" className="size-4" />
              Download
            </GhostButton>
            <GhostButton
              disabled={Boolean(busy) || !reviewAction || Boolean(blocked)}
              title={blocked || (reviewAction ? undefined : stale ? "Generate the report first." : reviewed ? "Already marked reviewed." : "The guide is not at the report review yet.")}
              onClick={() => reviewAction && void run("reviewed", "Mark reviewed refused", () => workflowCommand(reviewAction.command))}
            >
              {reviewed && !reviewAction ? "Reviewed" : "Mark reviewed"}
            </GhostButton>
            <PrimaryButton disabled={Boolean(busy) || Boolean(blocked)} title={blocked || undefined} onClick={generate}>
              {busy === "generate" ? "Generating" : "Generate"}
            </PrimaryButton>
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px] xl:grid-rows-[auto_1fr]">
        <div className="min-w-0 space-y-4 xl:col-start-2 xl:row-start-1">
          <Card aria-labelledby="review-title">
            <h2 id="review-title" className="card-title mb-2">
              <i aria-hidden="true" />
              Review
            </h2>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-2 text-[13px]">
              <FieldLabel>Report</FieldLabel>
              <dd>
                <Pill tone={stale ? "warn" : "ok"}>{stale ? "No current report" : "Report current"}</Pill>
              </dd>
              <FieldLabel>Review</FieldLabel>
              <dd>
                <Pill tone={reviewed ? "ok" : "neutral"}>{reviewed ? "Reviewed" : "Not reviewed"}</Pill>
              </dd>
              <FieldLabel>Findings</FieldLabel>
              <dd>{findings.length ? `${findings.length} in the report` : "None drafted"}</dd>
            </dl>
            <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-[13px]">
              <input
                type="checkbox"
                className="mt-0.5 size-4 shrink-0 accent-white"
                checked={workflow.redact_report_headers !== false}
                disabled={Boolean(busy) || Boolean(blocked)}
                onChange={(event) => redactHeaders(event.target.checked)}
              />
              <span className="min-w-0">
                <span className="block leading-snug">Redact HTTP credential headers</span>
                <span className="block text-[12.5px] text-muted-foreground">In the evidence the report quotes. The stored records keep the values.</span>
              </span>
            </label>
            {blocked ? <p className="mt-3 text-[12.5px] text-muted-foreground">{blocked}</p> : null}
          </Card>
          <RemediationStatus findings={findings} onOpen={openFinding} />
        </div>

        <Card aria-label="Report preview" className="min-w-0 self-start xl:col-start-1 xl:row-span-2 xl:row-start-1">
          {preview ? (
            <MarkdownPreview source={preview} onOpenFinding={openFinding} />
          ) : (
            <Empty>The preview appears here after Generate. It uses the findings and the evidence selected below.</Empty>
          )}
        </Card>

        <Card aria-labelledby="evidence-title" className="min-w-0 self-start xl:col-start-2 xl:row-start-2">
          <h2 id="evidence-title" className="card-title mb-2">
            <i aria-hidden="true" />
            Evidence in the report ({included.size} of {evidence.length})
          </h2>
          <p className="text-[12.5px] text-muted-foreground">Only the records ticked here are listed in the report. Every drafted finding goes in, with its evidence and mappings.</p>
          {evidence.length ? (
            <ul className="mt-2 space-y-2">
              {evidence.map((item) => (
                <li key={item.id}>
                  <label className="flex cursor-pointer items-start gap-2.5 text-[13.5px]">
                    <input
                      type="checkbox"
                      className="mt-0.5 size-4 shrink-0 accent-white"
                      checked={included.has(item.id)}
                      disabled={Boolean(busy) || Boolean(blocked)}
                      onChange={(event) => toggle(item.id, event.target.checked)}
                    />
                    <span className="min-w-0">
                      <span className="block leading-snug">{item.title}</span>
                      <span className="block font-mono text-[11.5px] text-subtle">
                        {item.id} · {item.source} · {formatTime(item.created_at)}
                      </span>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-[13px] text-muted-foreground">No evidence recorded.</p>
          )}
        </Card>
      </div>
    </section>
  );
}
