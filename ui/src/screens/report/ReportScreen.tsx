import { Download } from "lucide-react";
import { useState } from "react";

import { saveWorkflowCard, sendChat, workflowCommand } from "@/api/client";
import { MarkdownPreview } from "@/screens/report/markdown";
import { Card, Empty, GhostButton, Pill, PrimaryButton, ScreenHeader, SeverityBadge } from "@/screens/report/shared";
import { checkpointActions, formatTime, gateReason, severityRank, useAction } from "@/screens/report/lib";
import { currentReport, downloadReport } from "@/screens/report/download";
import { useShell } from "@/shell/context";

export function ReportScreen() {
  const { engagement } = useShell();
  const { data, apply } = engagement;
  const { busy, run } = useAction();
  // The text a Generate just returned, shown until the polled payload carries the same report.
  const [generated, setGenerated] = useState("");

  if (!data) {
    return <ScreenHeader title="Report" subtitle="Loading." />;
  }

  const blocked = gateReason(data);
  const preview = currentReport(data) || generated;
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
      setGenerated(response.next_steps.join("\n"));
    });

  const toggle = (id: string, value: boolean) =>
    void run(`include-${id}`, "Report selection refused", async () => {
      apply(await saveWorkflowCard("report-evidence", { evidence_id: id, included: value }));
    });

  return (
    <section aria-labelledby="screen-title">
      <ScreenHeader
        title="Report"
        subtitle={
          stale
            ? "No current report. Generate one to preview it; any change to evidence or findings makes the last one stale."
            : "Preview of the generated Markdown."
        }
        actions={
          <>
            <GhostButton disabled={stale} onClick={() => downloadReport(preview)}>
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
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Card aria-label="Report preview" className="min-w-0 self-start">
          {preview ? (
            <MarkdownPreview source={preview} />
          ) : (
            <Empty>The preview appears here after Generate. It uses the findings and the evidence selected on the right.</Empty>
          )}
        </Card>

        <div className="space-y-4 self-start">
          <Card aria-label="Findings in the report">
            <h2 className="card-title">
            <i aria-hidden="true" />Findings ({findings.length})</h2>
            <p className="mt-0.5 text-[12px] text-muted-foreground">Every drafted finding goes in, with its evidence and mappings.</p>
            {findings.length ? (
              <ul className="mt-2 space-y-1.5">
                {findings.map((finding) => (
                  <li key={finding.id} className="flex items-center gap-2 text-[13px]">
                    <SeverityBadge severity={finding.severity} />
                    <span className="truncate">{finding.title}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-2 text-[13px] text-muted-foreground">None drafted.</p>
            )}
          </Card>

          <Card aria-label="Evidence in the report">
            <h2 className="card-title">
            <i aria-hidden="true" />
              Evidence ({included.size} of {evidence.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-muted-foreground">Only the records ticked here are listed in the report.</p>
            {evidence.length ? (
              <ul className="mt-2 space-y-1.5">
                {evidence.map((item) => (
                  <li key={item.id}>
                    <label className="flex cursor-pointer items-start gap-2 text-[13px]">
                      <input
                        type="checkbox"
                        className="mt-0.5 size-4 accent-white"
                        checked={included.has(item.id)}
                        disabled={Boolean(busy) || Boolean(blocked)}
                        onChange={(event) => toggle(item.id, event.target.checked)}
                      />
                      <span className="min-w-0">
                        <span className="block truncate">{item.title}</span>
                        <span className="text-[12px] text-subtle">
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

          <Card aria-label="Review state">
            <h2 className="card-title">
            <i aria-hidden="true" />Review</h2>
            <div className="mt-2 flex flex-wrap gap-2">
              <Pill tone={stale ? "warn" : "ok"}>{stale ? "No current report" : "Report current"}</Pill>
              <Pill tone={reviewed ? "ok" : "neutral"}>{reviewed ? "Reviewed" : "Not reviewed"}</Pill>
            </div>
            {blocked ? <p className="mt-2 text-[12px] text-muted-foreground">{blocked}</p> : null}
          </Card>
        </div>
      </div>
    </section>
  );
}
