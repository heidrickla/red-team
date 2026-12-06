// Finding cases: group findings that share one root cause, write one unified report, split a wrong merge.
import { useEffect, useId, useState } from "react";

import { changeFindingCase, getCaseCandidates, reviewCandidates } from "@/api/client";
import type { CaseCandidate, CaseVerdict, Finding, FindingCase } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Pill } from "@/screens/report/shared";
import { controlClass, textareaClass, useSave } from "@/screens/settings/hooks";
import { Field } from "@/screens/settings/parts";

const LEVELS = ["Info", "Low", "Medium", "High", "Critical"];

type Props = { finding: Finding; cases: FindingCase[]; onChanged: () => void };

/** Keyed on the finding and its case version, so the form starts from what the server holds after every change. */
export function CasePanel(props: Props) {
  const own = props.cases.find((item) => item.member_ids.includes(props.finding.id));
  return <CaseForm key={`${props.finding.id}:${own?.id ?? "none"}:${own?.version ?? 0}`} {...props} />;
}

function CaseForm({ finding, cases, onChanged }: Props) {
  const id = useId();
  const own = cases.find((item) => item.member_ids.includes(finding.id));
  const [candidates, setCandidates] = useState<CaseCandidate[]>([]);
  const [picked, setPicked] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [report, setReport] = useState(own?.report ?? "");
  const [severity, setSeverity] = useState(own?.severity || "High");
  const [severityReason, setSeverityReason] = useState(own?.severity_reason ?? "");
  const [verdicts, setVerdicts] = useState<CaseVerdict[] | null>(null);
  const save = useSave();

  useEffect(() => {
    let live = true;
    void getCaseCandidates(finding.id).then(
      (value) => {
        if (live) setCandidates(value.candidates);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [finding.id, cases.length]);

  const act = (body: Record<string, unknown>, message: string) =>
    save.run(async () => {
      await changeFindingCase(body);
      onChanged();
    }, message);

  const toggle = (value: string) => setPicked((current) => (current.includes(value) ? current.filter((item) => item !== value) : [...current, value]));

  return (
    <section aria-label="Case" className="mt-4 space-y-3 border-t border-border pt-3 text-[13px]">
      <h3 className="text-[12px] font-medium text-subtle">Case</h3>
      {own ? (
        <div className="space-y-2">
          <p>
            <span className="font-mono text-[12px] text-subtle">{own.id}</span> {own.title}{" "}
            <Pill>{own.severity}</Pill>
          </p>
          <p className="text-muted-foreground">Root cause: {own.reason}</p>
          <p>Members: {own.member_ids.join(", ")}</p>
          {own.needs_report ? <p className="text-serious">Unified report needs writing.</p> : null}
          <Button type="button" size="sm" variant="ghost" disabled={save.saving || !reason.trim()} onClick={() => void act({ action: "unmerge", case_id: own.id, finding_id: finding.id, reason }, `Removed ${finding.id} from ${own.id}.`)}>
            Remove {finding.id} from case
          </Button>
          <form
            aria-label="Unified report"
            className="space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              void act({ action: "report", case_id: own.id, version: own.version, report, severity, severity_reason: severityReason }, "Report saved.");
            }}
          >
            <Field label="Unified report" htmlFor={`${id}-report`} hint="Overview, impact, preconditions, reproduction, evidence, root cause and remediation, in one place.">
              <textarea id={`${id}-report`} className={textareaClass} rows={6} value={report} onChange={(event) => setReport(event.target.value)} />
            </Field>
            <Field label="Case severity" htmlFor={`${id}-sev`}>
              <select id={`${id}-sev`} className={controlClass} value={severity} onChange={(event) => setSeverity(event.target.value)}>
                {LEVELS.map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Severity reason" htmlFor={`${id}-sevr`} hint="Based on the verified impact, not the highest member.">
              <Input id={`${id}-sevr`} value={severityReason} onChange={(event) => setSeverityReason(event.target.value)} />
            </Field>
            <Button type="submit" size="sm" disabled={save.saving || !report.trim() || !severityReason.trim()}>
              Save report
            </Button>
          </form>
        </div>
      ) : (
        <p className="text-muted-foreground">This finding is not in a case.</p>
      )}
      <Field label="Reason" htmlFor={`${id}-reason`} hint="For a merge, the shared root cause: endpoint, parameter, missing check. For a removal, why the finding differs.">
        <Input id={`${id}-reason`} value={reason} onChange={(event) => setReason(event.target.value)} />
      </Field>
      {candidates.length ? (
        <div>
          <h4 className="text-[12px] font-medium text-subtle">Possible duplicates</h4>
          <p className="mb-1 text-[12px] text-muted-foreground">Hints from class, asset and title. Check the root cause before merging.</p>
          <ul aria-label="Candidates" className="space-y-1">
            {candidates.map((item) => (
              <li key={item.finding_id} className="flex flex-wrap items-center gap-2">
                <input
                  type="checkbox"
                  id={`${id}-${item.finding_id}`}
                  checked={picked.includes(item.finding_id)}
                  onChange={() => toggle(item.finding_id)}
                />
                <label htmlFor={`${id}-${item.finding_id}`}>
                  <span className="font-mono text-[12px] text-subtle">{item.finding_id}</span> {item.title}
                </label>
                <Pill>{item.tier}</Pill>
                <span className="text-[12px] text-muted-foreground">{item.hit_reasons.join(", ")}</span>
                {item.case_id ? <span className="font-mono text-[12px] text-subtle">in {item.case_id}</span> : null}
              </li>
            ))}
          </ul>
          <Button
            type="button"
            size="sm"
            className="mt-2"
            disabled={save.saving || picked.length === 0 || !reason.trim()}
            onClick={() => void act({ action: "merge", finding_ids: [finding.id, ...picked], reason }, "Merged.")}
          >
            Merge selected
          </Button>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            className="ml-2 mt-2"
            disabled={save.saving}
            onClick={() =>
              void save.run(async () => {
                setVerdicts(await reviewCandidates(finding.id));
              }, "Judge finished.")
            }
          >
            Ask the judge
          </Button>
        </div>
      ) : null}
      {verdicts ? (
        <div>
          <h4 className="text-[12px] font-medium text-subtle">Judge verdicts</h4>
          <p className="mb-1 text-[12px] text-muted-foreground">Proposals only. Nothing merges until you press the button below.</p>
          <ul aria-label="Judge verdicts" className="space-y-1">
            {verdicts.map((item) => (
              <li key={item.other_id}>
                <span className="font-mono text-[12px] text-subtle">{item.other_id}</span> <Pill>{item.verdict}</Pill> {item.reason}
                {item.verdict === "merged" ? <span className="block text-[12px] text-muted-foreground">{item.root_cause_evidence}</span> : null}
              </li>
            ))}
          </ul>
          {verdicts.some((item) => item.verdict === "merged") ? (
            <Button
              type="button"
              size="sm"
              className="mt-2"
              disabled={save.saving}
              onClick={() => {
                const merged = verdicts.filter((item) => item.verdict === "merged");
                void act(
                  { action: "merge", finding_ids: [finding.id, ...merged.map((item) => item.other_id)], reason: merged.map((item) => item.root_cause_evidence).join(" | ") },
                  "Merged.",
                );
              }}
            >
              Merge the pairs the judge approved
            </Button>
          ) : null}
        </div>
      ) : null}
      {save.error ? (
        <p role="alert" className="text-[12px] text-serious">
          {save.error}
        </p>
      ) : save.saved ? (
        <p role="status" className="text-[12px] text-ok">
          {save.saved}
        </p>
      ) : null}
    </section>
  );
}
