// Retest a finding: replay the request that proved it and read the verdict, or record a manual retest.
import { useId, useState } from "react";

import { changeFindingRetest } from "@/api/client";
import type { Finding, FindingRetest } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Pill } from "@/screens/report/shared";
import { controlClass, textareaClass, useSave } from "@/screens/settings/hooks";
import { Field } from "@/screens/settings/parts";

type Props = { finding: Finding; retests: FindingRetest[]; onChanged: () => void };

/** Keyed on the finding and its retest count, so the form starts from what the server holds after every change. */
export function RetestPanel(props: Props) {
  const count = props.retests.filter((item) => item.finding_id === props.finding.id).length;
  return <RetestForm key={`${props.finding.id}:${count}:${props.finding.poc_exchange_id ?? ""}`} {...props} />;
}

function RetestForm({ finding, retests, onChanged }: Props) {
  const id = useId();
  const own = retests.filter((item) => item.finding_id === finding.id);
  const [poc, setPoc] = useState(finding.poc_exchange_id ?? "");
  const [control, setControl] = useState(finding.control_exchange_id ?? "");
  const [marker, setMarker] = useState(finding.poc_marker ?? "");
  const [notes, setNotes] = useState("");
  const [verdict, setVerdict] = useState<FindingRetest["verdict"]>("inconclusive");
  const [summary, setSummary] = useState("");
  const [evidence, setEvidence] = useState("");
  const save = useSave();

  const act = (body: Record<string, unknown>, message: string) =>
    save.run(async () => {
      await changeFindingRetest({ finding_id: finding.id, ...body });
      onChanged();
    }, message);

  return (
    <section aria-label="Retest" className="mt-4 space-y-3 border-t border-border pt-3 text-[13px]">
      <h3 className="text-[12px] font-medium text-subtle">Retest</h3>
      <p className="text-muted-foreground">
        A replay sends the proof request again through the Repeater, so scope and the safety switches apply. Only a fixed verdict, with the control request still working, moves the finding to Retested.
      </p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Proof exchange" htmlFor={`${id}-poc`}>
          <Input id={`${id}-poc`} value={poc} onChange={(event) => setPoc(event.target.value)} />
        </Field>
        <Field label="Control exchange" htmlFor={`${id}-ctl`}>
          <Input id={`${id}-ctl`} value={control} onChange={(event) => setControl(event.target.value)} />
        </Field>
        <Field label="Marker text" htmlFor={`${id}-mk`}>
          <Input id={`${id}-mk`} value={marker} onChange={(event) => setMarker(event.target.value)} />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="secondary" disabled={save.saving} onClick={() => void act({ action: "proof", poc_exchange_id: poc, control_exchange_id: control, poc_marker: marker }, "Proof saved.")}>
          Save proof
        </Button>
        <Input aria-label="Retest notes" className="max-w-xs" placeholder="Notes (optional)" value={notes} onChange={(event) => setNotes(event.target.value)} />
        <Button type="button" size="sm" disabled={save.saving || !finding.poc_exchange_id} onClick={() => void act({ action: "run", notes }, "Retest recorded.")}>
          Replay the proof request
        </Button>
      </div>
      {own.length ? (
        <ul aria-label="Retests" className="space-y-2">
          {own
            .slice()
            .reverse()
            .map((item) => (
              <li key={item.id}>
                <span className="font-mono text-[12px] text-subtle">{item.id}</span> <Pill>{item.verdict}</Pill> <span className="text-[12px] text-muted-foreground">{item.method}</span> {item.summary}
                <details className="mt-0.5">
                  <summary className="cursor-pointer text-[12px] text-subtle">Evidence</summary>
                  <pre className="whitespace-pre-wrap text-[12px]">{item.evidence}</pre>
                </details>
              </li>
            ))}
        </ul>
      ) : (
        <p className="text-muted-foreground">No retest yet.</p>
      )}
      <details>
        <summary className="cursor-pointer text-[12px] text-subtle">Record a retest done by hand</summary>
        <form
          aria-label="Manual retest"
          className="mt-2 space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            void act({ action: "record", verdict, summary, evidence }, "Retest recorded.");
          }}
        >
          <Field label="Verdict" htmlFor={`${id}-v`}>
            <select id={`${id}-v`} className={controlClass} value={verdict} onChange={(event) => setVerdict(event.target.value as FindingRetest["verdict"])}>
              <option value="reproduced">reproduced</option>
              <option value="fixed">fixed</option>
              <option value="inconclusive">inconclusive</option>
            </select>
          </Field>
          <Field label="Summary" htmlFor={`${id}-s`}>
            <Input id={`${id}-s`} value={summary} onChange={(event) => setSummary(event.target.value)} />
          </Field>
          <Field label="Evidence" htmlFor={`${id}-e`}>
            <textarea id={`${id}-e`} className={textareaClass} rows={4} value={evidence} onChange={(event) => setEvidence(event.target.value)} />
          </Field>
          <Button type="submit" size="sm" disabled={save.saving || !summary.trim() || !evidence.trim()}>
            Save retest
          </Button>
        </form>
      </details>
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
