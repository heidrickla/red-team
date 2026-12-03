// One reply from the guide, laid out as APP_JS renderAgentResponse did: summary, candidate commands,
// next steps, warnings and the workflow's next question.

import type { ChatResponse } from "@/api/types";

function workflowCue(response: ChatResponse): { label: string; question: string } | null {
  const workflow = response.workflow;
  if (!workflow || response.mode.startsWith("workflow")) return null;
  const label = typeof workflow.label === "string" ? workflow.label : "";
  const question = typeof workflow.question === "string" ? workflow.question : "";
  if (!question || response.next_steps.includes(question)) return null;
  return { label, question };
}

export function ResponseCard({ response }: { response: ChatResponse }) {
  const cue = workflowCue(response);
  const warned = response.warnings.length > 0;
  return (
    <div
      className={
        "mr-8 space-y-1.5 rounded-card border bg-card px-3 py-2 text-[13px] " + (warned ? "border-warn/40" : "border-border")
      }
      data-mode={response.mode}
    >
      <p className="whitespace-pre-line">{response.summary}</p>
      {response.candidate_commands.length ? (
        <section aria-label="Candidate commands">
          <h3 className="text-[12px] font-medium text-muted-foreground">Candidate commands</h3>
          <ul className="space-y-0.5">
            {response.candidate_commands.map((command) => (
              <li key={command}>
                <code className="font-mono text-[12px]">{command}</code>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {response.next_steps.length && response.mode !== "report" ? (
        <section aria-label="Next steps">
          <h3 className="text-[12px] font-medium text-muted-foreground">Next steps</h3>
          <ul className="list-disc space-y-0.5 pl-4 text-[12.5px] text-muted-foreground">
            {response.next_steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
        </section>
      ) : null}
      {warned ? (
        <section aria-label="Warnings">
          <h3 className="text-[12px] font-medium text-warn">Warnings / blocked considerations</h3>
          <ul className="list-disc space-y-0.5 pl-4 text-[12.5px] text-warn">
            {response.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </section>
      ) : null}
      {cue ? (
        <div className="border-t border-border pt-1.5">
          <p className="text-[11.5px] text-subtle">{cue.label ? `${cue.label} · Next step` : "Next step"}</p>
          <p>{cue.question}</p>
        </div>
      ) : null}
    </div>
  );
}
