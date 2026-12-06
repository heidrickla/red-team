// Intercept rules: allow, ask or deny a tool run by what it is called and what it is given.
import { useId, useState } from "react";

import { removeInterceptRule, saveInterceptJudge, saveInterceptRule, testIntercept } from "@/api/client";
import type { InterceptDecision, InterceptRule } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { controlClass, useSave } from "./hooks";
import { CheckRow, Field } from "./parts";
import type { PanelProps } from "./panels";

const BLANK_RULE: InterceptRule = {
  name: "",
  action: "deny",
  match_target: "tool_input",
  match_type: "string",
  pattern: "",
  message: "",
  enabled: true,
};

export function InterceptPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const rules = engagement.intercept_rules ?? [];
  const judge = engagement.intercept_judge;
  const [draft, setDraft] = useState(BLANK_RULE);
  const [probe, setProbe] = useState({ tool: "", argv: "" });
  const [outcome, setOutcome] = useState<InterceptDecision | null>(null);
  const save = useSave();
  const set = (patch: Partial<InterceptRule>) => setDraft((current) => ({ ...current, ...patch }));

  const add = () =>
    save.run(async () => {
      await saveInterceptRule({ ...draft, name: draft.name.trim() });
      setDraft(BLANK_RULE);
      onSaved();
    }, "Rule saved.");

  const remove = (name: string) =>
    save.run(async () => {
      await removeInterceptRule(name);
      onSaved();
    }, `Removed ${name}.`);

  const toggleJudge = (enabled: boolean) =>
    save.run(async () => {
      await saveInterceptJudge({ ...judge, enabled });
      onSaved();
    }, enabled ? "Judge on." : "Judge off.");

  const check = () =>
    save.run(async () => {
      setOutcome(await testIntercept(probe.tool.trim(), probe.argv));
    }, "Checked.");

  return (
    <div>
      <p className="mb-3 text-[12px] text-muted-foreground">
        A rule checks a tool run by its name or by its inputs. When several rules match, the strictest wins: deny, then ask, then allow.
        A deny blocks the run in every autonomy mode. An allow never widens scope, and the scope check always runs.
      </p>
      <ul aria-label="Intercept rules" className="mb-4 flex flex-col gap-2">
        {rules.map((rule) => (
          <li key={rule.name} className="flex flex-wrap items-center gap-3 rounded-button border border-border px-3 py-2">
            <span className="font-medium">{rule.name}</span>
            <span className="font-mono text-[12px] text-muted-foreground">
              {rule.action}, {rule.match_target}, {rule.match_type}
              {rule.enabled ? "" : ", off"}
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-subtle">{rule.pattern}</span>
            <Button type="button" size="sm" variant="ghost" disabled={save.saving} onClick={() => void remove(rule.name)}>
              Remove {rule.name}
            </Button>
          </li>
        ))}
        {rules.length === 0 ? <li className="text-subtle">No rule is configured.</li> : null}
      </ul>
      <form
        aria-label="Add an intercept rule"
        className="grid gap-4 md:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault();
          void add();
        }}
      >
        <Field label="Rule name" htmlFor={`${id}-name`}>
          <Input id={`${id}-name`} value={draft.name} onChange={(event) => set({ name: event.target.value })} />
        </Field>
        <Field label="Action" htmlFor={`${id}-action`}>
          <select id={`${id}-action`} className={controlClass} value={draft.action} onChange={(event) => set({ action: event.target.value as InterceptRule["action"] })}>
            <option value="deny">Deny</option>
            <option value="ask">Ask the operator</option>
            <option value="allow">Allow</option>
          </select>
        </Field>
        <Field label="Matches" htmlFor={`${id}-target`}>
          <select id={`${id}-target`} className={controlClass} value={draft.match_target} onChange={(event) => set({ match_target: event.target.value as InterceptRule["match_target"] })}>
            <option value="tool_input">The run's inputs and commands</option>
            <option value="tool_name">The tool name</option>
          </select>
        </Field>
        <Field label="Match type" htmlFor={`${id}-type`}>
          <select id={`${id}-type`} className={controlClass} value={draft.match_type} onChange={(event) => set({ match_type: event.target.value as InterceptRule["match_type"] })}>
            <option value="string">Contains text</option>
            <option value="regex">Regular expression</option>
          </select>
        </Field>
        <Field label="Pattern" htmlFor={`${id}-pattern`}>
          <Input id={`${id}-pattern`} value={draft.pattern} onChange={(event) => set({ pattern: event.target.value })} />
        </Field>
        <Field label="Message" htmlFor={`${id}-message`} hint="Shown when the rule stops or holds a run.">
          <Input id={`${id}-message`} value={draft.message} onChange={(event) => set({ message: event.target.value })} />
        </Field>
        <div className="flex flex-wrap items-center gap-3 md:col-span-2">
          <Button type="submit" size="sm" disabled={save.saving || !draft.name.trim() || !draft.pattern}>
            Add rule
          </Button>
          {save.error ? (
            <p role="alert" className="text-[12px] text-serious">
              {save.error}
            </p>
          ) : save.saved ? (
            <p role="status" className="text-[12px] text-ok">
              {save.saved}
            </p>
          ) : null}
        </div>
      </form>
      <h3 className="mb-2 mt-6 text-[13px] font-medium">Try a run against the rules</h3>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Tool" htmlFor={`${id}-tool`}>
          <Input id={`${id}-tool`} value={probe.tool} onChange={(event) => setProbe({ ...probe, tool: event.target.value })} />
        </Field>
        <Field label="Command line" htmlFor={`${id}-argv`}>
          <Input id={`${id}-argv`} value={probe.argv} onChange={(event) => setProbe({ ...probe, argv: event.target.value })} />
        </Field>
        <div className="flex items-center gap-3 md:col-span-2">
          <Button type="button" size="sm" variant="secondary" disabled={save.saving || !probe.tool.trim()} onClick={() => void check()}>
            Check run
          </Button>
          {outcome ? (
            <p role="status" aria-label="Rule check" className="text-[12px]">
              {outcome.action === "none" ? "No rule matches." : `${outcome.action} by ${outcome.rule}`}
            </p>
          ) : null}
        </div>
      </div>
      <div className="mt-6">
        <CheckRow
          id={`${id}-judge`}
          label="Ask the judge about runs no rule matches"
          hint="An LLM reviews the run and answers allow, ask or deny. A judge that fails or answers badly holds the run for the operator; it never allows."
          checked={judge?.enabled ?? false}
          onChange={(value) => void toggleJudge(value)}
        />
      </div>
    </div>
  );
}
