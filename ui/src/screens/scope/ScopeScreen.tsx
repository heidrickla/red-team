import { useId, useState } from "react";

import { saveAgentControls, saveWorkflowCard, workflowCommand } from "@/api/client";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { cn } from "@/lib/utils";
import { useShell } from "@/shell/context";
import { Card, Field, Page, SaveBar } from "../settings/parts";
import { controlClass, messageOf, textareaClass, useDraft, useSave } from "../settings/hooks";
import { ADD_KINDS, classify, entryFor, KIND_LABELS } from "./kinds";

export function KindBadge({ kind }: { kind: keyof typeof KIND_LABELS }) {
  return (
    <span
      data-kind={kind}
      className={cn(
        "inline-flex h-5 shrink-0 items-center rounded-full border px-2 font-mono text-[11px]",
        kind === "text" ? "border-border text-subtle" : "border-border bg-raised text-foreground",
      )}
    >
      {KIND_LABELS[kind]}
    </span>
  );
}

export function EntryList({
  entries,
  empty,
  label,
  onRemove,
  canRemove = () => true,
}: {
  entries: readonly string[];
  empty: string;
  label: string;
  onRemove?: (entry: string) => void;
  canRemove?: (entry: string) => boolean;
}) {
  if (!entries.length) {
    return <p className="text-[13px] text-subtle">{empty}</p>;
  }
  return (
    <ul aria-label={label} className="flex flex-col divide-y divide-border">
      {entries.map((entry) => {
        const item = classify(entry);
        return (
          <li key={entry} className="flex items-center gap-3 py-1.5" data-entry={entry}>
            <KindBadge kind={item.kind} />
            <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{item.value}</span>
            {onRemove && canRemove(entry) ? (
              <button
                type="button"
                className="rounded-button px-2 py-0.5 text-[12px] text-muted-foreground hover:bg-raised-hover"
                aria-label={`Remove ${entry}`}
                onClick={() => onRemove(entry)}
              >
                Remove
              </button>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function Objective({ objective, onSaved }: { objective: string; onSaved: () => void }) {
  const id = useId();
  const { draft, set, reset, dirty } = useDraft({ objective });
  const save = useSave();
  const submit = () =>
    save.run(async () => {
      if (!draft.objective.trim()) {
        throw new Error("Enter an objective.");
      }
      await saveWorkflowCard("scope", { objective: draft.objective.trim() });
      onSaved();
    }, "Objective saved. Confirm the scope separately.");
  return (
    <Card title="Objective" hint="What this engagement is meant to find out.">
      <Field label="Objective" htmlFor={`${id}-objective`}>
        <textarea
          id={`${id}-objective`}
          className={textareaClass}
          rows={2}
          value={draft.objective}
          onChange={(event) => set({ objective: event.target.value })}
        />
      </Field>
      <SaveBar
        label="Save objective"
        dirty={dirty}
        saving={save.saving}
        error={save.error}
        saved={save.saved}
        onSave={() => void submit()}
        onDiscard={() => {
          reset({ objective });
          save.clear();
        }}
      />
    </Card>
  );
}

/** Sends one typed scope command; the server's message (or its refusal) is kept for the form to show. */
function useScopeCommand(onSaved: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const send = async (command: string): Promise<boolean> => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const result = await workflowCommand(command);
      setMessage(result.message || "Saved.");
      onSaved();
      return true;
    } catch (failure) {
      setError(messageOf(failure));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const clear = () => {
    setError(null);
    setMessage(null);
  };
  return { busy, error, message, send, clear };
}

interface EntryAction {
  label: string;
  /** The scope command the typed entry is appended to. */
  command: string;
  primary?: boolean;
}

/** A typed scope entry (kind and value) sent with one of `actions`; refusals show under the value. */
function EntryForm({ label, actions, onSaved }: { label: string; actions: EntryAction[]; onSaved: () => void }) {
  const id = useId();
  const [kind, setKind] = useState<(typeof ADD_KINDS)[number]>("ip");
  const [value, setValue] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const scope = useScopeCommand(onSaved);

  const submit = async (action: EntryAction) => {
    let entry: string;
    try {
      entry = entryFor(kind, value);
    } catch (failure) {
      setProblem(messageOf(failure));
      return;
    }
    setProblem(null);
    if (await scope.send(`${action.command} ${entry}`)) {
      setValue("");
    }
  };

  return (
    <form
      aria-label={label}
      className="mt-3 grid grid-cols-[130px_minmax(0,1fr)_auto] items-start gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        void submit(actions[0]);
      }}
    >
      <Field label="Kind" htmlFor={`${id}-kind`}>
        <select
          id={`${id}-kind`}
          className={controlClass}
          value={kind}
          onChange={(event) => {
            setKind(event.target.value as typeof kind);
            setProblem(null);
            scope.clear();
          }}
        >
          {ADD_KINDS.map((item) => (
            <option key={item} value={item}>
              {KIND_LABELS[item]}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Entry" htmlFor={`${id}-value`} error={problem ?? scope.error}>
        <Input
          id={`${id}-value`}
          className="font-mono"
          value={value}
          aria-invalid={problem || scope.error ? true : undefined}
          onChange={(event) => {
            setValue(event.target.value);
            setProblem(null);
          }}
        />
      </Field>
      <div className="mt-[26px] flex gap-2">
        {actions.map((action, index) => (
          <Button
            key={action.command}
            type={index === 0 ? "submit" : "button"}
            size="sm"
            variant={action.primary ? "default" : "secondary"}
            className="h-9"
            disabled={scope.busy || !value.trim()}
            onClick={index === 0 ? undefined : () => void submit(action)}
          >
            {action.label}
          </Button>
        ))}
      </div>
      {scope.message && !problem && !scope.error ? (
        <p role="status" className="col-span-3 text-[12px] text-ok">
          {scope.message}
        </p>
      ) : null}
    </form>
  );
}

/** A list of typed entries whose Remove sends `removeCommand`; free-text entries are listed without one. */
function ScopeEntries({
  entries,
  empty,
  label,
  removeCommand,
  textNote,
  onSaved,
}: {
  entries: readonly string[];
  empty: string;
  label: string;
  removeCommand: string;
  textNote?: string;
  onSaved: () => void;
}) {
  const scope = useScopeCommand(onSaved);
  const hasText = entries.some((entry) => classify(entry).kind === "text");
  return (
    <>
      <EntryList
        entries={entries}
        empty={empty}
        label={label}
        canRemove={(entry) => classify(entry).kind !== "text" && !scope.busy}
        onRemove={(entry) => void scope.send(`${removeCommand} ${entry}`)}
      />
      {hasText && textNote ? <p className="mt-1 text-[12px] text-subtle">{textNote}</p> : null}
      {scope.error ? (
        <p role="alert" className="mt-2 text-[12px] text-serious">
          {scope.error}
        </p>
      ) : scope.message ? (
        <p role="status" className="mt-2 text-[12px] text-ok">
          {scope.message}
        </p>
      ) : null}
    </>
  );
}

/** The agent's allowlist: tool and action names, not scope entries, so it stays on the agent controls. */
function AgentList({
  title,
  field,
  entries,
  onSaved,
}: {
  title: string;
  field: "allowlist";
  entries: readonly string[];
  onSaved: () => void;
}) {
  const id = useId();
  const [value, setValue] = useState("");
  const save = useSave();
  const [problem, setProblem] = useState<string | null>(null);

  const write = (next: string[], done: string) =>
    save.run(async () => {
      await saveAgentControls({ [field]: next });
      onSaved();
    }, done);

  const add = () => {
    const entry = value.trim();
    if (!entry) {
      return;
    }
    if (entries.includes(entry)) {
      setProblem(`${entry} is already on the allow list.`);
      return;
    }
    setProblem(null);
    void write([...entries, entry], `${entry} added.`).then((ok) => ok && setValue(""));
  };

  return (
    <Card title={title}>
      <EntryList
        entries={entries}
        empty="Empty: the allowlist does not restrict the agent."
        label={title}
        onRemove={(entry) => void write(entries.filter((item) => item !== entry), `${entry} removed.`)}
      />
      <form
        className="mt-3 flex items-start gap-2"
        aria-label={`Add to ${title}`}
        onSubmit={(event) => {
          event.preventDefault();
          add();
        }}
      >
        <Field label={`Add to ${title.toLowerCase()}`} htmlFor={`${id}-entry`} error={problem ?? save.error} className="flex-1">
          <Input id={`${id}-entry`} value={value} onChange={(event) => setValue(event.target.value)} />
        </Field>
        <Button type="submit" size="sm" variant="secondary" className="mt-[26px] h-9" disabled={save.saving || !value.trim()}>
          Add
        </Button>
      </form>
    </Card>
  );
}

function Confirm({ missing, complete }: { missing: string[]; complete: boolean }) {
  const { engagement, notify } = useShell();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      const { message, workflow } = await workflowCommand("/confirm-scope");
      setResult(message || (workflow ? `${workflow.label}: ${workflow.question}` : "Scope confirmed."));
      engagement.refresh();
    } catch (failure) {
      const message = messageOf(failure);
      setError(message);
      notify({ title: "Scope not confirmed", body: message, tone: "error" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Confirm scope" hint="An explicit review by the admin. Saving targets never confirms them.">
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" size="sm" disabled={busy || missing.length > 0} onClick={() => void confirm()}>
          {busy ? "Confirming" : "Confirm scope"}
        </Button>
        {missing.length ? (
          <p className="text-[12px] text-warn">Missing before it can be confirmed: {missing.join(", ")}.</p>
        ) : complete ? (
          <p className="text-[12px] text-subtle">The review cycle is complete; confirming again records a fresh review.</p>
        ) : null}
      </div>
      {error ? (
        <p role="alert" className="mt-2 text-[12px] text-serious">
          {error}
        </p>
      ) : result ? (
        <p role="status" className="mt-2 text-[12px] text-ok">
          {result}
        </p>
      ) : null}
    </Card>
  );
}

export function ScopeScreen() {
  const { engagement } = useShell();
  const data = engagement.data;
  if (!data) {
    return (
      <Page title="Scope">
        <p className="text-muted-foreground">Loading the scope.</p>
      </Page>
    );
  }
  const { rules_of_engagement: roe, agent_controls: controls, guided_workflow: guided } = data.engagement;
  const reload = engagement.refresh;
  // Only the scope phase lists what is missing; later phases have the scope already.
  const missing = data.workflow.phase === "scope" ? data.workflow.missing : [];

  return (
    <Page title="Scope" subtitle="What this engagement may touch, and the limits on how.">
      <Objective objective={guided.objective} onSaved={reload} />
      <Card
        title="Authorized targets"
        hint={`Everything a run may touch must be covered by one of these (${roe.allowed_assets.length}).`}
      >
        <ScopeEntries
          entries={roe.allowed_assets}
          empty="No target is authorized yet."
          label="Authorized targets"
          removeCommand="/remove-target"
          onSaved={reload}
        />
        <EntryForm
          label="Add authorized target"
          actions={[
            { label: "Add target", command: "/add-target", primary: true },
            { label: "Authorize only", command: "/allow" },
          ]}
          onSaved={reload}
        />
        <p className="mt-1 text-[12px] text-subtle">Add target also makes an IP the working target; Authorize only leaves the working target as it is.</p>
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <AgentList title="Allow list" field="allowlist" entries={controls.allowlist} onSaved={reload} />
        <Card title="Block list" hint="Runs against a blocked entry are refused, even inside the authorized scope.">
          <ScopeEntries
            entries={controls.blocklist}
            empty="Nothing blocked."
            label="Block list"
            removeCommand="/remove-block"
            textNote="Free-text entries are not scope entries; edit them under Settings, Agent blocklist."
            onSaved={reload}
          />
          <EntryForm label="Add to Block list" actions={[{ label: "Block", command: "/block", primary: true }]} onSaved={reload} />
        </Card>
      </div>
      <Card title="Rules of engagement" hint={`Environment profile: ${roe.environment_profile}. Change it in Settings.`}>
        <dl className="grid gap-4 md:grid-cols-3">
          <div>
            <dt className="mb-1 text-[12px] font-medium">Allowed techniques</dt>
            <dd>
              <EntryList entries={roe.allowed_techniques} empty="None listed." label="Allowed techniques" />
            </dd>
          </div>
          <div>
            <dt className="mb-1 text-[12px] font-medium">Forbidden actions</dt>
            <dd>
              <EntryList entries={roe.forbidden_actions} empty="None listed." label="Forbidden actions" />
            </dd>
          </div>
          <div>
            <dt className="mb-1 text-[12px] font-medium">Notes</dt>
            <dd className="whitespace-pre-wrap text-[13px] text-muted-foreground">{roe.notes || "None."}</dd>
          </div>
        </dl>
      </Card>
      <Confirm missing={missing} complete={data.workflow.complete} />
    </Page>
  );
}
