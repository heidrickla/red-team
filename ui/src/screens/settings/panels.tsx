// The five Settings panels. Each posts the body the previous console posted, through the same client functions.
import { useId, useState } from "react";

import {
  discoverOllamaModels,
  saveAdminAuthority,
  saveAgentControls,
  saveAiSettings,
  saveEnvironmentProfile,
  saveLogServer,
  sendChat,
} from "@/api/client";
import type { Engagement, OllamaModel } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { CheckRow, Field, SaveBar } from "./parts";
import { controlClass, messageOf, textareaClass, useDraft, useSave } from "./hooks";

export interface PanelProps {
  engagement: Engagement;
  /** Called after a save, so the shell loads what the server stored. */
  onSaved: () => void;
}

const AUTONOMY_MODES = [
  ["manual", "Manual: the agent only answers"],
  ["suggest", "Suggest: the agent proposes, nothing runs"],
  ["plan", "Plan: the agent drafts runs for approval"],
  ["supervised", "Supervised: approved runs start by themselves"],
] as const;

const ENVIRONMENT_PROFILES = [
  ["lab", "Lab"],
  ["internal", "Internal"],
  ["external", "External"],
  ["production", "Production"],
] as const;

function lines(list: readonly string[]): string {
  return list.join("\n");
}

export function AutonomyPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const controls = engagement.agent_controls;
  const base = {
    autonomy_mode: controls.autonomy_mode,
    require_approval_for_commands: controls.require_approval_for_commands,
    allow_tool_execution: controls.allow_tool_execution,
    allow_network_actions: controls.allow_network_actions,
    max_actions_per_run: String(controls.max_actions_per_run),
    allowlist: lines(controls.allowlist),
    blocklist: lines(controls.blocklist),
    notes: controls.notes,
  };
  const { draft, set, reset, dirty } = useDraft(base);
  const save = useSave();

  const submit = () =>
    save.run(async () => {
      const stored = await saveAgentControls({
        autonomy_mode: draft.autonomy_mode,
        require_approval_for_commands: draft.require_approval_for_commands,
        allow_tool_execution: draft.allow_tool_execution,
        allow_network_actions: draft.allow_network_actions,
        max_actions_per_run: Number(draft.max_actions_per_run || 1),
        allowlist: draft.allowlist,
        blocklist: draft.blocklist,
        notes: draft.notes,
      });
      const next = stored.agent_controls;
      reset({
        ...base,
        autonomy_mode: next.autonomy_mode,
        require_approval_for_commands: next.require_approval_for_commands,
        allow_tool_execution: next.allow_tool_execution,
        allow_network_actions: next.allow_network_actions,
        max_actions_per_run: String(next.max_actions_per_run),
        allowlist: lines(next.allowlist),
        blocklist: lines(next.blocklist),
        notes: next.notes,
      });
      onSaved();
    }, "Autonomy controls saved.");

  return (
    <form
      aria-label="Agent autonomy"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <p className="mb-3 text-[12px] text-muted-foreground">
        These controls do not bypass scope checks or admin approval.
      </p>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Autonomy mode" htmlFor={`${id}-mode`}>
          <select
            id={`${id}-mode`}
            className={controlClass}
            value={draft.autonomy_mode}
            onChange={(event) => set({ autonomy_mode: event.target.value as typeof draft.autonomy_mode })}
          >
            {AUTONOMY_MODES.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Actions per run" htmlFor={`${id}-max`} hint="From 1 to 25.">
          <Input
            id={`${id}-max`}
            type="number"
            min={1}
            max={25}
            value={draft.max_actions_per_run}
            onChange={(event) => set({ max_actions_per_run: event.target.value })}
          />
        </Field>
        <div className="flex flex-col gap-2.5 md:col-span-2">
          <CheckRow
            id={`${id}-approval`}
            label="Require approval for commands"
            checked={draft.require_approval_for_commands}
            onChange={(value) => set({ require_approval_for_commands: value })}
          />
          <CheckRow
            id={`${id}-tools`}
            label="Allow tool execution"
            checked={draft.allow_tool_execution}
            onChange={(value) => set({ allow_tool_execution: value })}
          />
          <CheckRow
            id={`${id}-network`}
            label="Allow network actions"
            checked={draft.allow_network_actions}
            onChange={(value) => set({ allow_network_actions: value })}
          />
        </div>
        <Field label="Agent allowlist" htmlFor={`${id}-allow`} hint="One tool, action or target per line.">
          <textarea
            id={`${id}-allow`}
            className={textareaClass}
            rows={4}
            value={draft.allowlist}
            onChange={(event) => set({ allowlist: event.target.value })}
          />
        </Field>
        <Field label="Agent blocklist" htmlFor={`${id}-block`} hint="One tool, action, category or target per line.">
          <textarea
            id={`${id}-block`}
            className={textareaClass}
            rows={4}
            value={draft.blocklist}
            onChange={(event) => set({ blocklist: event.target.value })}
          />
        </Field>
        <Field label="Operator notes" htmlFor={`${id}-notes`} className="md:col-span-2">
          <textarea
            id={`${id}-notes`}
            className={textareaClass}
            rows={3}
            value={draft.notes}
            onChange={(event) => set({ notes: event.target.value })}
          />
        </Field>
      </div>
      <SaveBar
        label="Save autonomy controls"
        dirty={dirty}
        saving={save.saving}
        error={save.error}
        saved={save.saved}
        onSave={() => void submit()}
        onDiscard={() => {
          reset(base);
          save.clear();
        }}
      />
    </form>
  );
}

export function AdminPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const authority = engagement.admin_authority;
  const base = {
    admin_name: authority.admin_name,
    require_admin_for_approvals: authority.require_admin_for_approvals,
    require_admin_for_freeze_resume_stop: authority.require_admin_for_freeze_resume_stop,
    require_admin_for_execution: authority.require_admin_for_execution,
    notes: authority.notes,
  };
  const { draft, set, reset, dirty } = useDraft(base);
  const save = useSave();

  const submit = () =>
    save.run(async () => {
      const stored = await saveAdminAuthority({ ...draft });
      reset({ ...stored.admin_authority });
      onSaved();
    }, "Admin authority saved.");

  return (
    <form
      aria-label="Admin authority"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <p className="mb-3 text-[12px] text-muted-foreground">
        The admin is the one person whose decision these gates wait for. Changes act as the engagement operator,{" "}
        {engagement.operator}.
      </p>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Admin name" htmlFor={`${id}-admin`} className="md:col-span-2">
          <Input
            id={`${id}-admin`}
            value={draft.admin_name}
            onChange={(event) => set({ admin_name: event.target.value })}
          />
        </Field>
        <div className="flex flex-col gap-2.5 md:col-span-2">
          <CheckRow
            id={`${id}-approvals`}
            label="Approving a run needs the admin"
            checked={draft.require_admin_for_approvals}
            onChange={(value) => set({ require_admin_for_approvals: value })}
          />
          <CheckRow
            id={`${id}-controls`}
            label="Freeze, resume and stop need the admin"
            checked={draft.require_admin_for_freeze_resume_stop}
            onChange={(value) => set({ require_admin_for_freeze_resume_stop: value })}
          />
          <CheckRow
            id={`${id}-execution`}
            label="Starting a run and changing a node need the admin"
            checked={draft.require_admin_for_execution}
            onChange={(value) => set({ require_admin_for_execution: value })}
          />
        </div>
        <Field label="Notes" htmlFor={`${id}-anotes`} className="md:col-span-2">
          <textarea
            id={`${id}-anotes`}
            className={textareaClass}
            rows={3}
            value={draft.notes}
            onChange={(event) => set({ notes: event.target.value })}
          />
        </Field>
      </div>
      <SaveBar
        label="Save admin authority"
        dirty={dirty}
        saving={save.saving}
        error={save.error}
        saved={save.saved}
        onSave={() => void submit()}
        onDiscard={() => {
          reset(base);
          save.clear();
        }}
      />
    </form>
  );
}

const MANUAL = "__manual__";

function modelLabel(model: OllamaModel): string {
  return [model.name, model.parameter_size, model.quantization_level].filter(Boolean).join(" · ");
}

/** Server, model discovery and adding; discovery only lists the server's catalog. */
function OllamaAdd({ onAdded }: { onAdded: () => void }) {
  const id = useId();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [models, setModels] = useState<OllamaModel[] | null>(null);
  const [fetchedUrl, setFetchedUrl] = useState("");
  const [choice, setChoice] = useState("");
  const [manual, setManual] = useState("");
  const [status, setStatus] = useState("Enter the server URL, then fetch its available models.");
  const [fetching, setFetching] = useState(false);
  const [adding, setAdding] = useState(false);

  const changeUrl = (value: string) => {
    setUrl(value);
    setModels(null);
    setChoice("");
    setStatus("Enter the server URL, then fetch its available models.");
  };

  const fetchModels = async () => {
    const entered = url.trim();
    if (!entered) {
      setStatus("Enter the Ollama server URL first.");
      return;
    }
    setFetching(true);
    setStatus("Querying this server's model catalog.");
    try {
      const result = await discoverOllamaModels(entered);
      const found = Array.isArray(result.models) ? result.models : [];
      setModels(found);
      setFetchedUrl(entered);
      setChoice("");
      setStatus(
        found.length
          ? `Found ${found.length} model${found.length === 1 ? "" : "s"}. Choose a default below.`
          : "The server is reachable but lists no models. Install a model on that server, then fetch again.",
      );
    } catch (failure) {
      setModels(null);
      setStatus(messageOf(failure));
    } finally {
      setFetching(false);
    }
  };

  const add = async () => {
    const entered = url.trim();
    const model = (choice === MANUAL ? manual : choice).trim();
    if (!entered || !model) {
      setStatus("Enter a server URL and choose a default model (or enter one manually) before adding.");
      return;
    }
    if (choice !== MANUAL && fetchedUrl !== entered) {
      setStatus("The server URL changed. Fetch its models again before adding.");
      return;
    }
    setAdding(true);
    try {
      const { response } = await sendChat(`/add-ollama ${entered} ${model}${name.trim() ? ` ${name.trim()}` : ""}`);
      if (!response.summary.startsWith("Registered Ollama instance ")) {
        setStatus(response.summary);
        return;
      }
      setStatus("Ollama server added. Choose the instance and save the AI provider.");
      setUrl("");
      setName("");
      setModels(null);
      setChoice("");
      setManual("");
      onAdded();
    } catch (failure) {
      setStatus(messageOf(failure));
    } finally {
      setAdding(false);
    }
  };

  return (
    <fieldset className="mt-4 rounded-card border border-border p-3">
      <legend className="px-1 text-[13px] font-semibold">Add Ollama server</legend>
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Name" htmlFor={`${id}-name`}>
          <Input id={`${id}-name`} placeholder="ollama-lab-01" value={name} onChange={(event) => setName(event.target.value)} />
        </Field>
        <Field label="Server URL" htmlFor={`${id}-url`}>
          <div className="flex gap-2">
            <Input
              id={`${id}-url`}
              type="url"
              placeholder="http://203.0.113.30:11434"
              value={url}
              onChange={(event) => changeUrl(event.target.value)}
            />
            <Button type="button" size="sm" variant="secondary" className="h-9" disabled={fetching} onClick={() => void fetchModels()}>
              {fetching ? "Fetching" : "Fetch models"}
            </Button>
          </div>
        </Field>
        <p role="status" className="text-[12px] text-muted-foreground md:col-span-2">
          {status}
        </p>
        <Field label="Default model" htmlFor={`${id}-model`} hint="Lists models only; nothing is downloaded or run.">
          <select id={`${id}-model`} className={controlClass} value={choice} onChange={(event) => setChoice(event.target.value)}>
            <option value="">{models ? (models.length ? "Choose a default model" : "No models found") : "Fetch models, then choose one"}</option>
            {(models ?? []).map((model) => (
              <option key={model.name} value={model.name}>
                {modelLabel(model)}
              </option>
            ))}
            <option value={MANUAL}>Enter a model manually</option>
          </select>
        </Field>
        {choice === MANUAL ? (
          <Field label="Manual model name" htmlFor={`${id}-manual`}>
            <Input id={`${id}-manual`} placeholder="llama3.1:latest" value={manual} onChange={(event) => setManual(event.target.value)} />
          </Field>
        ) : null}
      </div>
      <Button type="button" size="sm" variant="outline" className="mt-3" disabled={adding} onClick={() => void add()}>
        {adding ? "Adding" : "Add Ollama server"}
      </Button>
    </fieldset>
  );
}

export function AiPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const settings = engagement.ai_settings as {
    provider_type?: string;
    default_ollama_instance_id?: string;
    ollama_instances?: Array<{ id: string; name: string; base_url: string; default_model: string }>;
  };
  const instances = settings.ollama_instances ?? [];
  const base = {
    provider_type: settings.provider_type ?? "offline",
    default_ollama_instance_id: settings.default_ollama_instance_id ?? "",
  };
  const { draft, set, reset, dirty } = useDraft(base);
  const save = useSave();

  const submit = () =>
    save.run(async () => {
      const stored = (await saveAiSettings({ ...draft })).ai_settings as typeof settings;
      reset({
        provider_type: stored.provider_type ?? draft.provider_type,
        default_ollama_instance_id: stored.default_ollama_instance_id ?? "",
      });
      onSaved();
    }, "AI provider settings saved.");

  return (
    <div>
      <form
        aria-label="AI provider"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Provider" htmlFor={`${id}-provider`} hint="Offline keeps the deterministic guide only.">
            <select
              id={`${id}-provider`}
              className={controlClass}
              value={draft.provider_type}
              onChange={(event) => set({ provider_type: event.target.value })}
            >
              <option value="offline">Offline</option>
              <option value="ollama">Local Ollama</option>
              <option value="hosted">Hosted, OpenAI-compatible</option>
            </select>
          </Field>
          <Field label="Default Ollama instance" htmlFor={`${id}-instance`}>
            <select
              id={`${id}-instance`}
              className={controlClass}
              value={draft.default_ollama_instance_id}
              onChange={(event) => set({ default_ollama_instance_id: event.target.value })}
            >
              <option value="">None</option>
              {instances.map((instance) => (
                <option key={instance.id} value={instance.id}>
                  {instance.name} ({instance.base_url}, {instance.default_model})
                </option>
              ))}
            </select>
          </Field>
        </div>
        <SaveBar
          label="Save AI provider"
          dirty={dirty}
          saving={save.saving}
          error={save.error}
          saved={save.saved}
          onSave={() => void submit()}
          onDiscard={() => {
            reset(base);
            save.clear();
          }}
        />
      </form>
      <OllamaAdd onAdded={onSaved} />
    </div>
  );
}

export function EnvironmentPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const base = { environment_profile: engagement.rules_of_engagement.environment_profile as string };
  const { draft, set, reset, dirty } = useDraft(base);
  const save = useSave();

  const submit = () =>
    save.run(async () => {
      const stored = await saveEnvironmentProfile(draft.environment_profile);
      reset({ environment_profile: stored.rules_of_engagement.environment_profile });
      onSaved();
    }, "Environment profile saved.");

  return (
    <form
      aria-label="Environment profile"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <p className="mb-3 text-[12px] text-muted-foreground">
        The profile says how much care the engagement needs. It does not widen scope.
      </p>
      <Field label="Profile" htmlFor={`${id}-profile`} className="max-w-sm">
        <select
          id={`${id}-profile`}
          className={controlClass}
          value={draft.environment_profile}
          onChange={(event) => set({ environment_profile: event.target.value })}
        >
          {ENVIRONMENT_PROFILES.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </Field>
      <SaveBar
        label="Save environment profile"
        dirty={dirty}
        saving={save.saving}
        error={save.error}
        saved={save.saved}
        onSave={() => void submit()}
        onDiscard={() => {
          reset(base);
          save.clear();
        }}
      />
    </form>
  );
}

export function LogServerPanel({ engagement, onSaved }: PanelProps) {
  const id = useId();
  const log = engagement.log_server as {
    enabled?: boolean;
    url?: string;
    api_key_reference?: string;
    verify_tls?: boolean;
    event_types?: string[];
  };
  const base = {
    enabled: Boolean(log.enabled),
    url: log.url ?? "",
    api_key_reference: log.api_key_reference ?? "",
    verify_tls: log.verify_tls ?? true,
    event_types: (log.event_types ?? []).join(", "),
  };
  const { draft, set, reset, dirty } = useDraft(base);
  const save = useSave();

  const submit = () =>
    save.run(async () => {
      const stored = (await saveLogServer({ ...draft })).log_server as typeof log;
      reset({
        enabled: Boolean(stored.enabled),
        url: stored.url ?? "",
        api_key_reference: stored.api_key_reference ?? "",
        verify_tls: stored.verify_tls ?? true,
        event_types: (stored.event_types ?? []).join(", "),
      });
      onSaved();
    }, "Log server configuration saved.");

  return (
    <form
      aria-label="Log server"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <p className="mb-3 text-[12px] text-muted-foreground">
        The engagement's event destination and credential reference. Saving does not send anything by itself.
      </p>
      <div className="grid gap-4 md:grid-cols-2">
        <div className="md:col-span-2">
          <CheckRow
            id={`${id}-enabled`}
            label="Send events to the log server"
            checked={draft.enabled}
            onChange={(value) => set({ enabled: value })}
          />
        </div>
        <Field label="URL" htmlFor={`${id}-url`} hint="An http or https URL.">
          <Input id={`${id}-url`} type="url" value={draft.url} onChange={(event) => set({ url: event.target.value })} />
        </Field>
        <Field label="API key reference" htmlFor={`${id}-key`} hint="A reference such as vault:redteam/log-server-api-key, never the key.">
          <Input
            id={`${id}-key`}
            placeholder="vault:redteam/log-server-api-key"
            value={draft.api_key_reference}
            onChange={(event) => set({ api_key_reference: event.target.value })}
          />
        </Field>
        <Field label="Event types" htmlFor={`${id}-types`} hint="Comma separated: audit, finding, evidence.">
          <Input id={`${id}-types`} value={draft.event_types} onChange={(event) => set({ event_types: event.target.value })} />
        </Field>
        <div className="flex items-end pb-1">
          <CheckRow
            id={`${id}-tls`}
            label="Verify TLS certificates"
            checked={draft.verify_tls}
            onChange={(value) => set({ verify_tls: value })}
          />
        </div>
      </div>
      <SaveBar
        label="Save log server"
        dirty={dirty}
        saving={save.saving}
        error={save.error}
        saved={save.saved}
        onSave={() => void submit()}
        onDiscard={() => {
          reset(base);
          save.clear();
        }}
      />
    </form>
  );
}
