// The cards for what happens to a node after it is added: a running setup, an update and a removal.
import { type ReactNode, useEffect, useId, useState } from "react";

import { getNodeSetup, removeNode, startNodeSetup } from "@/api/client";
import type { ExecutionNode, NodeRemoved, NodeSetup } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { cn } from "@/lib/utils";
import { Card, Field } from "../settings/parts";
import { messageOf } from "../settings/hooks";

const POLL_MS = 1_500;

/** The setup's steps while it runs, then how it ended. */
export function SetupCard({
  job,
  onChange,
  onDismiss,
  onSettings,
}: {
  job: NodeSetup;
  onChange: (job: NodeSetup) => void;
  onDismiss: () => void;
  onSettings: () => void;
}) {
  useEffect(() => {
    if (job.state !== "running") return;
    const timer = setInterval(() => {
      // A missed poll is made up by the next one.
      getNodeSetup().then((next) => next && onChange(next), () => undefined);
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [job.state, onChange]);

  const running = job.state === "running";
  const title = running
    ? `${job.kind === "add" ? "Setting up" : "Updating"} ${job.name}`
    : job.state === "failed"
      ? `${job.name} was not set up`
      : `${job.name} is ${job.ready ? "ready" : "not ready"}`;
  return (
    <Card title={title} hint={running ? "This downloads several gigabytes and can take half an hour. You can leave this page." : undefined}>
      <ol className="flex flex-col gap-1 text-[13px]">
        {job.steps.map((step, index) => {
          const done = index < job.step || job.state === "done";
          const current = index === job.step && !done;
          return (
            <li key={step} aria-current={current ? "step" : undefined} className={cn(done ? "text-ok" : current ? "text-foreground" : "text-subtle")}>
              {index + 1}. {step}
              {current && job.detail ? <span className="text-muted-foreground">: {job.detail}</span> : null}
              {done ? " (done)" : null}
            </li>
          );
        })}
      </ol>
      {job.state === "failed" ? (
        <p role="alert" className="mt-3 text-[13px] wrap-anywhere text-serious">
          {job.error}
        </p>
      ) : null}
      {job.state === "done" && !job.ready ? (
        <ul className="mt-3 list-disc pl-5 text-[12px] text-serious">
          {[...job.failed.map((item) => `Not installed: ${item}`), ...job.warnings].map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      ) : null}
      {job.ready && job.next_step ? <p className="mt-3 text-[13px]">{job.next_step}</p> : null}
      {running ? null : (
        <div className="mt-4 flex gap-3 border-t border-border pt-3">
          {job.ready && job.next_step ? (
            <Button type="button" size="sm" onClick={onSettings}>
              Open Settings
            </Button>
          ) : null}
          <Button type="button" size="sm" variant="ghost" onClick={onDismiss}>
            Close
          </Button>
        </div>
      )}
    </Card>
  );
}

function Confirm({
  title,
  hint,
  action,
  busyLabel,
  children,
  run,
  onCancel,
}: {
  title: string;
  hint: string;
  action: string;
  busyLabel: string;
  children?: ReactNode;
  run: () => Promise<void>;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);
  return (
    <Card title={title} hint={hint}>
      <form
        aria-label={title}
        onSubmit={(event) => {
          event.preventDefault();
          setBusy(true);
          setRefusal(null);
          run().catch((failure: unknown) => {
            setRefusal(messageOf(failure));
            setBusy(false);
          });
        }}
      >
        {children}
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-border pt-3">
          <Button type="submit" size="sm" disabled={busy}>
            {busy ? busyLabel : action}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
          {refusal ? (
            <p role="alert" className="text-[12px] text-serious">
              {refusal}
            </p>
          ) : null}
        </div>
      </form>
    </Card>
  );
}

export function UpdateNode({ node, onStarted, onCancel }: { node: ExecutionNode; onStarted: (job: NodeSetup) => void; onCancel: () => void }) {
  const id = useId();
  const [password, setPassword] = useState("");
  return (
    <Confirm
      title={`Update ${node.name}`}
      hint="Installs the tool versions this console expects and checks the node. What already matches is kept. Nothing runs on the node until it is ready again."
      action="Update"
      busyLabel="Starting"
      onCancel={onCancel}
      run={async () => {
        const typed = password;
        setPassword("");
        onStarted(await startNodeSetup({ id: node.id, password: typed }));
      }}
    >
      <Field label={`Password of ${node.username}`} htmlFor={`${id}-password`} hint="Runs sudo on the machine this once. It is not kept. Leave it empty if sudo there asks for none." className="max-w-md">
        <Input id={`${id}-password`} type="password" autoComplete="off" value={password} onChange={(event) => setPassword(event.target.value)} />
      </Field>
    </Confirm>
  );
}

export function RemoveNode({ node, onRemoved, onCancel }: { node: ExecutionNode; onRemoved: (removed: NodeRemoved) => void; onCancel: () => void }) {
  return (
    <Confirm
      title={`Remove ${node.name}`}
      hint="This console forgets the node and deletes the SSH key it made for it. The machine is not contacted: its tools stay, and the next message lists them with the commands that clear them. Runs and evidence are kept."
      action="Remove node"
      busyLabel="Removing"
      onCancel={onCancel}
      run={async () => onRemoved(await removeNode(node.id))}
    />
  );
}

/** What a removed node's machine still has. */
export function LeftCard({ removed, onDismiss }: { removed: NodeRemoved; onDismiss: () => void }) {
  return (
    <Card
      title={`${removed.node.name} removed`}
      hint={`These stay on ${removed.node.address}. To clear one, sign in there as ${removed.node.username} and run its command.`}
    >
      <dl className="flex flex-col gap-2 text-[13px]">
        {removed.left.map((item) => (
          <div key={item.what}>
            <dt>{item.what}</dt>
            <dd className="font-mono text-[12px] wrap-anywhere text-muted-foreground">{item.clear}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-4 border-t border-border pt-3">
        <Button type="button" size="sm" variant="ghost" onClick={onDismiss}>
          Close
        </Button>
      </div>
    </Card>
  );
}
