import { useId, useState } from "react";

import { readHostKey, startNodeSetup } from "@/api/client";
import type { NodeHostKey, NodeSetup } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Card, Field } from "../settings/parts";
import { messageOf } from "../settings/hooks";
import { addressError, USER_RE } from "./form";

type Errors = Partial<Record<"address" | "username" | "port" | "password", string>>;

/** Sets up a machine: where it is, then its fingerprint and password with what will change. */
export function AddNode({
  hidden,
  onStarted,
  onByHand,
  onCancel,
}: {
  /** Kept mounted while its setup runs, so a refused password does not lose the rest. */
  hidden: boolean;
  onStarted: (job: NodeSetup) => void;
  onByHand: () => void;
  onCancel: () => void;
}) {
  const id = useId();
  const [address, setAddress] = useState("");
  const [username, setUsername] = useState("");
  const [port, setPort] = useState("22");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [machine, setMachine] = useState<NodeHostKey | null>(null);
  const [errors, setErrors] = useState<Errors>({});
  const [refusal, setRefusal] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const attempt = async (action: () => Promise<void>) => {
    setBusy(true);
    setRefusal(null);
    try {
      await action();
    } catch (failure) {
      setRefusal(messageOf(failure));
    } finally {
      setBusy(false);
    }
  };

  const find = () => {
    const found: Errors = {};
    const addressProblem = addressError(address);
    if (addressProblem) found.address = addressProblem;
    if (!USER_RE.test(username.trim())) found.username = "Give the name of a user on that machine.";
    if (!/^\d+$/.test(port.trim()) || Number(port) < 1 || Number(port) > 65535) found.port = "The SSH port must be between 1 and 65535.";
    setErrors(found);
    if (Object.keys(found).length) return;
    void attempt(async () => {
      const shown = await readHostKey(address.trim(), Number(port), username.trim());
      setMachine(shown);
      setName((current) => current || shown.name);
    });
  };

  const start = (shown: NodeHostKey) => {
    const typed = password;
    setPassword("");
    void attempt(async () => {
      onStarted(
        await startNodeSetup({
          name: name.trim(),
          address: address.trim(),
          port: Number(port),
          username: username.trim(),
          host_key: shown.key,
          password: typed,
        }),
      );
    });
  };

  const text = (key: "address" | "username" | "port", label: string, value: string, set: (value: string) => void, hint: string, placeholder = "") => (
    <Field label={label} htmlFor={`${id}-${key}`} hint={hint} error={errors[key]}>
      <Input
        id={`${id}-${key}`}
        value={value}
        placeholder={placeholder}
        className="font-mono"
        autoComplete="off"
        aria-invalid={errors[key] ? true : undefined}
        onChange={(event) => set(event.target.value)}
      />
    </Field>
  );

  return (
    <div className={hidden ? "hidden" : undefined}>
      <Card title="Add node" hint="Turns an Ubuntu 24.04 machine you own into a host that runs approved tools.">
        <form
          aria-label="Add node"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            if (machine) start(machine);
            else find();
          }}
        >
          {machine ? (
            <div className="flex flex-col gap-4">
              <div>
                <p className="text-[13px]">
                  The machine at <span className="font-mono">{address.trim()}</span> shows this host key fingerprint:
                </p>
                <p className="my-1 font-mono text-[13px] font-semibold wrap-anywhere">{machine.fingerprint}</p>
                <p className="text-[12px] text-muted-foreground">
                  Run <code className="font-mono">{machine.compare}</code> on the machine itself. The two must be the same, or something else is answering at that address.
                </p>
              </div>
              <div>
                <p className="text-[13px]">Setting it up:</p>
                <ul className="mt-1 list-disc pl-5 text-[12px] text-muted-foreground">
                  {machine.changes.map((change) => (
                    <li key={change}>{change}</li>
                  ))}
                </ul>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                <Field label={`Password of ${username.trim()}`} htmlFor={`${id}-password`} hint="Signs in and runs sudo this once. It is not kept.">
                  <Input id={`${id}-password`} type="password" autoComplete="off" value={password} onChange={(event) => setPassword(event.target.value)} />
                </Field>
                <Field label="Name" htmlFor={`${id}-name`} hint="What this console calls the node.">
                  <Input id={`${id}-name`} value={name} onChange={(event) => setName(event.target.value)} />
                </Field>
              </div>
            </div>
          ) : (
            <div className="grid gap-4 md:grid-cols-3">
              {text("address", "Address", address, setAddress, "Its IP address; a hostname is never resolved.", "203.0.113.20")}
              {text("username", "User", username, setUsername, "A user on it that may use sudo. The tools run as this user.", "redteam")}
              {text("port", "SSH port", port, setPort, "22 unless you changed it.")}
            </div>
          )}
          <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-border pt-3">
            <Button type="submit" size="sm" disabled={busy}>
              {machine ? (busy ? "Starting" : "It matches: set up") : busy ? "Asking the machine" : "Continue"}
            </Button>
            {machine ? (
              <Button type="button" size="sm" variant="ghost" onClick={() => setMachine(null)}>
                Back
              </Button>
            ) : (
              <Button type="button" size="sm" variant="ghost" onClick={onByHand}>
                Enter a prepared node by hand
              </Button>
            )}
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
    </div>
  );
}
