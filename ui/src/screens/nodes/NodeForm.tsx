import { useId, useState } from "react";

import { saveNode } from "@/api/client";
import type { ExecutionNode } from "@/api/types";
import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Card, Field } from "../settings/parts";
import { messageOf, textareaClass } from "../settings/hooks";
import { checkNodeForm, type NodeErrors, type NodeValues, valuesOf } from "./form";

/** Adds a node, or edits `node`. Remount it (a new key) to start another. */
export function NodeForm({
  node,
  onSaved,
  onCancel,
}: {
  node?: ExecutionNode;
  onSaved: (saved: ExecutionNode) => void;
  onCancel: () => void;
}) {
  const id = useId();
  const [values, setValues] = useState<NodeValues>(() => valuesOf(node));
  const [errors, setErrors] = useState<NodeErrors>({});
  const [refusal, setRefusal] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const change = (key: keyof NodeValues, value: string) => {
    setValues((current) => ({ ...current, [key]: value }));
    setErrors((current) => ({ ...current, [key]: undefined }));
  };

  const submit = async () => {
    const { errors: found, body } = checkNodeForm(values, node);
    setErrors(found);
    setRefusal(null);
    if (!body) {
      return;
    }
    setSaving(true);
    try {
      onSaved(await saveNode(body));
    } catch (failure) {
      setRefusal(messageOf(failure));
    } finally {
      setSaving(false);
    }
  };

  const text = (key: keyof NodeValues, label: string, extra: { hint?: string; placeholder?: string; mono?: boolean; className?: string } = {}) => (
    <Field label={label} htmlFor={`${id}-${key}`} hint={extra.hint} error={errors[key]} className={extra.className}>
      <Input
        id={`${id}-${key}`}
        value={values[key]}
        placeholder={extra.placeholder}
        className={extra.mono ? "font-mono" : undefined}
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={errors[key] ? `${id}-${key}-error` : undefined}
        onChange={(event) => change(key, event.target.value)}
      />
    </Field>
  );

  return (
    <Card title={node ? `Edit ${node.name}` : "Add node"} hint="A node runs approved tools over SSH. A changed connection must pass its health check again.">
      <form
        aria-label={node ? `Edit ${node.name}` : "Add node"}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="grid gap-4 md:grid-cols-3">
          {text("name", "Name", { placeholder: "kali-lab-01" })}
          {text("address", "Address", { hint: "An IP literal; a hostname is never resolved.", placeholder: "203.0.113.20", mono: true })}
          {text("port", "SSH port", { mono: true })}
          {text("username", "SSH user", { placeholder: "redteam", mono: true })}
          {text("identity_file", "Identity file", { hint: "A private key path on the console host.", placeholder: "~/.ssh/redteam_node", mono: true, className: "md:col-span-2" })}
          {text("working_directory", "Working directory", { hint: "Absolute path on the node; blank keeps the default.", placeholder: "/opt/redteam", mono: true })}
          {text("data_root", "Data root", { hint: "Where runs write on the node; blank uses <working directory>/data.", placeholder: "/opt/redteam/data", mono: true })}
          {text("os_label", "OS label")}
          <Field
            label="Host key"
            htmlFor={`${id}-host_key`}
            hint={`Paste the line from "ssh-keyscan -p ${values.port || 22} ${values.address || "<address>"}". Only its key is kept, pinned to this address and port.`}
            error={errors.host_key}
            className="md:col-span-3"
          >
            <textarea
              id={`${id}-host_key`}
              className={textareaClass}
              rows={2}
              placeholder="203.0.113.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
              value={values.host_key}
              aria-invalid={errors.host_key ? true : undefined}
              aria-describedby={errors.host_key ? `${id}-host_key-error` : undefined}
              onChange={(event) => change("host_key", event.target.value)}
            />
          </Field>
          {text("known_hosts_file", "known_hosts file", { hint: "Instead of a pasted key: a file on the console host.", mono: true, className: "md:col-span-3" })}
          <Field label="Notes" htmlFor={`${id}-notes`} className="md:col-span-3">
            <textarea
              id={`${id}-notes`}
              className={textareaClass}
              rows={2}
              value={values.notes}
              onChange={(event) => change("notes", event.target.value)}
            />
          </Field>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-border pt-3">
          <Button type="submit" size="sm" disabled={saving}>
            {saving ? "Saving" : node ? "Save node" : "Add node"}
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
