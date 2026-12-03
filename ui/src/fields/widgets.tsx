// One widget per FieldKind (docs/UI_DESIGN.md, "Field kind to widget"); each reads only the field JSON and the context.

import { useState } from "react";
import { cn } from "@/lib/utils";
import { accountDigits, joinOrigin, type OriginParts, splitOrigin } from "./checks";
import { Frame, End, NativeSelect, Prefix, Segmented, TokenInput, bareInput, monoInput } from "./parts";
import type { WidgetProps } from "./types";

function TextBox({
  inputId,
  describedBy,
  invalid,
  value,
  onChange,
  placeholder,
  end,
  prefix,
  mono = true,
  inputMode,
}: Pick<WidgetProps, "inputId" | "describedBy" | "invalid" | "value" | "onChange"> & {
  placeholder?: string;
  end?: string;
  prefix?: string;
  mono?: boolean;
  inputMode?: "numeric" | "text";
}) {
  return (
    <Frame invalid={invalid}>
      {prefix ? <Prefix>{prefix}</Prefix> : null}
      <input
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        autoComplete="off"
        className={cn(bareInput, mono && monoInput)}
        id={inputId}
        inputMode={inputMode}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        spellCheck={false}
        value={value}
      />
      {end ? <End>{end}</End> : null}
    </Frame>
  );
}

export function IpField(props: WidgetProps) {
  const working = props.context.workingTarget !== "" && props.value.trim() === props.context.workingTarget;
  return <TextBox {...props} end={working ? "working target" : undefined} placeholder="198.51.100.5" />;
}

export function CidrField(props: WidgetProps) {
  const limit = props.field.maximum || 1;
  return <TextBox {...props} end={`up to ${limit} addresses`} placeholder="198.51.100.0/26" />;
}

export function OriginField({ field, value, onChange, inputId, describedBy, invalid, context }: WidgetProps) {
  const parts = splitOrigin(value);
  const set = (change: Partial<OriginParts>) => onChange(joinOrigin({ ...parts, ...change }));
  const working = context.workingTarget !== "" && parts.host === context.workingTarget;
  return (
    <Frame invalid={invalid}>
      <button
        aria-label={`${field.label} scheme, ${parts.scheme}`}
        className="bare shrink-0 rounded-[5px] font-mono text-[12px] text-subtle hover:text-foreground"
        onClick={() => set({ scheme: parts.scheme === "https" ? "http" : "https" })}
        type="button"
      >
        {parts.scheme}://
      </button>
      <input
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        autoComplete="off"
        className={cn(bareInput, monoInput)}
        id={inputId}
        onChange={(event) => set({ host: event.target.value })}
        placeholder="198.51.100.5"
        spellCheck={false}
        value={parts.host}
      />
      <Prefix>:</Prefix>
      <input
        aria-label={`${field.label} port`}
        className={cn(bareInput, monoInput, "w-14 flex-none")}
        inputMode="numeric"
        onChange={(event) => set({ port: event.target.value })}
        placeholder={parts.scheme === "https" ? "443" : "80"}
        value={parts.port}
      />
      <End>{working ? "working target" : "no path, query or credentials"}</End>
    </Frame>
  );
}

export function PortsField(props: WidgetProps) {
  return <TokenInput {...props} limit={props.field.maximum || 32} placeholder="22" />;
}

export function PortField(props: WidgetProps) {
  return <TextBox {...props} end="1 to 65535" inputMode="numeric" placeholder={props.field.default || "443"} />;
}

export function IntField(props: WidgetProps) {
  const { minimum, maximum } = props.field;
  return <TextBox {...props} end={`${minimum} to ${maximum}`} inputMode="numeric" />;
}

// Up to five choices draw as a segmented control, more as a select.
export function ChoiceField({ field, value, onChange, inputId, describedBy, invalid }: WidgetProps) {
  if (field.choices.length <= 5) {
    return (
      <Segmented
        describedBy={describedBy}
        labelledBy={`${inputId}-label`}
        onChange={onChange}
        optional={!field.required}
        options={field.choices}
        value={value}
      />
    );
  }
  return (
    <NativeSelect
      describedBy={describedBy}
      inputId={inputId}
      invalid={invalid}
      onChange={onChange}
      options={field.choices.map((choice) => ({ value: choice, label: choice }))}
      placeholder={field.required ? "Choose one" : "None"}
      value={value}
    />
  );
}

export function DomainField(props: WidgetProps) {
  return <TextBox {...props} placeholder="lab.example.com" />;
}

// The name sent as TLS SNI (and HTTP Host) to the run's IP; it is never resolved and authorizes nothing.
export function ServerNameField(props: WidgetProps) {
  return <TextBox {...props} placeholder="device.lab.example" />;
}

export function AdDomainField(props: WidgetProps) {
  return <TextBox {...props} placeholder="corp.lab.example" />;
}

export function K8sNodeField(props: WidgetProps) {
  return <TextBox {...props} placeholder="worker-1" />;
}

export function ImageField(props: WidgetProps) {
  return <TextBox {...props} placeholder="registry.lab/app:1.2" />;
}

export function AwsProfileField(props: WidgetProps) {
  return <TextBox {...props} placeholder="lab-audit" />;
}

export function AccountField(props: WidgetProps) {
  return <TextBox {...props} placeholder="svc-audit" />;
}

// Twelve digits, shown in groups of four for reading; the submitted value is digits only.
export function AwsAccountField(props: WidgetProps) {
  const grouped = (text: string) =>
    /^[0-9\s]*$/.test(text) ? (accountDigits(text).match(/.{1,4}/g) ?? []).join(" ") : text;
  return (
    <TextBox
      {...props}
      inputMode="numeric"
      onChange={(text) => props.onChange(grouped(text))}
      placeholder="1111 2222 3333"
      value={grouped(props.value)}
    />
  );
}

export function RegionsField(props: WidgetProps) {
  return <TokenInput {...props} limit={props.field.maximum || 4} placeholder="us-east-1" />;
}

// A path on the console host. The console has no upload route, so the picker only names the file.
export function LocalFileField(props: WidgetProps) {
  const [picked, setPicked] = useState("");
  return (
    <div className="flex flex-col gap-1">
      <div className="flex gap-1.5">
        <div className="min-w-0 flex-1">
          <TextBox {...props} placeholder="/path/on/the/console/host" />
        </div>
        <label className="inline-flex h-[34px] shrink-0 cursor-pointer items-center rounded-button border border-border bg-raised px-2.5 text-[12.5px] hover:bg-raised-hover">
          Choose file
          <input
            aria-label={`${props.field.label} file picker`}
            className="sr-only"
            onChange={(event) => setPicked(event.target.files?.[0]?.name ?? "")}
            type="file"
          />
        </label>
      </div>
      {picked ? (
        <div className="text-[11.5px] text-warn">
          Picked {picked}. The browser does not reveal its folder; type its full path on the console host.
        </div>
      ) : null}
    </div>
  );
}

// A path under the executing node's data root, which is shown as a fixed prefix.
export function NodePathField(props: WidgetProps) {
  const root = props.context.nodeDataRoot.replace(/\/+$/, "");
  if (!root) return <TextBox {...props} placeholder="/absolute/path" />;
  const typed = props.value.startsWith(`${root}/`) ? props.value.slice(root.length + 1) : props.value;
  return <TextBox {...props} prefix={`${root}/`} value={typed} />;
}

export function RunRefField({ field, value, onChange, inputId, describedBy, invalid, context }: WidgetProps) {
  const runs = context.runs.filter(
    (run) => run.status === "completed" && (!field.ref_tool || run.tool === field.ref_tool),
  );
  return (
    <NativeSelect
      describedBy={describedBy}
      inputId={inputId}
      invalid={invalid}
      onChange={onChange}
      options={runs.map((run) => ({
        value: run.id,
        label: `${run.tool} ${run.id.slice(0, 8)}${run.created_at ? ` ${run.created_at}` : ""}`,
      }))}
      placeholder={runs.length ? "Choose a completed run" : "No completed run"}
      value={value}
    />
  );
}

export function AssetField({ value, onChange, inputId, describedBy, invalid, context }: WidgetProps) {
  return (
    <NativeSelect
      describedBy={describedBy}
      inputId={inputId}
      invalid={invalid}
      onChange={onChange}
      options={context.assets.map((asset) => ({
        value: asset.id,
        label: [asset.name || asset.id, asset.address].filter(Boolean).join(" "),
      }))}
      placeholder={context.assets.length ? "Choose an inventory asset" : "No inventory assets"}
      value={value}
    />
  );
}
