// Renders an adapter's field list from its JSON alone. Remount it (a new key) to reset it for another tool or host.

import { type Ref, useContext, useId, useImperativeHandle, useState } from "react";
import { ChatSessionContext } from "@/chat/hooks";
import { Label } from "@/libs/origin/ui/label";
import { cn } from "@/lib/utils";
import { checkField } from "./checks";
import { EMPTY_CONTEXT, formErrors, formValues, initialValues, kindNote, type Line, noteLine, scopeLine } from "./form";
import { WIDE_KINDS, WIDGETS } from "./registry";
import type { AssetOption, FieldContext, FieldSpec, RunOption } from "./types";

export interface FieldFormHandle {
  // The options dict for /api/tool-prepare.
  values(): Record<string, string>;
  // Client-side refusals by field name; also shows every one, including empty required fields.
  check(): Record<string, string>;
  // Sets one field as a chat draft does: no onChange and no manual-edit mark.
  setValue(name: string, value: string): void;
}

export interface FieldFormProps {
  fields: FieldSpec[];
  workingTarget?: string;
  allowedAssets: string[];
  assets?: AssetOption[];
  runs?: RunOption[];
  nodeDataRoot?: string;
  hostLabel?: string;
  // The server's 400 message, by the field it concerns.
  serverErrors?: Record<string, string>;
  onChange?: (options: Record<string, string>) => void;
  ref?: Ref<FieldFormHandle>;
}

const TONE: Record<Line["tone"], string> = {
  ok: "text-ok",
  warn: "text-warn",
  error: "text-serious",
  plain: "text-subtle",
};

export function FieldForm({
  fields,
  workingTarget = "",
  allowedAssets,
  assets = [],
  runs = [],
  nodeDataRoot = "",
  hostLabel = "",
  serverErrors = {},
  onChange,
  ref,
}: FieldFormProps) {
  const context: FieldContext = { ...EMPTY_CONTEXT, workingTarget, allowedAssets, assets, runs, nodeDataRoot, hostLabel };
  const [state, setState] = useState(() => initialValues(fields, context));
  const [showAll, setShowAll] = useState(false);
  const baseId = useId();
  const drafts = useContext(ChatSessionContext).drafts;

  useImperativeHandle(ref, () => ({
    values: () => formValues(fields, state, context),
    check: () => {
      setShowAll(true);
      return formErrors(fields, state, context);
    },
    setValue: (name, value) => {
      if (fields.some((field) => field.name === name)) setState((current) => ({ ...current, [name]: value }));
    },
  }));

  // A user edit: later chat drafts keep away from it (chat draft ids are the field names).
  const update = (name: string, value: string) => {
    const next = { ...state, [name]: value };
    setState(next);
    drafts.noteManualEdit(name);
    onChange?.(formValues(fields, next, context));
  };

  return (
    <div className="grid grid-cols-2 content-start gap-x-4 gap-y-3">
      {fields.map((field) => {
        const Widget = WIDGETS[field.kind];
        const value = state[field.name] ?? "";
        const inputId = `${baseId}-${field.name}`;
        const lineId = `${inputId}-line`;
        const clientError = value.trim() !== "" || showAll ? checkField(field, value, context) : null;
        const error = serverErrors[field.name] ?? clientError;
        const line: Line | null = error
          ? { tone: "error", text: error }
          : (scopeLine(field, value, context) ?? noteLine(field, context));
        return (
          <div
            className={cn("min-w-0", WIDE_KINDS.has(field.kind) && "col-span-2")}
            data-field={field.name}
            data-kind={field.kind}
            key={field.name}
          >
            <div className="mb-[5px] flex items-baseline gap-1.5">
              <Label className="text-[12.5px] font-medium" htmlFor={inputId} id={`${inputId}-label`}>
                {field.label}
              </Label>
              <em className="ml-auto font-mono text-[11.5px] font-normal not-italic text-subtle">{kindNote(field)}</em>
            </div>
            <Widget
              context={context}
              describedBy={lineId}
              field={field}
              inputId={inputId}
              invalid={Boolean(error)}
              onChange={(next) => update(field.name, next)}
              value={value}
            />
            <div
              className={cn("mt-1 min-h-[1em] text-[11.5px]", line && TONE[line.tone])}
              id={lineId}
              role={line?.tone === "error" ? "alert" : undefined}
            >
              {line?.text}
            </div>
          </div>
        );
      })}
    </div>
  );
}
