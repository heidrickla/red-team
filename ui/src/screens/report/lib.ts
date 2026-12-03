// Helpers the Approvals, Evidence, Findings and Report screens share (F8).
import { useCallback, useState } from "react";

import { ApiError } from "@/api/client";
import type { EngagementPayload, Severity } from "@/api/types";
import { useShell } from "@/shell/context";

export const SEVERITY_ORDER: readonly Severity[] = ["Critical", "High", "Medium", "Low", "Info"];

/** Higher is more severe; an unknown label sorts below Info. */
export function severityRank(severity: string): number {
  const index = SEVERITY_ORDER.indexOf(severity as Severity);
  return index < 0 ? -1 : SEVERITY_ORDER.length - index;
}

export function formatTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso || "unknown time";
  }
  return new Date(parsed).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Single-quotes an argument only when a shell would need it, so the card reads as the command that runs. */
export function shellQuote(arg: string): string {
  return /^[\w@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replace(/'/g, `'\\''`)}'`;
}

export function messageOf(error: unknown): string {
  return error instanceof ApiError ? error.message : String(error);
}

/** Why a change cannot be made right now, or an empty string when it can. */
export function gateReason(payload: EngagementPayload | undefined): string {
  const controls = payload?.engagement.agent_controls;
  if (!controls) {
    return "Loading the engagement.";
  }
  if (controls.stopped) {
    return "This engagement is stopped; nothing can be changed. Reading, export and the report remain.";
  }
  if (controls.frozen) {
    return "This engagement is frozen; resume it to make changes.";
  }
  return "";
}

/**
 * Runs a mutation, turns a refusal into a notification carrying the server's message and
 * reloads the engagement afterwards. `busy` names the action in flight.
 */
export function useAction() {
  const { engagement, notify } = useShell();
  const [busy, setBusy] = useState("");
  const { refresh } = engagement;
  const run = useCallback(
    async <T,>(name: string, failure: string, action: () => Promise<T>): Promise<T | undefined> => {
      setBusy(name);
      try {
        return await action();
      } catch (error) {
        notify({ title: failure, body: messageOf(error), tone: "error" });
        return undefined;
      } finally {
        setBusy("");
        refresh();
      }
    },
    [notify, refresh],
  );
  return { busy, run };
}

export interface CheckpointAction {
  label: string;
  command: string;
}

/** The checkpoint commands the guide offers right now, limited to the ones a screen owns. */
export function checkpointActions(payload: EngagementPayload | undefined, commands: readonly string[]): CheckpointAction[] {
  return (payload?.workflow.actions ?? [])
    .filter((item): item is CheckpointAction => typeof item.command === "string" && commands.includes(item.command))
    .map(({ label, command }) => ({ label, command }));
}

/** Newest first by creation time, then by id for records created in the same second. */
export function newestFirst<T extends { id: string; created_at: string }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => {
    const delta = Date.parse(b.created_at) - Date.parse(a.created_at);
    return delta || b.id.localeCompare(a.id, undefined, { numeric: true });
  });
}
