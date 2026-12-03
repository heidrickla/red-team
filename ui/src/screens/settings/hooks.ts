import { useCallback, useState } from "react";

import { ApiError } from "@/api/client";
import { cn } from "@/lib/utils";

export function messageOf(error: unknown): string {
  return error instanceof ApiError ? error.message : error instanceof Error ? error.message : String(error);
}

export const controlClass =
  "h-9 w-full min-w-0 rounded-button border border-border bg-page px-3 text-[13px] text-foreground outline-none placeholder:text-subtle focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 aria-invalid:border-serious disabled:opacity-50";
export const textareaClass = cn(controlClass, "h-auto min-h-20 py-2 font-mono leading-5");

/**
 * A form draft over the saved value. A background refresh replaces the draft only while it has
 * no edits; after a save, `reset` takes what the server stored.
 */
export function useDraft<T>(base: T) {
  const key = JSON.stringify(base);
  const [state, setState] = useState({ key, draft: base });
  let { draft } = state;
  if (state.key !== key) {
    const edited = JSON.stringify(state.draft) !== state.key;
    draft = edited ? state.draft : base;
    setState({ key, draft });
  }
  const set = useCallback((patch: Partial<T>) => setState((current) => ({ ...current, draft: { ...current.draft, ...patch } })), []);
  const reset = useCallback((next: T) => setState({ key: JSON.stringify(next), draft: next }), []);
  return { draft, set, reset, dirty: JSON.stringify(draft) !== key };
}

/** Runs a save, keeping its busy state, the server's refusal and the confirmation. */
export function useSave() {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const run = useCallback(async (action: () => Promise<void>, done: string): Promise<boolean> => {
    setSaving(true);
    setError(null);
    try {
      await action();
      setSaved(done);
      return true;
    } catch (failure) {
      setSaved(null);
      setError(messageOf(failure));
      return false;
    } finally {
      setSaving(false);
    }
  }, []);
  const clear = useCallback(() => {
    setError(null);
    setSaved(null);
  }, []);
  return { saving, error, saved, run, clear };
}
