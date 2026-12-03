import { createContext, useContext } from "react";

import type { EngagementState } from "@/api/poll";

export interface Notice {
  title: string;
  body: string;
  tone?: "info" | "error";
}

export interface ShellContextValue {
  engagement: EngagementState;
  /** Navigates to a console path. */
  go: (path: string) => void;
  /** Shows a notification in the stack, e.g. a refusal with the server's message. */
  notify: (notice: Notice) => void;
}

export const ShellContext = createContext<ShellContextValue | null>(null);

/** The shell's engagement state, navigation and notifications, for any screen. */
export function useShell(): ShellContextValue {
  const value = useContext(ShellContext);
  if (!value) {
    throw new Error("useShell must be used inside the Shell");
  }
  return value;
}
