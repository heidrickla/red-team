// Stand-ins for each screen; the screen tasks (F6 to F9) replace these one by one in Screens.tsx.
import type { RouteMatch } from "@/shell/routes";
import { SCREEN_LABELS } from "@/shell/routes";

export interface ScreenProps {
  route: RouteMatch;
}

const BUILT_IN: Record<RouteMatch["screen"], string> = {
  tasks: "F6",
  runs: "F7",
  run: "F7",
  approvals: "F8",
  evidence: "F8",
  findings: "F8",
  traffic: "F10",
  oast: "F10",
  report: "F8",
  scope: "F9",
  nodes: "F9",
  audit: "F9",
  library: "F9",
  settings: "F9",
};

export function Placeholder({ route }: ScreenProps) {
  const title = route.screen === "run" ? `Run ${route.id ?? ""}` : SCREEN_LABELS[route.screen];
  return (
    <section aria-labelledby="screen-title">
      <div className="mb-4">
        <h1 id="screen-title" className="text-[20px] font-semibold">
          {title}
        </h1>
        <p className="mt-0.5 text-muted-foreground">This screen is built in task {BUILT_IN[route.screen]}.</p>
      </div>
      <div className="card rounded-card border border-border bg-card p-4 text-[13px] text-muted-foreground">
        The shell around it (navigation, status island, chat and notifications) is live.
      </div>
    </section>
  );
}

export function NotFound({ path }: { path: string }) {
  return (
    <section aria-labelledby="screen-title">
      <h1 id="screen-title" className="text-[20px] font-semibold">
        No such page
      </h1>
      <p className="mt-0.5 text-muted-foreground">The console has no page at {path}.</p>
    </section>
  );
}
