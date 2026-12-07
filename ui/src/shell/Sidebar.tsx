import {
  BookOpen,
  Check,
  Activity,
  ClipboardList,
  Cog,
  FileText,
  Flag,
  ListChecks,
  type LucideIcon,
  PlayCircle,
  Radio,
  ScrollText,
  Server,
  Settings,
  Target,
  Goal,
  FileBarChart,
} from "lucide-react";
import type { MouseEvent } from "react";

import type { EngagementPayload } from "@/api/types";
import { cn } from "@/lib/utils";
import { navCounts, type NavCounts } from "@/shell/derive";
import { isOversightScreen, pathFor, type ScreenId } from "@/shell/routes";

interface NavItem {
  screen: Exclude<ScreenId, "run">;
  label: string;
  icon: LucideIcon;
  count?: (counts: NavCounts) => { text: string; alert?: boolean } | undefined;
}

const nonZero = (value: number, text = String(value)) => (value ? { text } : undefined);

const WORK: NavItem[] = [
  { screen: "tasks", label: "Tasks", icon: ListChecks, count: (c) => nonZero(c.tasks) },
  {
    screen: "runs",
    label: "Runs",
    icon: PlayCircle,
    count: (c) => (c.running ? { text: `${c.running} running` } : nonZero(c.runs)),
  },
  {
    screen: "approvals",
    label: "Approvals",
    icon: Check,
    count: (c) => (c.approvals ? { text: String(c.approvals), alert: true } : undefined),
  },
  { screen: "evidence", label: "Evidence", icon: FileText, count: (c) => nonZero(c.evidence) },
  { screen: "findings", label: "Findings", icon: Flag, count: (c) => nonZero(c.findings) },
  { screen: "traffic", label: "Traffic", icon: Activity },
  { screen: "oast", label: "OAST", icon: Radio },
  { screen: "report", label: "Report", icon: FileBarChart },
];

const ENGAGEMENT: NavItem[] = [
  { screen: "scope", label: "Scope", icon: Target },
  { screen: "nodes", label: "Nodes", icon: Server, count: (c) => nonZero(c.nodes) },
  { screen: "audit", label: "Audit log", icon: ScrollText },
  { screen: "library", label: "Library", icon: BookOpen },
  { screen: "settings", label: "Settings", icon: Settings },
];

const OVERSIGHT: NavItem[] = [
  { screen: "goals", label: "Goals", icon: Goal },
  { screen: "planner", label: "Planner", icon: ClipboardList },
  { screen: "worker", label: "Worker", icon: Cog },
];

export interface SidebarProps {
  payload: EngagementPayload | undefined;
  current: ScreenId | undefined;
  go: (path: string) => void;
}

export function Sidebar({ payload, current, go }: SidebarProps) {
  const readOnly = isOversightScreen(current);
  const counts = payload ? navCounts(payload) : undefined;
  const active = current === "run" ? "runs" : current;
  const admin = payload?.engagement.admin_authority.admin_name || payload?.engagement.operator || "";
  const operatorIsAdmin = payload ? admin === payload.engagement.operator : false;

  const link = (item: NavItem) => {
    const href = pathFor(item.screen);
    const count = counts && item.count?.(counts);
    const Icon = item.icon;
    return (
      <a
        key={item.screen}
        href={href}
        onClick={(event: MouseEvent) => {
          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) {
            return;
          }
          event.preventDefault();
          go(href);
        }}
        aria-current={active === item.screen ? "page" : undefined}
        className="flex items-center gap-2.5 rounded-button px-2 py-[7px] text-muted-foreground hover:bg-raised hover:text-foreground aria-[current=page]:bg-raised aria-[current=page]:text-primary"
      >
        <Icon aria-hidden="true" className="size-4 shrink-0" strokeWidth={1.75} />
        {item.label}
        {count ? (
          <span
            data-testid={`count-${item.screen}`}
            className={cn(
              "ml-auto text-[12px] tabular-nums text-subtle",
              count.alert && "rounded-full bg-primary px-[7px] font-semibold text-primary-foreground",
            )}
          >
            {count.text}
          </span>
        ) : null}
      </a>
    );
  };

  return (
    <aside className="sticky top-0 flex h-screen flex-col border-r border-border bg-card px-3 py-4" aria-label="Console">
      <div className="flex items-center gap-2.5 px-2 pb-3">
        <div className="grid size-7 place-items-center rounded-button bg-primary font-mono text-[13px] font-bold text-primary-foreground shadow-[0_0_14px_rgba(var(--cyan-rgb),calc(.45*var(--glow)))]">R</div>
        <div className="min-w-0">
          <b className="block font-mono text-[13px] font-semibold tracking-[.18em] uppercase">Red Team</b>
          <span className="block truncate text-[12px] text-muted-foreground">{readOnly ? "Oversight" : payload?.engagement.name ?? "Loading"}</span>
        </div>
      </div>
      <nav aria-label="Screens" className="min-h-0 overflow-y-auto">
        {WORK.map(link)}
        <div className="px-2 pt-4 pb-1 font-mono text-[11px] tracking-[.2em] text-subtle uppercase">Oversight</div>
        {OVERSIGHT.map(link)}
        <div className="px-2 pt-4 pb-1 font-mono text-[11px] tracking-[.2em] text-subtle uppercase">Engagement</div>
        {ENGAGEMENT.map(link)}
      </nav>
      {!readOnly ? <div className="mt-auto flex items-center gap-2.5 border-t border-border px-2 pt-3 text-[12px] text-muted-foreground">
        <div className="grid size-7 place-items-center rounded-full bg-raised text-[12px] font-semibold text-foreground">
          {(admin.charAt(0) || "?").toUpperCase()}
        </div>
        <div className="min-w-0">
          <div className="truncate font-medium text-foreground">{admin || "No admin"}</div>
          {payload ? (operatorIsAdmin ? "UI admin, final authority" : `Admin; operator is ${payload.engagement.operator}`) : null}
        </div>
      </div> : null}
    </aside>
  );
}
