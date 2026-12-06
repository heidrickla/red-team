import type { ComponentType } from "react";

import { RunPage, RunsScreen } from "@/screens/runs";
import { ApprovalsScreen } from "@/screens/approvals/ApprovalsScreen";
import { EvidenceScreen } from "@/screens/evidence/EvidenceScreen";
import { FindingsScreen } from "@/screens/findings/FindingsScreen";
import { OastScreen } from "@/screens/oast/OastScreen";
import { TrafficScreen } from "@/screens/traffic/TrafficScreen";
import { ReportScreen } from "@/screens/report/ReportScreen";
import { AuditScreen } from "@/screens/audit/AuditScreen";
import { LibraryScreen } from "@/screens/library/LibraryScreen";
import { NodesScreen } from "@/screens/nodes/NodesScreen";
import { ScopeScreen } from "@/screens/scope/ScopeScreen";
import { SettingsScreen } from "@/screens/settings/SettingsScreen";
import { TasksScreen } from "@/screens/tasks/TasksScreen";
import type { ScreenProps } from "@/shell/Placeholder";
import type { ScreenId } from "@/shell/routes";

/** The component for each screen. A screen task swaps its Placeholder for the real screen here. */
export const SCREENS: Record<ScreenId, ComponentType<ScreenProps>> = {
  tasks: TasksScreen,
  runs: RunsScreen,
  run: RunPage,
  approvals: ApprovalsScreen,
  evidence: EvidenceScreen,
  findings: FindingsScreen,
  traffic: TrafficScreen,
  oast: OastScreen,
  report: ReportScreen,
  scope: ScopeScreen,
  nodes: NodesScreen,
  audit: AuditScreen,
  library: LibraryScreen,
  settings: SettingsScreen,
};
