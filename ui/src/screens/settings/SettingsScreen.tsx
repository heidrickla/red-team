import { type ComponentType, useState } from "react";

import { useShell } from "@/shell/context";
import { InterceptPanel } from "./InterceptPanel";
import { McpPanel } from "./McpPanel";
import { AdminPanel, AiPanel, AutonomyPanel, EnvironmentPanel, LogServerPanel, NotificationsPanel, type PanelProps } from "./panels";
import { Card, Page } from "./parts";
import "@/api/admin-scenario";

const PANELS: Array<{ id: string; label: string; Panel: ComponentType<PanelProps> }> = [
  { id: "autonomy", label: "Agent autonomy", Panel: AutonomyPanel },
  { id: "admin", label: "Admin authority", Panel: AdminPanel },
  { id: "ai", label: "AI provider", Panel: AiPanel },
  { id: "environment", label: "Environment profile", Panel: EnvironmentPanel },
  { id: "log", label: "Log server", Panel: LogServerPanel },
  { id: "notifications", label: "Notifications", Panel: NotificationsPanel },
  { id: "intercept", label: "Intercept rules", Panel: InterceptPanel },
  { id: "mcp", label: "MCP access", Panel: McpPanel },
];

export function SettingsScreen() {
  const { engagement } = useShell();
  const [active, setActive] = useState(PANELS[0].id);
  const data = engagement.data;
  const current = PANELS.find((panel) => panel.id === active) ?? PANELS[0];

  return (
    <Page title="Settings" subtitle="Each panel saves on its own. Nothing here runs a tool or sends logs.">
      <div role="tablist" aria-label="Settings panels" className="tabs">
        {PANELS.map((panel) => (
          <button
            key={panel.id}
            id={`settings-tab-${panel.id}`}
            role="tab"
            type="button"
            aria-selected={panel.id === active}
            aria-controls="settings-panel"
            onClick={() => setActive(panel.id)}
            className="-mb-px"
          >
            {panel.label}
          </button>
        ))}
      </div>
      <div id="settings-panel" role="tabpanel" aria-labelledby={`settings-tab-${current.id}`}>
        <Card title={current.label}>
          {data ? (
            <current.Panel engagement={data.engagement} onSaved={engagement.refresh} />
          ) : (
            <p className="text-muted-foreground">Loading settings.</p>
          )}
        </Card>
      </div>
    </Page>
  );
}
