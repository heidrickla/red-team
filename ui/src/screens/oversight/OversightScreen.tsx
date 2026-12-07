import type { ReactNode } from "react";

import type { OversightAuditEvent, OversightPayload } from "@/api/types";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { SCREEN_LABELS, type OversightScreenId } from "@/shell/routes";
import { Card, Page } from "../settings/parts";
import {
  APPROVAL_EVENTS,
  auditReferences,
  countBy,
  countCheckpoints,
  DECISION_EVENTS,
  goalAuditLabel,
  LEGACY_APPROVALS,
  OUTCOMES,
  PLANNING_EVENTS,
  plannerAuditLabel,
  RUN_LIMIT,
  RUN_STATES,
  workerAuditLabel,
  type Count,
} from "./model";

const RUN_WINDOW = `Most recently updated runs, up to ${RUN_LIMIT}.`;
const AUDIT_WINDOW = "Most recent 200 oversight audit events.";

function StatusText({ children }: { children: ReactNode }) {
  return <p className="text-muted-foreground">{children}</p>;
}

function CountCard({ title, hint, rows, empty }: { title: string; hint?: string; rows?: Count[]; empty: string }) {
  return (
    <Card title={title} hint={hint}>
      {!rows?.some(({ value }) => value > 0) ? (
        <StatusText>{rows ? empty : "Records unavailable."}</StatusText>
      ) : (
        <dl className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,9rem),1fr))] gap-2">
          {rows.map(({ label, value }) => (
            <div key={label} className="rounded-button bg-raised px-3 py-2">
              <dt className="text-[12px] text-muted-foreground">{label}</dt>
              <dd className="text-xl font-medium tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </Card>
  );
}

function AuditCard({ log, label }: { log?: OversightAuditEvent[]; label: (event: OversightAuditEvent) => string | undefined }) {
  const audit = log && auditReferences(log, label);
  return (
    <Card title="Audit references" hint={AUDIT_WINDOW}>
      {!audit?.refs.length ? (
        <StatusText>{audit ? "No matching audit events in this window." : "Audit records unavailable."}</StatusText>
      ) : (
        <>
          <p className="mb-3 text-[12px] text-muted-foreground">
            Showing {audit.refs.length} of {audit.total} matching events. Event numbers are positions in the engagement audit log.
          </p>
          <Table aria-label="Audit references">
            <TableHeader>
              <TableRow>
                <TableHead>Event number</TableHead>
                <TableHead>Recorded event</TableHead>
                <TableHead>Time (UTC)</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {audit.refs.map(({ seq, label: eventLabel, timestamp }) => (
                <TableRow key={seq}>
                  <TableCell className="font-mono">{seq}</TableCell>
                  <TableCell>{eventLabel}</TableCell>
                  <TableCell className="whitespace-nowrap tabular-nums text-muted-foreground">
                    {timestamp ? <time dateTime={timestamp}>{timestamp.slice(0, 19).replace("T", " ")}</time> : "Unavailable"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </Card>
  );
}

export function OversightScreen({
  screen,
  data,
  failed,
}: {
  screen: OversightScreenId;
  data?: OversightPayload;
  failed: boolean;
}) {
  const Content = CONTENT[screen];
  return (
    <Page title={SCREEN_LABELS[screen]} subtitle="Read-only oversight">
      {data ? (
        <Content {...data} />
      ) : (
        <Card>
          <p role={failed ? "alert" : "status"} className="text-muted-foreground">
            {failed ? "Engagement records unavailable." : "Loading engagement records."}
          </p>
        </Card>
      )}
    </Page>
  );
}

function GoalsContent({ objective_recorded: objective, approvals, runs, audit_log: log }: OversightPayload) {
  const objectiveStatus = typeof objective === "boolean"
    ? objective ? "Objective recorded." : "No objective recorded."
    : "Objective record unavailable.";
  return (
    <>
      <Card title="Engagement objective" hint="Individual goal execution status is unavailable.">
        <StatusText>{objectiveStatus}</StatusText>
      </Card>
      <CountCard
        title="Managed run approval status"
        hint={RUN_WINDOW}
        rows={runs && countBy(
          { pending: RUN_STATES.pending, approved: RUN_STATES.approved },
          runs.map((run) => run.status),
        )}
        empty="No recorded runs awaiting approval or in approved status."
      />
      <div className="grid gap-4 lg:grid-cols-2">
        <CountCard
          title="Recorded managed run approval events"
          hint={AUDIT_WINDOW}
          rows={log && countBy(APPROVAL_EVENTS, log.map((event) => event.action))}
          empty="No managed run approval events recorded in this window."
        />
        <CountCard
          title="Legacy approval records"
          rows={approvals && countBy(LEGACY_APPROVALS, approvals, "Unknown status")}
          empty="No legacy approval records."
        />
      </div>
      <AuditCard log={log} label={goalAuditLabel} />
    </>
  );
}

function PlannerContent({ audit_log: log }: OversightPayload) {
  const actions = log?.map((event) => event.action);
  return (
    <>
      <div className="grid gap-4 xl:grid-cols-2">
        <CountCard
          title="Recorded reviews and planning"
          hint={AUDIT_WINDOW}
          rows={actions && countBy(PLANNING_EVENTS, actions)}
          empty="No reviews or planning recorded in this window."
        />
        <CountCard
          title="Confirmed checkpoints"
          hint={AUDIT_WINDOW}
          rows={log && countCheckpoints(log)}
          empty="No checkpoint confirmations recorded in this window."
        />
      </div>
      <CountCard
        title="Recorded autonomy decisions"
        hint={AUDIT_WINDOW}
        rows={actions && countBy(DECISION_EVENTS, actions)}
        empty="No autonomy decisions recorded in this window."
      />
      <AuditCard log={log} label={plannerAuditLabel} />
    </>
  );
}

function WorkerContent({ runs, audit_log: log }: OversightPayload) {
  return (
    <>
      <div className="grid gap-4 xl:grid-cols-2">
        <CountCard
          title="Managed run lifecycle"
          hint={RUN_WINDOW}
          rows={runs && countBy(RUN_STATES, runs.map((run) => run.status), "Unknown status")}
          empty="No managed runs recorded."
        />
        <CountCard
          title="Recorded outcomes"
          hint={RUN_WINDOW}
          rows={runs && countBy(OUTCOMES, runs.map((run) => run.outcome), "No recognized outcome")}
          empty="No outcomes recorded."
        />
      </div>
      <AuditCard log={log} label={workerAuditLabel} />
    </>
  );
}

const CONTENT = { goals: GoalsContent, planner: PlannerContent, worker: WorkerContent };
