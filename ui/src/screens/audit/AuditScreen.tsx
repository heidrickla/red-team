import { useMemo, useState } from "react";

import { cn } from "@/lib/utils";

import { Button } from "@/libs/origin/ui/button";
import { Input } from "@/libs/origin/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/libs/origin/ui/table";
import { useShell } from "@/shell/context";
import { Card, Page } from "../settings/parts";
import { controlClass } from "../settings/hooks";
import { detailsText, filterEvents, NO_FILTER } from "./filter";

const PAGE = 100;

function stamp(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function AuditScreen() {
  const { engagement } = useShell();
  const log = useMemo(() => engagement.data?.engagement.audit_log ?? [], [engagement.data]);
  const [filter, setFilter] = useState(NO_FILTER);
  const [shown, setShown] = useState(PAGE);
  const actors = useMemo(() => [...new Set(log.map((event) => event.actor))].sort(), [log]);
  const actions = useMemo(() => [...new Set(log.map((event) => event.action))].sort(), [log]);
  const rows = useMemo(() => filterEvents(log, filter), [log, filter]);

  const change = (patch: Partial<typeof filter>) => {
    setFilter((current) => ({ ...current, ...patch }));
    setShown(PAGE);
  };

  return (
    <Page title="Audit log" subtitle="Every change and decision the console recorded, newest first.">
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Input
            type="search"
            aria-label="Search the audit log"
            placeholder="Search action, actor and details"
            className="max-w-xs"
            value={filter.search}
            onChange={(event) => change({ search: event.target.value })}
          />
          <select aria-label="Filter by actor" className={cn(controlClass, "w-44")} value={filter.actor} onChange={(event) => change({ actor: event.target.value })}>
            <option value="">All actors</option>
            {actors.map((actor) => (
              <option key={actor} value={actor}>
                {actor}
              </option>
            ))}
          </select>
          <select aria-label="Filter by action" className={cn(controlClass, "w-56")} value={filter.action} onChange={(event) => change({ action: event.target.value })}>
            <option value="">All actions</option>
            {actions.map((action) => (
              <option key={action} value={action}>
                {action}
              </option>
            ))}
          </select>
          {filter.actor || filter.action || filter.search ? (
            <Button type="button" size="sm" variant="ghost" onClick={() => change(NO_FILTER)}>
              Clear filters
            </Button>
          ) : null}
          <p role="status" className="ml-auto text-[12px] text-subtle">
            {rows.length === log.length ? `${log.length} events` : `${rows.length} of ${log.length} events`}
          </p>
        </div>
        <Table aria-label="Audit log">
          <TableHeader>
            <TableRow>
              <TableHead className="w-52">Time</TableHead>
              <TableHead className="w-32">Actor</TableHead>
              <TableHead className="w-56">Action</TableHead>
              <TableHead>Details</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.slice(0, shown).map((event, index) => (
              <TableRow key={`${event.timestamp}-${event.action}-${index}`}>
                <TableCell className="whitespace-nowrap tabular-nums text-muted-foreground">{stamp(event.timestamp)}</TableCell>
                <TableCell>{event.actor}</TableCell>
                <TableCell className="font-mono text-[12px]">{event.action}</TableCell>
                <TableCell className="max-w-0 truncate text-[12px] text-muted-foreground" title={detailsText(event.details)}>
                  {detailsText(event.details) || "none"}
                </TableCell>
              </TableRow>
            ))}
            {rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-6 text-center text-subtle">
                  {log.length ? "No event matches these filters." : "No event has been recorded."}
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
        {rows.length > shown ? (
          <div className="mt-3 flex justify-center">
            <Button type="button" size="sm" variant="secondary" onClick={() => setShown(shown + PAGE)}>
              Show {Math.min(PAGE, rows.length - shown)} more
            </Button>
          </div>
        ) : null}
      </Card>
    </Page>
  );
}
