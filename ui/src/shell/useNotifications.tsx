import { AlertTriangle, Bell } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

import type { AuditEvent } from "@/api/types";
import type { StackNotification } from "@/components/vendor/notification-stack/notification-stack";
import type { Notice } from "@/shell/context";
import { describeEvent, newAuditEvents } from "@/shell/derive";

const MAX_SHOWN = 4;
const SHOWN_MS = 10_000;

interface Item extends StackNotification {
  at: number;
}

function clock(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function icon(tone: Notice["tone"]) {
  const Icon = tone === "error" ? AlertTriangle : Bell;
  return (
    <span className="flex size-8 items-center justify-center rounded-lg bg-raised text-muted-foreground">
      <Icon aria-hidden="true" className={tone === "error" ? "size-4 text-serious" : "size-4"} strokeWidth={1.75} />
    </span>
  );
}

export function useNotifications(auditLog: readonly AuditEvent[] | undefined) {
  const [items, setItems] = useState<Item[]>([]);
  const seen = useRef<number | undefined>(undefined);
  const counter = useRef(0);

  const push = useCallback((notice: Notice, time = "now") => {
    counter.current += 1;
    const item: Item = {
      id: `n-${counter.current}`,
      app: notice.tone === "error" ? "Refused" : "Audit",
      title: notice.title,
      body: notice.body,
      time,
      icon: icon(notice.tone),
      at: Date.now(),
    };
    setItems((list) => [item, ...list].slice(0, MAX_SHOWN));
  }, []);

  useEffect(() => {
    if (!auditLog) {
      return;
    }
    const next = newAuditEvents(auditLog, seen.current);
    seen.current = next.seen;
    for (const event of next.events) {
      push(describeEvent(event), clock(event.timestamp));
    }
  }, [auditLog, push]);

  useEffect(() => {
    if (!items.length) {
      return;
    }
    const oldest = Math.min(...items.map((item) => item.at));
    const timer = setTimeout(
      () => setItems((list) => list.filter((item) => Date.now() - item.at < SHOWN_MS)),
      Math.max(0, oldest + SHOWN_MS - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [items]);

  const dismiss = useCallback((id: string) => setItems((list) => list.filter((item) => item.id !== id)), []);
  return { items, push, dismiss };
}
