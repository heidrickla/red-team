import { useCallback, useMemo, useState } from "react";

import { ApiError, freeze, resume, selectTarget, stop } from "@/api/client";
import { useEngagement } from "@/api/poll";
import type { ControlResult } from "@/api/types";
import { ChatDrawer } from "@/shell/ChatDrawer";
import { type Notice, ShellContext } from "@/shell/context";
import { Notifications } from "@/shell/Notifications";
import { NotFound } from "@/shell/Placeholder";
import { matchRoute, SCREEN_LABELS } from "@/shell/routes";
import { SCREENS } from "@/shell/Screens";
import { Sidebar } from "@/shell/Sidebar";
import { TopBar } from "@/shell/TopBar";
import { useNotifications } from "@/shell/useNotifications";

const CHAT_KEY = "redteam.chat.open";

function storedChatOpen(): boolean {
  try {
    return window.localStorage.getItem(CHAT_KEY) === "1";
  } catch {
    return false;
  }
}

function message(error: unknown): string {
  return error instanceof ApiError ? error.message : String(error);
}

export function Shell({ path, go }: { path: string; go: (to: string) => void }) {
  const engagement = useEngagement();
  const { data, error, refresh, apply } = engagement;
  const { items, push, dismiss } = useNotifications(data?.engagement.audit_log);
  const [busy, setBusy] = useState(false);
  const [chatOpen, setChatOpen] = useState(storedChatOpen);
  const route = matchRoute(path);

  const notify = useCallback((notice: Notice) => push(notice), [push]);
  const context = useMemo(() => ({ engagement, go, notify }), [engagement, go, notify]);

  const control = useCallback(
    async (action: () => Promise<ControlResult>, refused: string, expected: string) => {
      setBusy(true);
      try {
        const { response } = await action();
        // A control the engagement cannot take comes back 200 in another mode (freeze when stopped).
        if (response.mode !== expected) {
          push({ title: refused, body: [response.summary, ...response.warnings].join(" "), tone: "error" });
        }
      } catch (failure) {
        push({ title: refused, body: message(failure), tone: "error" });
      } finally {
        setBusy(false);
        refresh();
      }
    },
    [push, refresh],
  );

  const onSelectTarget = useCallback(
    async (target: string) => {
      try {
        apply(await selectTarget(target));
      } catch (failure) {
        push({ title: "Target not changed", body: message(failure), tone: "error" });
      }
    },
    [apply, push],
  );

  const setChat = useCallback((open: boolean) => {
    setChatOpen(open);
    try {
      window.localStorage.setItem(CHAT_KEY, open ? "1" : "0");
    } catch {
      // Storage refused (private mode); the drawer still opens for this page.
    }
  }, []);

  const Screen = route ? SCREENS[route.screen] : undefined;
  const page = route ? SCREEN_LABELS[route.screen === "run" ? "runs" : route.screen] : "Not found";

  return (
    <ShellContext.Provider value={context}>
      <div className="relative z-[1] grid min-h-screen grid-cols-[224px_minmax(0,1fr)] text-foreground">
        <Sidebar payload={data} current={route?.screen} go={go} />
        <div className="min-w-0">
          <TopBar
            payload={data}
            page={page}
            onSelectTarget={(target) => void onSelectTarget(target)}
            onFreeze={() => void control(freeze, "Freeze refused", "frozen")}
            onResume={() => void control(resume, "Resume refused", "resumed")}
            onStop={() => void control(stop, "Stop refused", "stopped")}
            busy={busy}
            chatOpen={chatOpen}
            onToggleChat={() => setChat(!chatOpen)}
          />
          {error ? (
            <p role="alert" className="border-b border-serious/25 bg-serious/10 px-6 py-2 text-[13px] text-serious">
              {message(error)}
            </p>
          ) : null}
          <main className="p-6">{Screen && route ? <Screen route={route} /> : <NotFound path={path} />}</main>
        </div>
      </div>
      <Notifications items={items} onDismiss={dismiss} />
      <ChatDrawer open={chatOpen} onOpenChange={setChat} onReply={refresh} />
    </ShellContext.Provider>
  );
}
