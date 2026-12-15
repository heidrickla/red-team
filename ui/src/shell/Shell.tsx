import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";

import { ApiError, freeze, getOversight, resume, selectTarget, stop } from "@/api/client";
import { createPoller, SLOW_POLL_MS, useEngagement } from "@/api/poll";
import type { ControlResult, EngagementPayload, OversightPayload } from "@/api/types";
import { OversightScreen } from "@/screens/oversight/OversightScreen";
import { ChatDrawer } from "@/shell/ChatDrawer";
import { type Notice, ShellContext } from "@/shell/context";
import { Notifications } from "@/shell/Notifications";
import { NotFound } from "@/shell/Placeholder";
import { isOversightScreen, matchRoute, SCREEN_LABELS, type OversightScreenId, type RouteMatch } from "@/shell/routes";
import { SCREENS } from "@/shell/Screens";
import { Sidebar } from "@/shell/Sidebar";
import { OversightTopBar, TopBar } from "@/shell/TopBar";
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

type Navigate = (to: string) => void;

export function Shell({ path, go }: { path: string; go: Navigate }) {
  const route = matchRoute(path);
  return isOversightScreen(route?.screen)
    ? <OversightShell screen={route.screen} go={go} />
    : <ConsoleShell path={path} route={route} go={go} />;
}

function ShellFrame({
  route,
  payload,
  go,
  children,
}: {
  route?: RouteMatch;
  payload?: EngagementPayload;
  go: Navigate;
  children: ReactNode;
}) {
  return (
    <div className="relative z-[1] grid min-h-screen grid-cols-1 text-foreground lg:grid-cols-[224px_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only z-50 rounded-button bg-primary px-3 py-2 font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
        onClick={(event) => {
          // Focus moves without touching the URL hash, which names the open finding.
          event.preventDefault();
          const main = document.getElementById("main");
          main?.focus({ preventScroll: true });
          main?.scrollIntoView?.({ block: "start" });
        }}
      >
        Skip to content
      </a>
      <Sidebar payload={payload} current={route?.screen} go={go} />
      <div className="min-w-0">{children}</div>
    </div>
  );
}

/** The page's content region; the skip link focuses it. */
function Main({ children }: { children: ReactNode }) {
  return (
    <main id="main" tabIndex={-1} className="scroll-mt-16 p-4 outline-none sm:p-6">
      {children}
    </main>
  );
}

function OversightShell({ screen, go }: { screen: OversightScreenId; go: Navigate }) {
  const [data, setData] = useState<OversightPayload>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const poller = createPoller({
      load: getOversight,
      intervalFor: () => SLOW_POLL_MS,
      onValue: (snapshot) => {
        setData(snapshot);
        setFailed(false);
      },
      onError: () => setFailed(true),
    });
    poller.start();
    return () => poller.stop();
  }, []);

  return (
    <ShellFrame route={{ screen }} go={go}>
      <OversightTopBar page={SCREEN_LABELS[screen]} />
      {failed && data ? (
        <p role="alert" className="border-b border-serious/25 bg-serious/10 px-6 py-2 text-[13px] text-serious">
          The latest records are unavailable. Showing the last loaded snapshot.
        </p>
      ) : null}
      <Main><OversightScreen screen={screen} data={data} failed={failed} /></Main>
    </ShellFrame>
  );
}

function ConsoleShell({ path, route, go }: { path: string; route?: RouteMatch; go: Navigate }) {
  const engagement = useEngagement();
  const { data, error, refresh, apply } = engagement;
  const { items, push, dismiss } = useNotifications(data?.engagement.audit_log);
  const [busy, setBusy] = useState(false);
  const [chatOpen, setChatOpen] = useState(storedChatOpen);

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

  const Screen = route && !isOversightScreen(route.screen) ? SCREENS[route.screen] : undefined;
  const page = route ? SCREEN_LABELS[route.screen === "run" ? "runs" : route.screen] : "Not found";

  return (
    <ShellContext.Provider value={context}>
      <ShellFrame route={route} payload={data} go={go}>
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
          <Main>{Screen && route ? <Screen route={route} /> : <NotFound path={path} />}</Main>
      </ShellFrame>
      <Notifications items={items} onDismiss={dismiss} />
      <ChatDrawer open={chatOpen} onOpenChange={setChat} onReply={refresh} />
    </ShellContext.Provider>
  );
}
