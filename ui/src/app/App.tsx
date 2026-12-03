import { type ComponentType, Suspense, lazy } from "react";

import { initApi } from "@/api";
import { useRoute } from "@/app/useRoute";
import { Shell } from "@/shell/Shell";

initApi();

// The token sheet and the component gallery are development aids; the shipped build drops them.
const DEV_PAGES: Record<string, ComponentType> = import.meta.env.DEV
  ? {
      "/tokens": lazy(() => import("@/app/TokenSheet")),
      "/gallery": lazy(() => import("@/app/GalleryPage")),
    }
  : {};

export function App() {
  const [path, go] = useRoute();
  const DevPage = DEV_PAGES[path.replace(/\/+$/, "")];

  if (DevPage) {
    return (
      <div className="min-h-screen bg-page p-6 text-foreground">
        <Suspense fallback={<p className="text-[14px] text-muted-foreground">Loading</p>}>
          <DevPage />
        </Suspense>
      </div>
    );
  }
  return <Shell path={path} go={go} />;
}
