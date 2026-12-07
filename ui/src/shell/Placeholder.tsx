import type { RouteMatch } from "@/shell/routes";

export interface ScreenProps {
  route: RouteMatch;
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
