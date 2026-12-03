import { Suspense, lazy, type ComponentType, type LazyExoticComponent } from "react";

interface Meta {
  name: string;
  slug: string;
  library: string;
  upstreamCommit: string;
  license: string;
}

// Each vendored folder holds meta.json and demo.tsx; demos load on this route only.
const metas = import.meta.glob<Meta>("../components/vendor/*/meta.json", { eager: true, import: "default" });
const demos = import.meta.glob<{ default: ComponentType }>("../components/vendor/*/demo.tsx");

const entries = Object.entries(metas)
  .map(([path, meta]) => {
    const load = demos[path.replace("meta.json", "demo.tsx")];
    if (!load) throw new Error(`${path} has no demo.tsx`);
    const Demo: LazyExoticComponent<ComponentType> = lazy(load);
    return { meta, Demo };
  })
  .sort((a, b) => a.meta.name.localeCompare(b.meta.name));

export default function GalleryPage() {
  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <h1 className="text-[20px] font-semibold">Vendored components</h1>
      <nav className="flex flex-wrap gap-2 text-[12px]" aria-label="Components">
        {entries.map(({ meta }) => (
          <a
            key={meta.slug}
            href={`#${meta.slug}`}
            className="rounded-full border border-border px-2.5 py-0.5 text-muted-foreground hover:bg-raised hover:text-foreground"
          >
            {meta.name}
          </a>
        ))}
      </nav>
      {entries.map(({ meta, Demo }) => (
        <section key={meta.slug} id={meta.slug} className="scroll-mt-20 rounded-card border border-border bg-card">
          <header className="flex flex-wrap items-baseline gap-x-3 border-b border-border px-4 py-3">
            <h2 className="text-[14px] font-semibold">{meta.name}</h2>
            <span className="text-[12px] text-muted-foreground">
              {meta.library}, {meta.license}, {meta.upstreamCommit.slice(0, 7)}
            </span>
          </header>
          <div className="overflow-x-auto bg-page p-6">
            <Suspense fallback={<p className="text-[12px] text-muted-foreground">Loading</p>}>
              <Demo />
            </Suspense>
          </div>
        </section>
      ))}
    </div>
  );
}
