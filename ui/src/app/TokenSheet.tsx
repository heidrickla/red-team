import { cn } from "@/lib/utils";

// The Tailwind names the console uses and the airgap-theme token each maps to (index.css).
const COLORS = [
  { name: "page", token: "--bg", use: "Page background", swatch: "bg-page" },
  { name: "card", token: "--panel", use: "Cards", swatch: "bg-card" },
  { name: "border", token: "--line", use: "1 px card border", swatch: "bg-border" },
  { name: "raised", token: "cyan at 8 %", use: "Raised surfaces", swatch: "bg-raised" },
  { name: "raised-hover", token: "cyan at 16 %", use: "Raised, hovered", swatch: "bg-raised-hover" },
  { name: "primary", token: "--cyan", use: "Accent, the primary button", swatch: "bg-primary" },
  { name: "foreground", token: "--text", use: "Text", swatch: "bg-foreground" },
  { name: "muted", token: "--text and --dim", use: "Secondary text", swatch: "bg-muted-foreground" },
  { name: "subtle", token: "--dim", use: "Tertiary text", swatch: "bg-subtle" },
  { name: "ok", token: "--ok", use: "Status: good", swatch: "bg-ok" },
  { name: "warn", token: "--warn", use: "Status: needs attention", swatch: "bg-warn" },
  { name: "serious", token: "--bad", use: "Status: bad", swatch: "bg-serious" },
];

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="card rounded-card border border-border bg-card p-4">
      <h2 className="card-title mb-3">
        <i aria-hidden="true" />
        {title}
      </h2>
      {children}
    </section>
  );
}

export default function TokenSheet() {
  return (
    <div className="mx-auto max-w-5xl space-y-3">
      <h1 className="text-[20px] font-semibold">Design tokens</h1>
      <p className="text-[14px] text-muted-foreground">airgap-theme, vendored in src/airgap-theme; dark by default, light from the toggle.</p>

      <Card title="Colors">
        <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {COLORS.map((c) => (
            <li key={c.name} className="flex items-center gap-3 rounded-button border border-border p-3">
              <span className={cn("size-10 shrink-0 rounded-button border border-border", c.swatch)} />
              <span className="min-w-0">
                <span className="block text-[14px]">{c.name}</span>
                <span className="block font-mono text-[12px] text-muted-foreground">{c.token}</span>
                <span className="block text-[12px] text-subtle">{c.use}</span>
              </span>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Type">
        <p className="text-[14px]">Body, 14 px, the theme's sans stack.</p>
        <p className="text-[12px] text-muted-foreground">Caption, 12 px muted</p>
        <p className="font-mono text-[12px] text-muted-foreground">nmap -sT -Pn -p 22,80,443 203.0.113.5</p>
      </Card>

      <Card title="Buttons and badges">
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className="primary">
            Primary
          </button>
          <button type="button">Default</button>
          <button type="button" className="ghost">
            Ghost
          </button>
          <button type="button" className="danger">
            Danger
          </button>
          <span className="badge ok">ok</span>
          <span className="badge warn">warn</span>
          <span className="badge bad">serious</span>
        </div>
      </Card>
    </div>
  );
}
