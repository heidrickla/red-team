# Red-team console UI

React 19, Vite, TypeScript (strict) and Tailwind CSS v4, on airgap-theme. The console is dark by default; the sun-and-moon button in the top bar switches to light, and the browser remembers the choice. Tests run with Vitest and Testing Library.

## Scripts

```
cd ui
npm ci
npm run lint
npm run test
npm run build
```

`npm run build` runs `tsc -b`, `vite build`, `scripts/notices.mjs` and `scripts/build-info.mjs`. `npm run dev` starts the dev server and `npm run preview` serves the built files. In the dev server, `/tokens` shows every design token and `/gallery` renders each vendored component's demo; the shipped build has neither.

## Fixture and scenario modes

In `npm run dev` the fixtures answer whenever no console server is behind the page. With `VITE_API_TARGET=http://127.0.0.1:8765` set, the dev server proxies `/api` to that running `serve-ui` instead; open the page once with `?token=<the launch token>`. A build made with `VITE_API_FIXTURES=1` has no server and answers every API request from the fixtures. The shipped build never loads them. A `scenario` query parameter picks the data:

| Parameter | Data |
| --- | --- |
| none | The captured demo engagement |
| `?scenario=active` | An active engagement with a running nuclei run, a completed run and a failed run |
| `?scenario=admin` | The admin scenario, answered at the fetch level by `src/api/admin-scenario.ts` |

`src/screens/report/reading-fixture.ts` is a finished, made-up engagement for the report-reading path (eight findings across the remediation statuses, retests and a generated report, on `example.test` and `192.0.2.0/24`); the Report and Findings tests use it, and nothing in the console loads it.

`scripts/catalog_fixtures.py` rewrites `tools`, `task_groups` and `working_target` in `src/api/fixtures/engagement.json` and all of `src/fields/fixtures/catalog-fields.json` from the real adapter catalog. Run it from the repository root with `PYTHONPATH=src`; `--check` exits 1 when either file is out of date.

## Layout

| Folder | Holds |
| --- | --- |
| `src/app/`, `src/shell/` | Routing, the shell, sidebar, top bar and chat drawer |
| `src/screens/` | Tasks, runs, approvals, evidence, findings, report, scope, nodes, audit, library and settings |
| `src/fields/` | The typed field form for every field kind |
| `src/chat/`, `src/api/` | The chat panel, and the API client with its fixtures |
| `src/index.css` | The cascade layers that put airgap-theme between Tailwind's preflight and its utilities, and Tailwind's colour, radius and font names (the shadcn ones included) mapped onto the theme's tokens |

## Theme

`src/airgap-theme/` is airgap-theme (`theme.css`, `theme.js`), vendored byte for byte. Its `theme-sync` CLI, built in the airgap-theme repository, copies a release in with `theme-sync copy ui/src/airgap-theme`, and `theme-sync check ui/src/airgap-theme` (the `theme-sync` gate in `gates.toml`) fails when the copy differs from the release it was built from.

The theme styles bare elements (buttons, inputs, tables, headings) and gives the console its classes: `card` and `card-title` on panels, `tabs` on the settings tabs, `chips` on filter groups. A utility on an element overrides the theme. A button that is a list entry, an inline link or part of a field takes `bare`, which keeps the type and colour of what it holds. Status colours: `ok` (good, green), `warn` (needs attention, amber), `serious` (bad, red).

## Vendored components

Components are copied from their upstream libraries with only their import paths changed, and each keeps a `meta.json` (library, upstream repository, path and commit, license, changes); each folder under `src/libs` has its own `meta.json`. ESLint skips `src/components/vendor` and `src/libs`. License texts are in `LICENSES/`.

| Library | Upstream | Components |
| --- | --- | --- |
| Kokonut UI | github.com/kokonut-labs/kokonutui | ai-tool-approval, notification-stack, smooth-drawer, status-island, uptime-card, v0-ai-chat |
| Magic UI | github.com/magicuidesign/magicui | animated-list, bento-grid, number-ticker |
| Origin UI | github.com/cosscom/ui | data-table, stepper, table |

The shadcn primitives they import are in `src/libs/magicui` and `src/libs/origin`; `src/libs/next` holds two plain stand-ins for `next/image` and `next/link`. All upstream code is MIT licensed.

## Build output

The build writes to `../src/redteam_ai_toolkit/static/dist/` (Vite `build.outDir`, emptied first): `index.html`, hashed files under `assets/`, `build-info.json` and `THIRD_PARTY_NOTICES.txt`. `build-info.json` holds `sourcesSha256` over `src/**`, `package.json`, `package-lock.json` and `vite.config.ts`; `scripts/build-info.mjs` is the reference and a Python test recomputes it to catch an unbuilt change. `THIRD_PARTY_NOTICES.txt` holds the license text of each library in `LICENSES/` and of every production npm dependency. dist is committed, so the Python package and the installers need no Node. Rebuild and commit dist with every change under `ui/`.

The console serves only `index.html` and files directly under `assets/`, with this Content-Security-Policy: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. The interface therefore uses no inline script or style, no remote font or image, and no request to another origin.
