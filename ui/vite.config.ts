import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

// vaul appends a <style> element at import, which the console's CSP (style-src 'self') refuses. Its rules
// come from vaul/style.css in index.css instead; the build fails if vaul stops injecting this way.
function vaulWithoutInlineStyle(): Plugin {
  const call = /__insertCSS\("(?:[^"\\]|\\.)*"\);?/g;
  return {
    name: "vaul-without-inline-style",
    enforce: "pre",
    transform(code, id) {
      if (!/[\\/]node_modules[\\/]vaul[\\/]dist[\\/]index\.m?js$/.test(id)) {
        return null;
      }
      const stripped = code.replace(call, "");
      if (stripped === code) {
        this.error("vaul no longer injects its CSS through __insertCSS; check that its stylesheet still loads under the CSP.");
      }
      return { code: stripped, map: null };
    },
  };
}

// The build lands in the Python package's static directory; the built files are committed.
export default defineConfig(({ mode }) => {
  // With VITE_API_TARGET=http://127.0.0.1:8765 set, `npm run dev` drives that live `serve-ui`:
  // every console route is under /api (web.py), tool files included at /api/tool-file. Open the dev
  // page once with ?token=<the launch token>. The server accepts a POST only when Origin matches Host.
  const target = loadEnv(mode, import.meta.dirname, "VITE_").VITE_API_TARGET;
  return {
    plugins: [vaulWithoutInlineStyle(), react(), tailwindcss()],
    resolve: {
      alias: { "@": path.resolve(import.meta.dirname, "src") },
    },
    server: target
      ? {
          proxy: {
            "/api": {
              target,
              changeOrigin: true,
              configure: (proxy) => {
                proxy.on("proxyReq", (proxyReq) => {
                  if (proxyReq.getHeader("origin")) {
                    proxyReq.setHeader("origin", new URL(target).origin);
                  }
                });
              },
            },
          },
        }
      : undefined,
    build: {
      outDir: path.resolve(import.meta.dirname, "../src/redteam_ai_toolkit/static/dist"),
      emptyOutDir: true,
    },
  };
});
