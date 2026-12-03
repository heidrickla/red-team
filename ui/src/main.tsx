import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

// The theme script applies a stored light choice before the first render and adds the scan sweep.
import "@/airgap-theme/theme.js";
import { App } from "@/app/App";
import "@/index.css";

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
