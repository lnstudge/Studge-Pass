/**
 * DEMO PREVIEW entry — browser-only screenshot harness (Part L6).
 * Renders the REAL App component with Tauri's mock IPC and demo data.
 * Never referenced by index.html / src/main.tsx; the release build excludes
 * it (proven by scripts/verify-no-mocks-in-release.mjs).
 */
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "../App";
import "@studge/design/base.css";
import "@studge/design/tokens.css";
import "@studge/design/components.css";
import { initI18n } from "../i18n";
import { installDemoIpc } from "./demoIpc";

initI18n("en");
installDemoIpc();

const container = document.getElementById("root");
if (!container) throw new Error("missing #root");
createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
