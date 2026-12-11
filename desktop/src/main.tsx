import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "@studge/design/base.css";
import "@studge/design/tokens.css";
import "@studge/design/components.css";
import { initI18n } from "./i18n";

initI18n("en");

const container = document.getElementById("root");
if (!container) throw new Error("missing #root");
createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
