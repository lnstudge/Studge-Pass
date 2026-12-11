import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "@studge/design/tokens.css";
import "@studge/design/components.css";
import "./popup.css";

const theme = new URLSearchParams(location.search).get("theme");
if (theme === "dark") {
  document.documentElement.dataset.theme = "dark";
} else if (theme === "light") {
  document.documentElement.dataset.theme = "light";
} else {
  document.documentElement.dataset.theme =
    matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
