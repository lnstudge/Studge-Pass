import type { Preview } from "@storybook/react-vite";
import type { ReactNode } from "react";
import "../src/styles/base.css";
import "../src/styles/tokens.css";
import "../src/styles/components.css";

// Light/dark via a toolbar toggle that sets data-theme on <html>; when unset,
// the prefers-color-scheme media query in tokens.css applies.
const preview: Preview = {
  parameters: {
    layout: "fullscreen",
    a11y: {
      config: { rules: [{ id: "color-contrast", enabled: true }] },
    },
    options: { showPanel: true },
  },
  globalTypes: {
    theme: {
      name: "Theme",
      description: "Light or dark palette (designed separately)",
      defaultValue: "system",
      toolbar: {
        icon: "circlehollow",
        items: [
          { value: "light", title: "Light", icon: "sun" },
          { value: "dark", title: "Dark", icon: "moon" },
          { value: "system", title: "System", icon: "circlehollow" },
        ],
      },
    },
  },
  decorators: [
    (Story, context) => {
      const theme = context.globals.theme ?? "system";
      if (theme === "system") {
        document.documentElement.removeAttribute("data-theme");
      } else {
        document.documentElement.setAttribute("data-theme", theme);
      }
      const width = context.parameters?.viewportWidth as number | undefined;
      const content: ReactNode = <Story />;
      return (
        <div style={width ? { width: `${width}px`, margin: "0 auto", minHeight: "100dvh" } : { minHeight: "100dvh" }}>
          {content}
        </div>
      );
    },
  ],
};

export default preview;
