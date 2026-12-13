// XSS regression for the Phase 10 health screen: a hostile item title (e.g.
// from a malicious CXF import) must be rendered as inert text, never markup.
// React escapes text children by default; this test pins that behaviour.
import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k, i18n: { language: "en" } }),
}));

import { Health } from "../src/screens/Health";
import type { HealthView } from "../src/lib/api";

function hostileView(title: string): HealthView {
  return {
    hibp: "off",
    report: {
      score: 12,
      empty: false,
      counts: { breached: 1, weak: 1 },
      roots: [{ root: "a@b.example", provider: "gmail", item_ids: ["aa".repeat(8)] }],
      items: [
        {
          item_id: "aa".repeat(8),
          kind: "login",
          title,
          weight: 1,
          protection: 0,
          protection_reason: "breached-or-trivially-weak",
          findings: ["breached", "weak"],
          urls: ["https://github.com/login"],
        },
      ],
      actions: [
        { item_id: "aa".repeat(8), title, finding: "breached", rank: 5, action: "fix-password" },
      ],
    },
  };
}

describe("Health screen XSS", () => {
  it("renders a hostile title as escaped text, not markup", () => {
    const hostile = '<img src=x onerror=alert(1)><script>alert(2)</script>';
    const html = renderToStaticMarkup(
      createElement(Health, {
        view: hostileView(hostile),
        loading: false,
        onOpenItem: () => {},
        onRefresh: () => {},
      }),
    );
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).toContain("&lt;img");
  });

  it("renders an empty vault state without crashing", () => {
    const view: HealthView = {
      hibp: "off",
      report: { score: 100, empty: true, items: [], actions: [], roots: [], counts: {} },
    };
    const html = renderToStaticMarkup(
      createElement(Health, { view, loading: false, onOpenItem: () => {}, onRefresh: () => {} }),
    );
    expect(html).toContain("Nothing to score yet");
  });
});
