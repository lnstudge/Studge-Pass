// @vitest-environment jsdom
// E3e (2026-12-30): in the desktop vault list, hidden-password dots appear
// only on items that have a password (logins) — never on notes or cards.
// Part L: the first favourite renders as the hero card (not repeated in the
// list); the dots rule applies to both the card and the rows.
import { describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k, i18n: { language: "en" } }),
}));

import { VaultList } from "../src/screens/VaultList";
import type { ItemSummary } from "../src/lib/api";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const items: ItemSummary[] = [
  { id: "1", kind: "login", title: "Demo Bank", favourite: false, username: null },
  { id: "2", kind: "note", title: "Wifi words", favourite: false, username: null },
  { id: "3", kind: "card", title: "Payment card", favourite: true, username: null },
];

describe("desktop vault list dots (E3e)", () => {
  it("shows dots only on the login item, never on notes or cards", () => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root: Root = createRoot(container);
    act(() =>
      root.render(
        createElement(VaultList, {
          items,
          query: "",
          activeIndex: 0,
          selectedId: null,
          onQuery: () => undefined,
          onActiveIndex: () => undefined,
          onSelect: () => undefined,
          onAdd: () => undefined,
          onKeyDown: () => undefined,
          clipboardSecondsLeft: null,
          clipboardField: null,
          clipboardTotal: 30,
        }),
      ),
    );
    // The favourite (card kind) is the hero card, not a list row.
    const hero = container.querySelector(".sd-hero-card");
    expect(hero).not.toBeNull();
    expect(hero!.querySelector(".sd-password-dots")).toBeNull();
    const rows = container.querySelectorAll(".sd-vault-row");
    expect(rows.length).toBe(2);
    expect(container.querySelectorAll(".sd-password-dots").length).toBe(1);
    expect(rows[0].querySelector(".sd-password-dots")).not.toBeNull();
    expect(rows[1].querySelector(".sd-password-dots")).toBeNull();
    act(() => root.unmount());
  });
});
