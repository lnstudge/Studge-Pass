// @vitest-environment jsdom
// Part L5 (PROMPT-2026-12-30c): rows and the hero card show the user name
// for LOGINS only (ItemSummary.username). It is private data: never logged,
// cleared on lock with the rest of the list, and no other field is added.
// Non-login items keep their kind label as the subtitle (the design's
// card/identity subtitles would need other fields, which L5 forbids).
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (k: string, opts?: { defaultValue?: string }) => {
      const table: Record<string, string> = {
        "vault.search": "Search your vault",
        "vault.title": "Vault",
        "vault.add": "Add item",
        "vault.pinned": "Pinned",
        "vault.passwordHidden": "Password hidden",
        "vault.empty": "No items yet",
        "vault.emptyText": "Empty",
        "vault.noResults": "No results",
        "vault.kinds.login": "Login",
        "vault.kinds.note": "Secure note",
        "vault.kinds.card": "Card",
      };
      return table[k] ?? opts?.defaultValue ?? k;
    },
    i18n: { language: "en" },
  }),
}));

import { VaultList } from "../src/screens/VaultList";
import type { ItemSummary } from "../src/lib/api";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const items: ItemSummary[] = [
  { id: "1", kind: "login", title: "GitHub", favourite: true, username: "@alexchen" },
  { id: "2", kind: "login", title: "Google", favourite: false, username: "alex@example.com" },
  { id: "3", kind: "note", title: "Wifi words", favourite: false, username: null },
  { id: "4", kind: "card", title: "Payment card", favourite: false, username: null },
];

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});

function renderList() {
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
}

describe("Part L5 — user name in rows and hero card, logins only", () => {
  it("shows the user name on the hero card and login rows", () => {
    renderList();
    // Hero card (the favourite login) shows its user name.
    const hero = container.querySelector(".sd-hero-card");
    expect(hero).not.toBeNull();
    expect(hero!.textContent).toContain("@alexchen");
    // The login row shows its user name as the subtitle.
    const rows = Array.from(container.querySelectorAll(".sd-vault-row"));
    const google = rows.find((r) => r.textContent?.includes("Google"))!;
    expect(google.querySelector(".sd-vault-row-sub")?.textContent).toBe("alex@example.com");
    act(() => root.unmount());
  });

  it("keeps the kind label for non-logins and never shows another field", () => {
    renderList();
    const rows = Array.from(container.querySelectorAll(".sd-vault-row"));
    const note = rows.find((r) => r.textContent?.includes("Wifi words"))!;
    expect(note.querySelector(".sd-vault-row-sub")?.textContent).toBe("Secure note");
    const card = rows.find((r) => r.textContent?.includes("Payment card"))!;
    expect(card.querySelector(".sd-vault-row-sub")?.textContent).toBe("Card");
    // No secret material anywhere in the list.
    expect(container.textContent).not.toContain("password");
    act(() => root.unmount());
  });

  it("shows the kind label for a login without a user name", () => {
    const noUser = items.map((i) => (i.id === "2" ? { ...i, username: null } : i));
    act(() =>
      root.render(
        createElement(VaultList, {
          items: noUser,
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
    const rows = Array.from(container.querySelectorAll(".sd-vault-row"));
    const google = rows.find((r) => r.textContent?.includes("Google"))!;
    expect(google.querySelector(".sd-vault-row-sub")?.textContent).toBe("Login");
    act(() => root.unmount());
  });
});
