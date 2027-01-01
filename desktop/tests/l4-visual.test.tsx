// @vitest-environment jsdom
// Part L4 (PROMPT-2026-12-30c) and L3 (PROMPT-2027-01-01b) DOM-level checks:
//  - the search field carries its magnifier icon INSIDE the field
//    (.sd-input-icon wrapper), as in the design;
//  - the detail pane's edit button shows "Edit login" visibly for logins
//    (founder decision 6, as in the design) and keeps the short "Edit" for
//    other kinds, with the full name ("Edit <kind>") as aria-label.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (k: string, opts?: { defaultValue?: string; kind?: string }) => {
      const table: Record<string, string> = {
        "vault.search": "Search your vault",
        "vault.title": "Vault",
        "vault.add": "Add item",
        "vault.pinned": "Pinned",
        "vault.passwordHidden": "Password hidden",
        "vault.empty": "No items yet",
        "vault.emptyText": "Empty",
        "vault.noResults": "No results",
        "vault.selectItem": "Select an item",
        "detail.back": "Back",
        "detail.edit": "Edit",
        "detail.editFull": `Edit ${opts?.kind ?? ""}`,
        "detail.delete": "Delete",
        "detail.reveal": "Reveal",
        "detail.hide": "Hide",
        "detail.copy": "Copy",
        "detail.copySecret": "Copy password",
        "detail.oneTimeCode": "One-time code",
        "detail.website": "Website",
        "detail.urls": "URLs",
        "detail.password": "Password",
        "detail.codeHidden": "Code hidden",
      };
      return table[k] ?? opts?.defaultValue ?? k;
    },
    i18n: { language: "en" },
  }),
}));

import { VaultList } from "../src/screens/VaultList";
import { ItemDetail } from "../src/screens/ItemDetail";
import type { ItemSummary, ItemView } from "../src/lib/api";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const items: ItemSummary[] = [
  { id: "1", kind: "login", title: "GitHub", favourite: true, username: null },
  { id: "2", kind: "login", title: "Google", favourite: false, username: null },
];

const loginView: ItemView = {
  id: "2",
  kind: "login",
  title: "Google",
  favourite: false,
  tags: [],
  fields: [
    { name: "title", label: "Title", secret: false, required: true, value: "Google" },
    { name: "username", label: "Username", secret: false, required: false, value: "@alex" },
    { name: "password", label: "Password", secret: true, required: true, value: null },
  ],
  urls: ["google.com"],
  custom: [],
  has_totp: false,
};

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});

function render(el: React.ReactElement) {
  act(() => root.render(el));
}

describe("Part L4 — search field icon", () => {
  it("renders the magnifier inside the search field", () => {
    render(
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
    );
    const wrap = container.querySelector(".sd-input-icon");
    expect(wrap, "search field wrapper with icon").not.toBeNull();
    // The icon is inside the wrapper, before the input, and decorative.
    const svg = wrap!.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg!.getAttribute("aria-hidden")).toBe("true");
    const input = wrap!.querySelector("input");
    expect(input).not.toBeNull();
    expect(input!.getAttribute("aria-label")).toBe("Search your vault");
    expect(input!.getAttribute("placeholder")).toBe("Search your vault");
    // No hard-coded inline padding hack left on the input.
    expect(input!.getAttribute("style")).toBeNull();
    act(() => root.unmount());
  });
});

describe("Part L3 (2027-01-01b) — edit button label per founder decision 6", () => {
  it("shows the full name visibly for logins ('Edit login'), as in the design", () => {
    render(
      createElement(ItemDetail, {
        item: loginView,
        revealed: null,
        totp: null,
        onReveal: () => undefined,
        onCopy: () => undefined,
        onTotp: () => undefined,
        onEdit: () => undefined,
        onDelete: () => undefined,
        onBack: () => undefined,
      }),
    );
    const buttons = Array.from(container.querySelectorAll(".sd-detail-actions button"));
    const edit = buttons.find((b) => b.textContent?.trim() === "Edit login");
    expect(edit, "edit button with visible text 'Edit login'").not.toBeNull();
    expect(edit!.getAttribute("aria-label")).toBe("Edit login");
    act(() => root.unmount());
  });

  it("keeps the short visible text for other kinds (card -> 'Edit', full name for screen readers)", () => {
    render(
      createElement(ItemDetail, {
        item: { ...loginView, kind: "card", title: "Payment card" },
        revealed: null,
        totp: null,
        onReveal: () => undefined,
        onCopy: () => undefined,
        onTotp: () => undefined,
        onEdit: () => undefined,
        onDelete: () => undefined,
        onBack: () => undefined,
      }),
    );
    const edit = Array.from(container.querySelectorAll(".sd-detail-actions button")).find(
      (b) => b.textContent?.trim() === "Edit",
    );
    expect(edit!.getAttribute("aria-label")).toBe("Edit card");
    act(() => root.unmount());
  });
});
