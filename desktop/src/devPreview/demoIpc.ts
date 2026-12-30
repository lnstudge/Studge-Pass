/**
 * DEMO PREVIEW ONLY — never imported by the release entry (src/main.tsx).
 *
 * Installs Tauri's mock IPC (@tauri-apps/api/mocks) with clearly fake demo
 * data so the REAL App component can run in a plain browser for screenshots
 * (Part L6). The production build never includes this module — proven by
 * scripts/verify-no-mocks-in-release.mjs, which fails if any marker from
 * this file reaches the release bundle.
 *
 * Every value here is invented demo data. No real account, item, origin or
 * secret is used anywhere.
 */
import { mockIPC } from "@tauri-apps/api/mocks";

export const DEMO_MARKER = "STUDGE-DEMO-PREVIEW-ONLY";

export interface DemoItem {
  id: string;
  kind: string;
  title: string;
  favourite: boolean;
  username: string | null;
}

/** Demo vault — mirrors the figma demo names, all invented. */
export const DEMO_ITEMS: DemoItem[] = [
  { id: "1", kind: "login", title: "GitHub", favourite: true, username: "@alexchen" },
  { id: "2", kind: "login", title: "Google", favourite: false, username: "alex@example.com" },
  { id: "3", kind: "login", title: "Figma", favourite: false, username: "alex@studio.test" },
  { id: "4", kind: "login", title: "Slack", favourite: false, username: "Studio team" },
  { id: "5", kind: "login", title: "Discord", favourite: false, username: "alex.design" },
  { id: "6", kind: "note", title: "Wifi words", favourite: false, username: null },
  { id: "7", kind: "card", title: "Payment card", favourite: false, username: null },
];

const DEMO_PASSWORD = "demo-only-password";
const DEMO_TOTP = "842 619";

function demoView(id: string) {
  const base = DEMO_ITEMS.find((i) => i.id === id) ?? DEMO_ITEMS[0];
  const common = {
    id: base.id,
    kind: base.kind,
    title: base.title,
    favourite: base.favourite,
    tags: ["demo"],
    custom: [],
  };
  if (base.kind === "card") {
    return {
      ...common,
      fields: [
        { name: "title", label: "Title", secret: false, required: true, value: base.title },
        { name: "number", label: "Card number", secret: true, required: true, value: null },
        { name: "cvv", label: "CVV", secret: true, required: false, value: null },
        { name: "pin", label: "PIN", secret: true, required: false, value: null },
      ],
      urls: [],
      has_totp: false,
    };
  }
  if (base.kind === "note") {
    return {
      ...common,
      fields: [{ name: "title", label: "Title", secret: false, required: true, value: base.title }],
      urls: [],
      has_totp: false,
    };
  }
  return {
    ...common,
    fields: [
      { name: "title", label: "Title", secret: false, required: true, value: base.title },
      { name: "username", label: "Username", secret: false, required: false, value: base.username },
      { name: "password", label: "Password", secret: true, required: true, value: null },
    ],
    urls: [`${base.title.toLowerCase()}.example`],
    has_totp: base.id === "1",
  };
}

/** Reveal/copy answers — invented values, obviously not real secrets. */
function demoSecret(field: string): string {
  if (field === "number") return "4242 4242 4242 4242";
  if (field === "cvv") return "123";
  if (field === "pin") return "0000";
  return DEMO_PASSWORD;
}

/**
 * Installs the mock IPC handler. The theme comes from the URL query
 * (?theme=dark) so one build serves both themes.
 */
export function installDemoIpc(): void {
  const theme = new URLSearchParams(window.location.search).get("theme") === "dark" ? "dark" : "light";
  mockIPC((cmd, args) => {
    switch (cmd) {
      case "status":
        return { configured: true, unlocked: false, account_id: null, item_count: DEMO_ITEMS.length };
      case "get_settings":
        return {
          auto_lock_minutes: 10,
          clipboard_seconds: 30,
          theme,
          language: "en",
          hibp_enabled: false,
        };
      case "set_settings":
        return (args as { settings: unknown }).settings;
      case "templates":
        return [];
      case "unlock":
        return { configured: true, unlocked: true, account_id: null, item_count: DEMO_ITEMS.length };
      case "lock":
        return { configured: true, unlocked: false, account_id: null, item_count: 0 };
      case "list_items":
        return DEMO_ITEMS;
      case "item_view":
        return demoView(String((args as { id: string }).id));
      case "reveal_item":
      case "copy_item": {
        const a = args as { id: string; field: string };
        return demoSecret(a.field);
      }
      case "totp_code":
        return DEMO_TOTP;
      case "generate_password":
        return "demo-only-generated";
      case "add_item":
      case "update_item":
        return DEMO_ITEMS[0];
      case "delete_item":
        return null;
      case "import_items":
        return { imported: 0, skipped: 0 };
      case "list_devices":
        return [];
      case "health_report":
        return {
          report: { score: 0, empty: true, items: [], actions: [], roots: [], counts: {} },
          hibp: "off",
        };
      case "share_overview":
        return { key_epoch: 0, members: [] };
      case "recovery_status":
        return {
          guardian_set_armed: false,
          recovery_epoch: 0,
          window_seconds: 0,
          emergency_grants: 0,
          kit_confirmed: false,
          lockout_ways: 1,
          lockout_warn: false,
        };
      case "emergency_list":
        return [];
      default:
        throw new Error(`${DEMO_MARKER}: unexpected command ${cmd}`);
    }
  });
}
