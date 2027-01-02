// Message protocol between content scripts, the popup and the background
// service worker. SECURITY (AGENTS.md rule 11, THREAT_MODEL R-0801): every
// inbound message is validated on sender.id / sender.tab / sender.frameId /
// sender.origin before any action; a frame only ever receives secrets for
// its own origin, and only after the origin was matched against the vault
// by Rust core. Content-script messages (form-detected, form-submitted)
// carry NO origin field: the worker derives the origin exclusively from the
// browser's sender data (senderOrigin), never from the message body.

export type Msg =
  | { type: "form-detected"; frameId: number; form: FormInfo }
  | { type: "form-submitted"; frameId: number; form: FormInfo }
  | { type: "get-context" }
  | { type: "fill"; itemId: string; confirmCrossOrigin?: boolean; tabId?: number; frameId?: number }
  | { type: "save-pending" }
  | { type: "save-pending-confirm" }
  | { type: "dismiss-pending" }
  | { type: "popup-ready" }
  | { type: "lock-now" }
  | { type: "unlock"; password: string }
  | { type: "init"; password: string }
  | { type: "list" }
  | { type: "matches"; url: string }
  | { type: "search"; query: string }
  | { type: "item-view"; id: string }
  | { type: "reveal"; id: string; field: string }
  | { type: "add-item"; input: unknown }
  | { type: "delete-item"; id: string }
  | { type: "generate"; length: number; symbols: boolean }
  | { type: "totp"; id: string }
  | { type: "import"; format: string; content: string }
  | { type: "export-cxf" }
  | { type: "import-cxf"; envelope: string }
  | { type: "get-settings" }
  | { type: "set-settings"; settings: unknown }
  // S3 C5 (2027-01-02): the popup asks the background to copy a secret —
  // the background owns the clipboard write and the countdown clear, so
  // closing the popup no longer strands the password on the clipboard.
  // The value travels over in-memory messaging only, never to storage.
  | { type: "copy-secret"; value: string; seconds?: number }
  | { type: "clipboard-clear" }
  | { type: "offscreen-idle"; epoch?: number }
  // Phase 10 health dashboard: the background worker runs the report and,
  // only when the opt-in HIBP setting is on AND the optional host permission
  // for api.pwnedpasswords.com is granted, the k-anonymity breach check.
  | { type: "health-report" }
  // Phase 11 sharing (SPEC §9): client-side flows computed by the wasm core
  // in the worker; relay submission is follow-up issue #80.
  | { type: "share-kt-entry" }
  | { type: "share-invite-create"; role: string }
  | { type: "share-build-acceptance"; link: string; code: string }
  | { type: "share-verify-acceptance"; link: string; code: string; acceptanceHex: string }
  | { type: "share-safety-code"; otherEntryHex: string }
  // Phase 12 recovery banner (SPEC §10): lockout guard + armed state only.
  | { type: "recovery-status" }
  // Phase 9 passkeys: content script forwards a page's WebAuthn request
  // (options already in JSON-safe wire form); the picker window lists pending
  // requests and returns the user's choice.
  | { type: "webauthn-request"; id: string; method: "create" | "get"; options: unknown }
  | { type: "webauthn-pending" }
  | { type: "webauthn-pick"; id: string; choice: { type: "item"; itemId: string } | { type: "create" } | { type: "fallback" } };

export interface FormInfo {
  kind: "login" | "signup" | "change" | "multistep-email";
  username: string;
  hasPassword: boolean;
  /// Submitted password value. Only ever sent on "form-submitted" from the
  /// content script to the background worker (never to the popup); the
  /// worker holds it until the user confirms the save, then wipes it.
  password?: string;
}

export interface TabContext {
  url: string;
  origin: string;
  host: string;
  frameId: number;
}

export interface FillRequest {
  tabId: number;
  frameId: number;
  origin: string;
  itemId: string;
  confirmCrossOrigin: boolean;
}

export interface FillPayload {
  username: string;
  password: string;
}

export function isValidSender(
  sender: { id?: string; tab?: { id?: number }; frameId?: number; origin?: string; url?: string },
  runtimeId: string,
): sender is { id: string; tab: { id: number }; frameId: number; origin: string; url: string } {
  return (
    sender.id === runtimeId &&
    typeof sender.tab?.id === "number" &&
    typeof sender.frameId === "number" &&
    typeof sender.origin === "string" &&
    sender.origin.startsWith("http") &&
    typeof sender.url === "string"
  );
}

/** The origin a message is allowed to act on: the sender's own origin,
/// never a page-supplied value. */
export function senderOrigin(sender: {
  origin?: string;
  url?: string;
}): string | null {
  if (typeof sender.origin === "string" && sender.origin.startsWith("http")) {
    return sender.origin;
  }
  if (typeof sender.url === "string") {
    try {
      return new URL(sender.url).origin;
    } catch {
      return null;
    }
  }
  return null;
}
