// Tauri invoke wrappers. In tests (no Tauri runtime) `invoke` is mocked, so
// this module never touches the real bridge unless it exists.
import { invoke } from "@tauri-apps/api/core";

export interface Status {
  configured: boolean;
  unlocked: boolean;
  account_id: string | null;
  item_count: number;
}

export interface ItemSummary {
  id: string;
  kind: string;
  title: string;
}

export interface InitInfo {
  account_id: string;
  secret_key: string;
  recovery_kit: string;
}

const isTauri = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function status(): Promise<Status> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<Status>("status");
}

export async function initAccount(password: string): Promise<InitInfo> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<InitInfo>("init_account", { password });
}

export async function unlock(password: string): Promise<Status> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<Status>("unlock", { password });
}

export async function lock(): Promise<Status> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<Status>("lock");
}

export async function listItems(): Promise<ItemSummary[]> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ItemSummary[]>("list_items");
}

/// Reveals one decrypted field. The caller MUST clear the returned string on
/// lock and after the clipboard countdown.
export async function revealItem(id: string, field: string): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("reveal_item", { id, field });
}

export async function copyItem(id: string, field: string): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("copy_item", { id, field });
}
