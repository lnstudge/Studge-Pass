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

export interface FieldView {
  name: string;
  label: string;
  secret: boolean;
  required: boolean;
  value?: string | null;
}

export interface KindView {
  kind: string;
  fields: FieldView[];
  urls: boolean;
  custom: boolean;
}

export interface ItemView {
  id: string;
  kind: string;
  title: string;
  favourite: boolean;
  tags: string[];
  fields: FieldView[];
  urls: string[];
  custom: FieldView[];
  has_totp: boolean;
}

export interface ItemInput {
  kind: string;
  fields: [string, string][];
  urls: string[];
  tags: string[];
  favourite: boolean;
}

export interface ImportReportView {
  imported: number;
  skipped: number;
}

export interface DeviceView {
  id: string;
  created_at: string;
  revoked: boolean;
  current: boolean;
}

export interface Settings {
  auto_lock_minutes: number;
  clipboard_seconds: number;
  theme: string;
  language: string;
  /// Opt-in HIBP breach check (SPEC §8.3). Off by default.
  hibp_enabled: boolean;
}

// ----- Phase 10 health dashboard (SPEC §8) -----
// Secret-free: ids, titles, urls, scores, findings only.
export interface HealthItem {
  item_id: string;
  kind: string;
  title: string;
  weight: number;
  protection: number;
  protection_reason: string;
  findings: string[];
  urls: string[];
}

export interface HealthAction {
  item_id: string;
  title: string;
  finding: string;
  rank: number;
  action: string;
}

export interface HealthRoot {
  root: string;
  provider: string | null;
  item_ids: string[];
}

export interface HealthReport {
  score: number;
  empty: boolean;
  items: HealthItem[];
  actions: HealthAction[];
  roots: HealthRoot[];
  counts: Record<string, number>;
}

export interface HealthView {
  report: HealthReport;
  /** "off" | "ran" | "error" — whether the opt-in HIBP check ran. */
  hibp: string;
}

export async function healthReport(): Promise<HealthView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<HealthView>("health_report");
}

// ── Phase 11: sharing (SPEC §9). Client-side flows; relay submission is #80.

export interface KtEntryView {
  entry: string;
  sig: string;
}

export interface InviteView {
  link: string;
  code: string;
  role: string;
  expires_at: string;
}

export interface AcceptanceView {
  acceptance: string;
  owner_key_fingerprint: string;
  vault_id: string;
  role: string;
  expires_at: string;
}

export interface VerifiedAcceptanceView {
  invitee_account_id: string;
  invitee_key_fingerprint: string;
}

export interface MemberView {
  account_id: string;
  role: string;
  key_fingerprint: string;
}

export interface ShareOverview {
  key_epoch: number;
  members: MemberView[];
}

export async function shareKtEntry(): Promise<KtEntryView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<KtEntryView>("share_kt_entry");
}

export async function shareInviteCreate(role: string): Promise<InviteView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<InviteView>("share_invite_create", { role });
}

export async function shareBuildAcceptance(link: string, code: string): Promise<AcceptanceView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<AcceptanceView>("share_build_acceptance", { link, code });
}

export async function shareVerifyAcceptance(
  link: string,
  code: string,
  acceptanceHex: string,
): Promise<VerifiedAcceptanceView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<VerifiedAcceptanceView>("share_verify_acceptance", { link, code, acceptanceHex });
}

export async function shareSafetyCode(otherEntryHex: string): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("share_safety_code", { otherEntryHex });
}

export async function shareOverview(): Promise<ShareOverview> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ShareOverview>("share_overview");
}

export async function shareAddMember(
  memberHex: string,
  role: string,
  memberFingerprintHex: string,
): Promise<ShareOverview> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ShareOverview>("share_add_member", { memberHex, role, memberFingerprintHex });
}

export async function shareRemoveMember(memberHex: string, wraps: string[]): Promise<ShareOverview> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ShareOverview>("share_remove_member", { memberHex, wraps });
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

export async function itemView(id: string): Promise<ItemView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ItemView>("item_view", { id });
}

export async function addItem(input: ItemInput): Promise<ItemSummary> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ItemSummary>("add_item", { input });
}

export async function updateItem(id: string, input: ItemInput): Promise<ItemSummary> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ItemSummary>("update_item", { id, input });
}

export async function deleteItem(id: string): Promise<void> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<void>("delete_item", { id });
}

/// A freshly generated password; the caller must clear it when done.
export async function generatePassword(length: number, symbols: boolean): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("generate_password", { length, symbols });
}

export async function importItems(format: string, content: string): Promise<ImportReportView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<ImportReportView>("import_items", { format, content });
}

export async function listDevices(): Promise<DeviceView[]> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<DeviceView[]>("list_devices");
}

/// Current TOTP code, computed in Rust. Treat like a revealed secret.
export async function totpCode(id: string): Promise<string | null> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string | null>("totp_code", { id });
}

export async function templates(): Promise<KindView[]> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<KindView[]>("templates");
}

export async function getSettings(): Promise<Settings> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<Settings>("get_settings");
}

export async function setSettings(settings: Settings): Promise<Settings> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<Settings>("set_settings", { settings });
}
