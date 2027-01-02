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
  favourite: boolean;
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

/// Copies one decrypted field to the OS clipboard via the Rust side (S3 C1).
/// No plaintext is returned: the Rust side owns the clipboard and clears it
/// (hash-compared) at the end of the countdown, on lock and on quit.
export async function copyItem(id: string, field: string): Promise<void> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<void>("copy_item", { id, field });
}

/** S3 C3: copies a secret string the webview already holds (generated
 *  password, recovery confirmation code or request seed, invite/safety
 *  code) through the Rust-side clipboard guard — marked write (C2) and
 *  hash-compared clear at countdown end, on lock and on quit (C1). */
export async function copySecretText(text: string): Promise<void> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<void>("copy_secret_text", { text });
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

// ----- Phase 12: recovery + emergency access (SPEC §10) -----
// Client-side flows; relay submission is follow-up issue #80. The
// confirmation code and kit Secret Key cross IPC as plain strings in the
// same residual-copy class as the onboarding key (R-0702); callers must
// clear their copies. The new Secret Key from recoveryFinish never crosses
// IPC (stored in the OS keyring by the Rust side).

export interface RecoveryStatusView {
  guardian_set_armed: boolean;
  recovery_epoch: number;
  window_seconds: number;
  emergency_grants: number;
  kit_confirmed: boolean;
  lockout_ways: number;
  lockout_warn: boolean;
}

export interface RecoverySetupView {
  policy: string;
  policy_sig: string;
  envelope: string;
  shares: string[];
  epoch: number;
}

export interface RecoveryRequestView {
  request: string;
  request_id: string;
  request_seed: string;
  confirmation_code: string;
}

export interface RecoveryFinishView {
  recovery_proof: string;
  new_key_stored: boolean;
}

export interface KitDataView {
  account_id: string;
  secret_key: string;
  relay_url: string;
  created_at: string;
}

export interface KitWriteView {
  cloud_warning: boolean;
  path: string;
}

export interface EmergencyGrantView {
  grant: string;
  grant_id: string;
}

export interface EmergencyGrantRowView {
  grant_id: string;
  contact_id: string;
  vault_id: string;
  key_epoch: number;
  wait_seconds: number;
  revoked: boolean;
}

export async function recoveryKitData(password: string): Promise<KitDataView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<KitDataView>("recovery_kit_data", { password });
}

/**
 * Writes the kit HTML via the Rust-side OS save dialog — the user picks the
 * path, the frontend never supplies one (Phase 12b fix). Resolves to null
 * when the user cancels the dialog.
 */
export async function recoveryKitWrite(html: string): Promise<KitWriteView | null> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<KitWriteView | null>("recovery_kit_write", { html });
}

export async function recoveryKitConfirm(): Promise<void> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<void>("recovery_kit_confirm");
}

export async function recoveryGuardiansSetup(
  entriesJson: string,
  windowHours: number,
): Promise<RecoverySetupView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<RecoverySetupView>("recovery_guardians_setup", {
    entriesJson,
    windowHours,
  });
}

export async function recoveryStatus(): Promise<RecoveryStatusView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<RecoveryStatusView>("recovery_status");
}

export async function recoveryRequestCreate(
  accountHex: string,
  deviceName: string,
  epoch: number,
): Promise<RecoveryRequestView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<RecoveryRequestView>("recovery_request_create", {
    accountHex,
    deviceName,
    epoch,
  });
}

export async function recoveryApprove(
  requestHex: string,
  code: string,
  shareHex: string,
  shareIndex: number,
): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("recovery_approve", { requestHex, code, shareHex, shareIndex });
}

export async function recoveryCancel(requestHex: string): Promise<string> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<string>("recovery_cancel", { requestHex });
}

export async function recoveryFinish(args: {
  requestHex: string;
  envelopeHex: string;
  bundleHex: string;
  approvalsJson: string;
  requestSeedHex: string;
  policyHex: string;
  ktEntriesJson: string;
}): Promise<RecoveryFinishView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<RecoveryFinishView>("recovery_finish", args);
}

export async function emergencyGrant(
  contactEntryHex: string,
  vaultIdHex: string,
  waitDays: number,
): Promise<EmergencyGrantView> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<EmergencyGrantView>("emergency_grant", {
    contactEntryHex,
    vaultIdHex,
    waitDays,
  });
}

export async function emergencyList(): Promise<EmergencyGrantRowView[]> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<EmergencyGrantRowView[]>("emergency_list");
}

export async function emergencyRevoke(grantHex: string): Promise<void> {
  if (!isTauri()) throw new Error("not running inside Tauri");
  return invoke<void>("emergency_revoke", { grantHex });
}
