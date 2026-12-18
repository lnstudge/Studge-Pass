/* tslint:disable */
/* eslint-disable */

/**
 * Create an item and commit a Create op.
 */
export function add_item(input: any): any;

export function create_passkey(origin_url: string, rp_id: string, user_handle_b64: string, user_name: string, display_name: string, link_login_id_hex: any): any;

/**
 * Delete an item and commit a Delete op.
 */
export function delete_item(id_hex: string): void;

export function emergency_grant(contact_entry_hex: string, vault_id_hex: string, wait_days: bigint): any;

export function emergency_list(): string;

export function emergency_reject(request_hex: string): any;

export function emergency_request(grant_hex: string): any;

export function emergency_revoke(grant_hex: string): void;

export function export_cxf(): string;

export function export_store(): string;

/**
 * Password generator.
 */
export function generate_password(length: number, symbols: boolean): string;

/**
 * Is an account configured (encrypted bundle present)?
 */
export function has_account(): boolean;

export function health_report(breached_ids_json: string): any;

export function hibp_cache_clear(): void;

export function hibp_cache_get(now_unix: bigint): string;

export function hibp_cache_put(entries_json: string): void;

export function hibp_match(suffixes_json: string, value: string): boolean;

export function hibp_parse_range(body: string): string;

export function hibp_prefix(value: string): string;

export function import_cxf(envelope_b64: string): any;

/**
 * Parse an untrusted import and commit one Create op per item.
 */
export function import_items(format: string, content: string): any;

export function import_store(json: string): void;

export function init(password: string): any;

/**
 * Full non-secret view of one item.
 */
export function item_view(id_hex: string): any;

export function kt_verify_consistency(from: bigint, to: bigint, proof_hex: string[], sth_from_hex: string, sth_to_hex: string): boolean;

export function kt_verify_inclusion(entry_hex: string, index: bigint, tree_size: bigint, proof_hex: string[], sth_hex: string, sth_sig_hex: string): boolean;

/**
 * All item summaries (no secret values).
 */
export function list_items(): any;

export function lock(): any;

export function matches_for_url(page_url: string): any;

export function passkeys_for_rp(rp_id: string): any;

export function recovery_approve(request_hex: string, code: string, share_hex: string, share_index: number): string;

export function recovery_cancel(request_hex: string): string;

export function recovery_confirmation_code(request_hex: string): string;

export function recovery_finish(request_hex: string, envelope_hex: string, bundle_hex: string, approvals_json: string, request_seed_hex: string, policy_hex: string, kt_entries_json: string): any;

export function recovery_guardians_setup(entries_json: string, window_hours: bigint): any;

export function recovery_kit_confirm(): void;

export function recovery_request_create(account_hex: string, device_name: string, epoch: bigint): any;

export function recovery_status(): any;

export function reveal_field(id_hex: string, field: string): string;

export function rp_id_allowed(origin_url: string, rp_id: string): boolean;

/**
 * Case-insensitive substring search over title/username/urls/tags.
 */
export function search_items(query: string): any;

export function set_device_seed(seed_hex: string): void;

export function share_acceptance(link: string, code: string): string;

export function share_invite_create(vault_id_hex: string, role: string): any;

export function share_kt_entry_publish(): string;

export function share_safety_code(other_entry_hex: string): string;

export function share_verify_acceptance(link: string, code: string, acceptance_hex: string): any;

export function sign_assertion(item_id_hex: string, rp_id: string, origin_url: string, client_data_json: string, user_verification: boolean, want_prf: boolean, prf_salt_b64: any): any;

export function status(): any;

export function totp_code(id_hex: string): any;

export function unlock(password: string, secret_key_hex: string): any;

/**
 * Update an item and commit an Update op.
 */
export function update_item(id_hex: string, input: any): any;

export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly add_item: (a: any) => [number, number, number];
    readonly create_passkey: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: any) => [number, number, number];
    readonly delete_item: (a: number, b: number) => [number, number];
    readonly emergency_grant: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number];
    readonly emergency_list: () => [number, number, number, number];
    readonly emergency_reject: (a: number, b: number) => [number, number, number];
    readonly emergency_request: (a: number, b: number) => [number, number, number];
    readonly emergency_revoke: (a: number, b: number) => [number, number];
    readonly export_cxf: () => [number, number, number, number];
    readonly export_store: () => [number, number, number, number];
    readonly generate_password: (a: number, b: number) => [number, number, number, number];
    readonly has_account: () => number;
    readonly health_report: (a: number, b: number) => [number, number, number];
    readonly hibp_cache_clear: () => [number, number];
    readonly hibp_cache_get: (a: bigint) => [number, number, number, number];
    readonly hibp_cache_put: (a: number, b: number) => [number, number];
    readonly hibp_match: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly hibp_parse_range: (a: number, b: number) => [number, number, number, number];
    readonly hibp_prefix: (a: number, b: number) => [number, number];
    readonly import_cxf: (a: number, b: number) => [number, number, number];
    readonly import_items: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly import_store: (a: number, b: number) => [number, number];
    readonly init: (a: number, b: number) => [number, number, number];
    readonly item_view: (a: number, b: number) => [number, number, number];
    readonly kt_verify_consistency: (a: bigint, b: bigint, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly kt_verify_inclusion: (a: number, b: number, c: bigint, d: bigint, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number];
    readonly list_items: () => [number, number, number];
    readonly lock: () => [number, number, number];
    readonly matches_for_url: (a: number, b: number) => [number, number, number];
    readonly passkeys_for_rp: (a: number, b: number) => [number, number, number];
    readonly recovery_approve: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly recovery_cancel: (a: number, b: number) => [number, number, number, number];
    readonly recovery_confirmation_code: (a: number, b: number) => [number, number, number, number];
    readonly recovery_finish: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => [number, number, number];
    readonly recovery_guardians_setup: (a: number, b: number, c: bigint) => [number, number, number];
    readonly recovery_kit_confirm: () => [number, number];
    readonly recovery_request_create: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number];
    readonly recovery_status: () => [number, number, number];
    readonly reveal_field: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly rp_id_allowed: (a: number, b: number, c: number, d: number) => number;
    readonly search_items: (a: number, b: number) => [number, number, number];
    readonly set_device_seed: (a: number, b: number) => [number, number];
    readonly share_acceptance: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly share_invite_create: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly share_kt_entry_publish: () => [number, number, number, number];
    readonly share_safety_code: (a: number, b: number) => [number, number, number, number];
    readonly share_verify_acceptance: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly sign_assertion: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: any) => [number, number, number];
    readonly status: () => [number, number, number];
    readonly totp_code: (a: number, b: number) => [number, number, number];
    readonly unlock: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly update_item: (a: number, b: number, c: any) => [number, number, number];
    readonly version: () => [number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
