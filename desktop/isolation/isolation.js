// Tauri 2 isolation hook (R-0705 in docs/THREAT_MODEL.md).
//
// With the isolation pattern, the app frontend runs in a sandboxed iframe
// without access to window.__TAURI_INTERNALS__. Every IPC message it sends is
// passed through this hook before reaching Rust. We forward only the app's
// own commands (the exact set registered in src-tauri/src/lib.rs) and reject
// everything else (plugins, arbitrary commands, anything a compromised
// frontend tries to smuggle in). R-0711: keep this list and the Rust
// invoke_handler in sync; desktop/tests/isolation.test.ts checks both.
(function () {
  "use strict";

  var ALLOWED_COMMANDS = [
    "init_account",
    "unlock",
    "lock",
    "status",
    "list_items",
    "reveal_item",
    "copy_item",
    "copy_secret_text",
    "item_view",
    "add_item",
    "update_item",
    "delete_item",
    "generate_password",
    "import_items",
    "list_devices",
    "totp_code",
    "templates",
    "get_settings",
    "set_settings",
    "health_report",
    "share_kt_entry",
    "share_invite_create",
    "share_build_acceptance",
    "share_verify_acceptance",
    "share_safety_code",
    "share_overview",
    "share_add_member",
    "share_remove_member",
    "recovery_kit_data",
    "recovery_kit_write",
    "recovery_kit_confirm",
    "recovery_guardians_setup",
    "recovery_status",
    "recovery_request_create",
    "recovery_approve",
    "recovery_cancel",
    "recovery_finish",
    "emergency_grant",
    "emergency_list",
    "emergency_revoke",
  ];

  window.__TAURI_ISOLATION_HOOK__ = function (payload) {
    if (
      payload &&
      typeof payload.cmd === "string" &&
      ALLOWED_COMMANDS.indexOf(payload.cmd) !== -1
    ) {
      return payload;
    }
    throw new Error("studge: IPC command not allowed");
  };
})();
