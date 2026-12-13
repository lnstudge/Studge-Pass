// Tauri 2 isolation hook (R-0705 in docs/THREAT_MODEL.md).
//
// With the isolation pattern, the app frontend runs in a sandboxed iframe
// without access to window.__TAURI_INTERNALS__. Every IPC message it sends is
// passed through this hook before reaching Rust. We forward only the app's
// own seven commands and reject everything else (plugins, arbitrary
// commands, anything a compromised frontend tries to smuggle in).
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
