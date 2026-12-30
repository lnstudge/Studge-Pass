import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "dist-preview/**", "src-tauri/**"] },
  ...tseslint.configs.recommended,
  {
    rules: {
      // No eval / dynamic code anywhere in the app.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
);
