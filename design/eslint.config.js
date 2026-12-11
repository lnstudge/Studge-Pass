import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["storybook-static/**", "dist/**", "playwright-report/**", "test-results/**", "compose/**", "src/generated/**"] },
  ...tseslint.configs.recommended,
  {
    rules: {
      // No eval / dynamic code anywhere in the app or design system.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      // dangerouslySetInnerHTML / innerHTML are banned too; enforced by
      // tests/no-raw-html.test.ts scanning every component source (XSS, R-0701).
    },
  },
);
