import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "src/wasm/**"] },
  ...tseslint.configs.recommended,
  {
    rules: {
      // No eval / dynamic code anywhere in the extension (CSP forbids it too).
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      // Never render untrusted strings as HTML (AGENTS.md rule 11 / R-0708).
      "no-restricted-syntax": [
        "error",
        { selector: "MemberExpression[property.name='innerHTML'][computed=false]", message: "innerHTML is banned; render as React text" },
        { selector: "MemberExpression[property.name='outerHTML'][computed=false]", message: "outerHTML is banned" },
        { selector: "MemberExpression[property.name='insertAdjacentHTML'][computed=false]", message: "insertAdjacentHTML is banned" },
        { selector: "CallExpression[callee.name='setTimeout'][arguments.0.type='StringLiteral']", message: "string setTimeout is banned" },
      ],
    },
  },
);
