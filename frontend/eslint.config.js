// ESLint for the frontend: no bundler, plain ES modules in the browser, tests
// on node:test. Run with `npm run lint` (after `npm ci`).
import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import globals from "globals";

export default defineConfig([
  js.configs.recommended,
  {
    files: ["**/*.js"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: globals.browser,
    },
  },
  {
    // Tests run in Node and stub browser APIs (window, document) onto globalThis.
    files: ["tests/**/*.js", "eslint.config.js"],
    languageOptions: {
      globals: { ...globals.node, ...globals.browser },
    },
  },
]);
