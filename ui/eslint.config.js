import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import globals from "globals";
import tseslint from "typescript-eslint";

// Every catalog tool name (fixture ui/src/fields/fixtures/catalog-fields.json). The field
// renderer is driven by field JSON alone, so none of these may appear as a literal in it.
const CATALOG_TOOLS = [
  "aws-cli", "bloodhound", "bloodhound-ce-importer", "burp-suite", "ffuf", "file-hash", "gitleaks",
  "graphql-analyzer", "grype", "http-inspect", "httpx", "kube-bench", "mitre-attack", "naabu",
  "nessus-importer", "nmap", "nuclei", "openapi-parser", "openvas-importer", "owasp-zap", "prowler",
  "report-builder", "scoutsuite", "sigma-mapper", "sslyze", "subfinder", "suricata-importer", "syft",
  "tcp-connect", "testssl", "tls-inspect", "trivy", "zeek-importer",
];
const toolNamePattern = CATALOG_TOOLS.join("|");
const toolNameMessage = "No tool names in ui/src/fields: render from the field JSON, never branch on the tool.";

// Upstream sources (src/components/vendor, src/libs, src/airgap-theme) stay as their
// authors wrote them, so lint covers this app's own code only.
export default tseslint.config(
  { ignores: ["dist", "src/components/vendor", "src/libs", "src/airgap-theme"] },
  {
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    files: ["**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2023, globals: globals.browser },
    plugins: { "react-hooks": reactHooks, "react-refresh": reactRefresh },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "react-refresh/only-export-components": ["warn", { allowConstantExport: true }],
    },
  },
  {
    files: ["src/fields/**/*.{ts,tsx}"],
    ignores: ["src/fields/**/*.test.{ts,tsx}"],
    rules: {
      "no-restricted-syntax": [
        "error",
        { selector: `Literal[value=/^(${toolNamePattern})$/i]`, message: toolNameMessage },
        { selector: `TemplateElement[value.raw=/^(${toolNamePattern})$/i]`, message: toolNameMessage },
        { selector: `JSXText[value=/^\\s*(${toolNamePattern})\\s*$/i]`, message: toolNameMessage },
      ],
    },
  },
  {
    files: ["scripts/**/*.mjs", "*.config.{js,ts}"],
    extends: [js.configs.recommended],
    languageOptions: { ecmaVersion: 2023, globals: globals.node },
  },
);
