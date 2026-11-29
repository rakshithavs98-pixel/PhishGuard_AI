import { readFile, writeFile } from "node:fs/promises";
import ts from "typescript";

// The CLI ships a plain-JavaScript build of the canonical deterministic rules,
// so it uses the same scoring and evidence logic without a runtime dependency.
const sourcePath = new URL("../src/lib/rules.ts", import.meta.url);
const outputPath = new URL("../packages/cli/lib/rules.mjs", import.meta.url);
const source = await readFile(sourcePath, "utf8");
const result = ts.transpileModule(source, {
  fileName: "rules.ts",
  reportDiagnostics: true,
  compilerOptions: {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    strict: true,
    removeComments: false,
  },
});
const errors = (result.diagnostics ?? []).filter((item) => item.category === ts.DiagnosticCategory.Error);
if (errors.length) {
  throw new Error(errors.map((item) => ts.flattenDiagnosticMessageText(item.messageText, " ")).join("\n"));
}
await writeFile(outputPath, `/* Generated from src/lib/rules.ts by npm run sync:cli-rules. Do not edit manually. */\n${result.outputText}`);
console.log("Synchronized CLI rule engine from src/lib/rules.ts.");
