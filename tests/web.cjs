const vm = require("node:vm"),
  assert = require("node:assert/strict"),
  fs = require("node:fs");
const ctx = vm.createContext({ esc: (s) => s.replaceAll("<", "&lt;") });
vm.runInContext(fs.readFileSync("web/format.js", "utf8"), ctx);
assert(!ctx.highlight("a: <script>").includes("<script>"));
assert.equal(ctx.yamlDiff("a\nb", "a\nc"), "- b\n+ c");
assert.equal(ctx.yamlDiff("a\nb", "b\na"), "");
console.log("Web formatting OK");
