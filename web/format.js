"use strict";
function highlight(text) {
  return text
    .split("\n")
    .map((line, i) => {
      const m = line.match(/^(\s*(?:- )?)([^:#]+:)(.*)$/);
      return (
        '<span class="num">' +
        (i + 1) +
        "</span> " +
        (m ? esc(m[1]) + "<em>" + esc(m[2]) + "</em>" + esc(m[3]) : esc(line))
      );
    })
    .join("\n");
}
function yamlDiff(a, b) {
  const from = a.split("\n"),
    to = b.split("\n"),
    removed = new Set(from),
    added = new Set(to);
  return from
    .filter((x) => !added.has(x))
    .map((x) => "- " + x)
    .concat(to.filter((x) => !removed.has(x)).map((x) => "+ " + x))
    .join("\n");
}
function readProfile() {
  return {
    Name: $("#name").value,
    Strategy: $("#strategy").value,
    URL: $("#url").value,
    UA: $("#ua").value,
    Hours: +$("#hours").value,
    Headers: JSON.parse($("#headers").value),
    Raw: $("#raw").value,
    Override: $("#override").value,
    Rules: $("#rules").value.split("\n"),
  };
}
