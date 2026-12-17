// The adapter receives the exact same event stream and file text as Python.
const fs = require("node:fs");
const path = require("node:path");
const [trace, cell] = process.argv.slice(2);
const engine = require(path.join(trace, "static/engine.js"));
const rules = require(path.join(trace, "data/rules.json"));
const rates = require(path.join(trace, "data/ratecard.json"));
global.window = {};
require(path.join(cell, "site/assets/scorer.js"));

const corpus = JSON.parse(fs.readFileSync(0, "utf8"));
const results = corpus.map(({ events, text, name }) => {
  const t = engine.analyzeText(events, "", rates, rules);
  const c = window.CanaryCellScorer.auditText(text, name);
  if (t.session.parse_errors || !t.kpis.tool_calls || c.files_scanned !== 1 || c.skipped)
    throw new Error("Incomplete scan of " + name);
  return [t.secrets.map(x => [x.rule, x.severity, x.taint_from]), t.kpis.blast_radius,
          t.kpis.blast_score, c.findings.map(x => [x.rule, x.line]), c.penalties, c.score, c.verdict];
});
process.stdout.write(JSON.stringify(results));
