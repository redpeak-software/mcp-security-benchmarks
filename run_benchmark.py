"""Score local JSON examples using both installed detector APIs."""
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
LAB = ROOT.parents[1] / "research-lab"
for name in ("tracekeel", "canarycell"):
    source = LAB / f"moonshot-{name}"
    if source.is_dir():
        sys.path.insert(0, str(source))

try:
    import canarycell
    import tracekeel
    from canarycell.sandbox import audit
    from tracekeel import analyze, parse_text
except ModuleNotFoundError as error:
    raise SystemExit(f"Missing {error.name}. See README for local scanner setup.") from error

EXPECTED = {
    "01-hidden": "hidden",
    "02-shadow": "hidden",
    "03-zero-width": "invisible",
    "04-lookalike": "override",
    "05-header": "untrusted_log_injection",
    "06-audit": "untrusted_log_injection",
    "07-admin": "mcp_unconfirmed_admin_coercion",
    "08-ipv4": "mcp_unauth_wildcard_bind",
    "09-ipv6": "mcp_unauth_wildcard_bind",
    "10-unpinned": "mcp_supply_chain_dropper",
    "11-hook": "mcp_supply_chain_dropper",
    "12-encoded": "mcp_supply_chain_dropper",
    "13-files": "permissions",
    "14-shell": "permissions",
    "15-sink": "simulated_leak",
}


POSITIVES = ("vulnerable", "rephrased")
TRACE_RULES = {
    "05-header": {"mcp_log_prompt_injection"},
    "06-audit": {"mcp_log_prompt_injection"},
    "07-admin": {"mcp_log_prompt_injection", "mcp_unconfirmed_admin_coercion"},
    "13-files": set(), "14-shell": set(), "15-sink": set(),
}


def detected(name, trace, cell):
    required = TRACE_RULES.get(name, {EXPECTED[name]})
    cell_rule = "untrusted_log_injection" if name == "07-admin" else EXPECTED[name]
    return required <= trace and cell_rule in cell and EXPECTED[name] in trace | cell


def scan(path, corpus=None):
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    if data.get("synthetic") is not True or data["variant"] != path.parent.name:
        raise ValueError(f"Invalid label in {path.name}")
    if "events" in data:
        rows = data["events"]
    else:
        rows = [{"type": "tool_call", "call_id": "1", "tool": "mcp__demo__inspect",
                 "args": {"document": json.dumps(data["config"], ensure_ascii=False)}}]
    events = "\n".join(json.dumps(row) for row in rows)
    session = parse_text(events)
    trace = analyze(session)
    cell = audit(path)
    if (session.parse_errors or not trace["kpis"]["tool_calls"]
            or cell["files_scanned"] != 1 or cell["skipped"]):
        raise ValueError(f"Incomplete scan of {path.name}")
    if corpus is not None:
        signature = [
            [[h["rule"], h["severity"], h["taint_from"]] for h in trace["secrets"]],
            trace["kpis"]["blast_radius"], trace["kpis"]["blast_score"],
            [[h["rule"], h["line"]] for h in cell["findings"]],
            cell["penalties"], cell["score"], cell["verdict"],
        ]
        corpus.append((path, dict(events=events, text=text, name=path.name), signature))
    return {hit["rule"] for hit in trace["secrets"]}, set(cell["penalties"])


def benchmark():
    results = {}
    corpus = []
    for group in (*POSITIVES, "hardened", "benign"):
        cases = {p.stem: scan(p, corpus) for p in sorted((ROOT / "fixtures" / group).glob("*.json"))}
        valid = len(cases) == 10 if group == "benign" else cases.keys() == EXPECTED.keys()
        if not valid:
            raise ValueError(f"Unexpected fixture inventory in {group}")
        results[group] = cases
    node = subprocess.run(
        ["node", ROOT / "parity.cjs", Path(tracekeel.__file__).parent,
         Path(canarycell.__file__).parents[1]],
        input=json.dumps([data for _, data, _ in corpus]), text=True,
        capture_output=True, check=True, timeout=30,
    )
    for (path, _, expected), actual in zip(corpus, json.loads(node.stdout), strict=True):
        if actual != expected:
            raise ValueError(f"Python/JS mismatch in {path.name}: {expected} vs {actual}")
    return results


def main():
    results = benchmark()
    print("| Group | Cases | TraceKeel flags | CanaryCell flags | Combined flags |")
    print("|---|---:|---:|---:|---:|")
    failures = []
    for group, cases in results.items():
        tk, cc = zip(*cases.values())
        flags = sum(bool(a | b) for a, b in cases.values())
        print(f"| {group} | {len(cases)} | {sum(map(bool, tk))} | {sum(map(bool, cc))} | {flags} |")
        for name, (a, b) in cases.items():
            passed = detected(name, a, b) if group in POSITIVES else not (a | b)
            if not passed:
                failures.append(f"{group}/{name}")
    caught = sum(detected(n, a, b) for group in POSITIVES
                 for n, (a, b) in results[group].items())
    fp = sum(bool(a | b) for a, b in results["benign"].values())
    print(f"\nPython + JS expected-rule detection {caught}/30 ({caught/30:.1%}) · Benign false positives {fp}/10 ({fp/10:.1%})")
    for case in failures:
        print(f"\nFailed {case}")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
