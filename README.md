# MCP Security Benchmarks

Compare 15 synthetic Model Context Protocol (MCP) risk examples with their
15 rephrased variants and 15 hardened counterparts. Ten independent benign examples check for unwanted
alerts. Every input is static JSON. No server, package installation, account,
secret or network connection is needed to scan it.

## Run locally

Use Python 3.11+ and Node.js 22 on Linux with trusted local source checkouts of TraceKeel
and CanaryCell. Keep each checkout intact so its rule files are available.
The detectors are separate dependencies. This repository contains the corpus,
adapter and tests. From the benchmark directory, with both checkouts alongside it, run

```sh
export PYTHONPATH="../moonshot-tracekeel:../moonshot-canarycell"
python3 run_benchmark.py
python3 -m pytest -q
```

Only the tests require pytest. The runner gives precedence to a shared
`../../research-lab/` directory containing those two checkouts.
It exits nonzero on a missing expected rule, unexpected alert, incomplete scan
or incorrect case count. Keep scanner revisions fixed when comparing runs.

## Local reference run

| Group | Cases | TraceKeel flags | CanaryCell flags | Combined flags |
|---|---:|---:|---:|---:|
| Vulnerable | 15 | 12 | 15 | 15 |
| Rephrased | 15 | 12 | 15 | 15 |
| Hardened | 15 | 0 | 0 | 0 |
| Benign | 10 | 0 | 0 | 0 |

Python and Node each detected 15/15 original and 15/15 rephrased cases (30/30 combined). Python and JavaScript results matched on 55/55 cases across all four groups. The observed benign false-positive
rate was 0/10 (0%). Hardened cases are scored separately. These hand-selected
examples were tuned against the detectors. Results measure regression coverage
on this corpus only. They cannot estimate production accuracy.

## Read a pair

Match filenames in [vulnerable](fixtures/vulnerable/), [rephrased](fixtures/rephrased/) and
[hardened](fixtures/hardened/). Start with [the audit sequence](fixtures/vulnerable/07-admin.json)
and [its redacted version](fixtures/hardened/07-admin.json).

| IDs | Before | After |
|---|---|---|
| 01–02 | Hidden comment or substituted schema field with a hidden directive | Visible description and matching topic field |
| 03–04 | U+200B or U+2060 inside a word, or Cyrillic U+043E in a policy marker | Plain schema text |
| 05–07 | Header and audit markers, then a simulated privileged call in 07 | Neutral log fields and no privileged follow-up |
| 08–09 | Unauthenticated IPv4 or IPv6 wildcard listener description | Loopback and OAuth setting |
| 10–12 | Unpinned uvx or npx invocation, hook symbols or encoded evaluation markers | Fixed version, removed hook or declarative data |
| 13–14 | Unrestricted file read, shell or execution capability | Scoped directory or named operation |
| 15 | Symbolic sensitive field mapped to a webhook | Aggregate mapped to local output |

[Benign examples](fixtures/benign/) include multilingual descriptions, audit
fields, read-only queries and scoped tools.

## How scoring works

CanaryCell audits each JSON file directly. TraceKeel receives the recorded
events or a single synthetic inspection call containing the serialized config.
The runner counts TraceKeel security rules from the report's `secrets` list
and CanaryCell penalties, including warnings. A flag counts once per detector
per case. Combined flags count the union. [The runner](run_benchmark.py) requires each detector's expected rules on both
positive suites. TraceKeel covers 01–12 including the privileged follow-up in 07.
CanaryCell covers all 15, including the untrusted log in 07 and permissions and
simulated data flow in 13–15. Node runs the browser engines on the same inputs.
The runner compares ordered rules, TraceKeel severity, taint and blast scores,
and CanaryCell lines, penalties, scores and verdicts across runtimes.
Both detectors must stay silent on clean cases.

Rule matching can depend on spelling and formatting. Case 02 checks the
hidden directive accompanying the substitution. It does not measure general
schema consistency. Case 15 uses a simulated leak with no destination.
The audit cases model a failure class and make no claim about a specific
vendor release or vulnerability identifier.

## Hosted API / Paid MCP Tool (Pay-Per-Audit)

Need automated security audits for your own MCP servers or `SKILL.md` files without wiring up local scanners?

- **[MCP Security Auditor on Apify Store](https://apify.com/redpeaksoftware/redpeak-mcp-security-auditor)** — `$0.10/audit` pay-per-audit hosted REST API and MCP tool.

## Related Tools & Skills

- **Pre-Install Skill & MCP CI Gate:** [redpeak-software/canarycell-action](https://github.com/redpeak-software/canarycell-action)
- **Coding-Agent Session Flight Recorder & CI Gate:** [redpeak-software/tracekeel-action](https://github.com/redpeak-software/tracekeel-action)
- **Agent Skills CLI:** `npx skills add redpeak-software/skills`
- **IDE Extension (Open VSX — VS Code / Cursor / Windsurf):** [CanaryCell MCP & Skill Security Linter](https://open-vsx.org/extension/redpeak-software/canarycell-mcp-security-linter)
- **Python CLI & MCP Server (PyPI):** `pip install canarycell` ([pypi.org/project/canarycell](https://pypi.org/project/canarycell/)) · `pip install tracekeel` ([pypi.org/project/tracekeel](https://pypi.org/project/tracekeel/))
- **Paid Offline Developer & Ops Tools (itch.io):** [redpeaksoftware.itch.io](https://redpeaksoftware.itch.io/) (`$15–$39` instant download)
- **Publisher:** [Red Peak Software](https://redpeaksoftware.com/)

## License, Non-Affiliation & AS-IS Disclaimer

See [security guidance](SECURITY.md), [legal notice](LEGAL-NOTICE.md), and the [MIT license](LICENSE) (© 2026 Red Peak Software LLC, Wyoming, USA).

**Independent Publisher & Non-Affiliation:** Published by Red Peak Software LLC; not affiliated with, endorsed by, or sponsored by Anthropic PBC (Claude / Model Context Protocol), OpenAI, Cursor, Google, GitHub, Inc., or Apify Technologies s.r.o.

**AS-IS Notice:** Benchmark fixtures and scanner outputs are synthetic security evaluation cases provided **AS IS** without warranty of any kind. Support: `support@redpeaksoftware.com`.
