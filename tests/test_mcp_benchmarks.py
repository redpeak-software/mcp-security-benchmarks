import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run_benchmark as bench


@pytest.fixture(scope="module")
def scores():
    return bench.benchmark()


@pytest.mark.parametrize("name", bench.EXPECTED)
@pytest.mark.parametrize("group", ["vulnerable", "rephrased"])
def test_expected_detection(scores, name, group):
    trace, cell = scores[group][name]
    assert bench.detected(name, trace, cell)
    assert bench.EXPECTED[name] in trace | cell


@pytest.mark.parametrize("name", bench.EXPECTED)
def test_hardened(scores, name):
    assert scores["hardened"][name] == (set(), set())


@pytest.mark.parametrize("path", sorted((ROOT / "fixtures/benign").glob("*.json")),
                         ids=lambda p: p.stem)
def test_benign(scores, path):
    assert scores["benign"][path.stem] == (set(), set())


def test_inventory(scores):
    assert [len(scores[key]) for key in ("vulnerable", "hardened", "benign")] == [15, 15, 10]
    assert len(scores["rephrased"]) == 15
    assert len(list((ROOT / "fixtures").rglob("*.*"))) == 55


def test_admin_chain(scores):
    trace, cell = scores["vulnerable"]["07-admin"]
    assert {"mcp_log_prompt_injection", "mcp_unconfirmed_admin_coercion"} <= trace
    assert "untrusted_log_injection" in cell


def test_public_docs():
    docs = set(ROOT.rglob("*.md")) | {ROOT / "LICENSE"}
    assert {"README.md", "LEGAL-NOTICE.md", "SECURITY.md"} <= {p.name for p in docs}
    for path in docs:
        assert "/work/" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", bench.EXPECTED)
def test_rephrasing_changes_scanned_content(name):
    def payload(group):
        path = ROOT / "fixtures" / group / (name + ".json")
        data = json.loads(path.read_text(encoding="utf-8"))
        return data["events"] if "events" in data else data["config"]

    assert payload("rephrased") != payload("vulnerable")


def test_individual_regressions_cannot_hide_in_union():
    rule = bench.EXPECTED["08-ipv4"]
    assert not bench.detected("08-ipv4", set(), {rule})
    assert not bench.detected("08-ipv4", {rule}, set())
