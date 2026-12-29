"""Offline regression checks for the library hunts H-0097 through H-0112."""

import hashlib
import json
from pathlib import Path

from hecate_agent.core.sigma_evaluator import SigmaEvaluator
import pytest
import yaml

from scripts.customer_pack import ROOT, check_public_text

REF_ROOT = ROOT / "reference-manual"
LIBRARY_SIGMA_HUNTS = [f"H-{n:04d}" for n in range(97, 113) if n != 107]
EQL_SEQUENCE_HUNTS = ["H-0107"]


@pytest.mark.parametrize("hunt_id", LIBRARY_SIGMA_HUNTS)
def test_library_sigma_replay_cases(hunt_id: str) -> None:
    case_path = ROOT / "tests/replay_cases" / f"{hunt_id}.json"
    rule_path = REF_ROOT / "queries" / hunt_id / "rule.yml"
    raw_cases = case_path.read_text()
    check_public_text(case_path, raw_cases)

    cases = json.loads(raw_cases)
    assert cases["schema"] == 1
    assert cases["hunt_id"] == hunt_id
    assert list(cases["rules"]) == ["rule.yml"]

    raw_rule = rule_path.read_text()
    rule = yaml.safe_load(raw_rule)
    examples = cases["rules"]["rule.yml"]
    assert examples["rule_sha256"] == hashlib.sha256(raw_rule.encode()).hexdigest()
    assert examples["positive"] and examples["benign"]

    score = SigmaEvaluator.evaluate_rule(
        raw_rule, examples["positive"], examples["benign"]
    )
    assert score.is_perfect and not score.errors

    evaluator = SigmaEvaluator(raw_rule)
    for event in examples.get("context_only", []):
        assert rule["level"] == "low"
        assert evaluator.matches(event)


@pytest.mark.parametrize("hunt_id", EQL_SEQUENCE_HUNTS)
def test_library_eql_sequence_replay_cases(hunt_id: str) -> None:
    case_path = ROOT / "tests/replay_cases" / f"{hunt_id}.json"
    eql_path = REF_ROOT / "queries" / hunt_id / "rule.eql"
    raw_cases = case_path.read_text()
    check_public_text(case_path, raw_cases)

    cases = json.loads(raw_cases)
    assert cases["schema"] == 1
    assert cases["hunt_id"] == hunt_id
    assert list(cases["rules"]) == ["rule.eql"]

    examples = cases["rules"]["rule.eql"]
    assert (
        examples["rule_sha256"]
        == hashlib.sha256(eql_path.read_bytes()).hexdigest()
    )
    assert examples["evaluation"] == "eql_sequence"
    assert examples["positive_sequences"] and examples["benign"]
    assert all(len(seq) >= 2 for seq in examples["positive_sequences"])
