"""Release regressions use copies. No production approvals or network access."""

import json
from pathlib import Path
import shutil

from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from hecate_runner.deploy_safety import live_deploy_blockers
from hecate_runner.source_review import approve_source_review, inspect_source_review
import pytest
import yaml

from scripts.customer_pack import (
    HUNTS,
    ROOT,
    build,
    check_links,
    check_public_text,
    verify,
)


REF_ROOT = ROOT / "reference-manual"


def test_catalog_privacy() -> None:
    profile = ROOT / "knowledge/environment.md"
    assert "unverified-template" in profile.read_text()
    check_public_text(profile, profile.read_text())
    for record in (REF_ROOT / "hunts").rglob("H-*.md"):
        check_public_text(record, record.read_text().replace("[.]", "."))


@pytest.mark.parametrize(
    "marker",
    [
        "slack:U12345678",
        "### Automated Hunt Execution",
        "host=192.168.9.100",
        "host=192[.]168[.]9[.]100",
        "bas_run_id: example",
        "event evt-012345ab",
        "token=examplecredential",
    ],
)
def test_private_data_rejected(marker: str) -> None:
    with pytest.raises(ValueError, match="operational"):
        check_public_text(Path("hunt.md"), marker)


def test_links_must_resolve_in_pack(tmp_path: Path) -> None:
    for link in ["missing.yml", "../../outside.md"]:
        with pytest.raises(ValueError, match="link"):
            check_links(tmp_path, tmp_path / "README.md", f"[test]({link})")


def test_preview_translation_and_controls(tmp_path: Path) -> None:
    out = tmp_path / "preview"
    build(out, preview=True)
    for h in HUNTS:
        rel = Path(f"hunts/2026/Q4/{h}.md")
        assert (out / rel).read_bytes() == (REF_ROOT / rel).read_bytes()
    with pytest.raises(ValueError):
        verify(out)
    next((out / "queries/H-0030").glob("*.eql")).write_text("edited")
    with pytest.raises(ValueError, match="inventory"):
        verify(out, preview=True)


def test_reviewed_fixture_survives_export_and_stale_content_fails(
    tmp_path: Path,
) -> None:
    source = tmp_path / "fixtures"
    for folder in ("hunts", "queries"):
        shutil.copytree(
            REF_ROOT / folder,
            source / folder,
            ignore=shutil.ignore_patterns(".hunt_id*", "*.lock"),
        )
    shutil.copytree(
        ROOT / "tests/replay_cases",
        source / "tests/replay_cases",
        ignore=shutil.ignore_patterns(".hunt_id*", "*.lock"),
    )
    shutil.copyfile(ROOT / "customer-pack.md", source / "customer-pack.md")
    for h in HUNTS:
        path = source / f"hunts/2026/Q4/{h}.md"
        _, header, body = path.read_text().split("---", 2)
        fm = yaml.safe_load(header)
        fm.update(
            review_decision="pending",
            source_claims_reviewed=False,
            publish_check="pass",
            publish_findings=[],
            readiness="lab_validated",
        )
        path.write_text("---\n" + yaml.safe_dump(fm) + "---" + body)
        assert live_deploy_blockers(source, h)
        if h == HUNTS[0]:
            with pytest.raises(ValueError, match="blocked"):
                build(tmp_path / "refused", source=source)
            assert not (tmp_path / "refused").exists()
        fm.update(review_decision="approved", tags=["experimental"])
        path.write_text("---\n" + yaml.safe_dump(fm) + "---" + body)
        approve_source_review(
            source, h, digest=inspect_source_review(source, h), reviewer="test"
        )
    out = tmp_path / "fixture-pack"
    build(out, source=source)
    for h in HUNTS:
        assert not live_deploy_blockers(out, h)
        assert inspect_source_review(source, h) == inspect_source_review(out, h)
    path = out / "hunts/2026/Q4/H-0030.md"
    path.write_text(path.read_text() + "\nChanged claim.\n")
    with pytest.raises(ValueError, match="stale"):
        verify(out)


@pytest.mark.parametrize("hunt", ["H-0030", "H-0041"])
def test_egress_requires_an_address_on_every_process_branch(hunt: str) -> None:
    path = next((REF_ROOT / "queries" / hunt).glob("network_connection__*.yml"))
    evaluator = SigmaEvaluator(path.read_text())
    cases = json.loads((ROOT / f"tests/replay_cases/{hunt}.json").read_text())
    assert not evaluator.errors
    for observed in cases["rules"][path.name]["positive"]:
        assert evaluator.matches(observed)
        no_ip = {k: v for k, v in observed.items() if k != "DestinationIp"}
        assert not evaluator.matches(no_ip)
        for invalid in (
            None,
            "",
            "unknown",
            "198.51.100.999",
            "2001:db8:::1",
            "192.0.2.1:443",
            {"invalid": True},
            {"previous": "203.0.113.4"},
        ):
            assert not evaluator.matches({**no_ip, "DestinationIp": invalid})


def test_reference_fields_are_target_specific_and_bounded():
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler
    from scripts.customer_pack import reference_translations

    compiler = SigmaTranspiler()
    fields = {"cs-cookie": "theme=dark", "cs-method": "GET"}
    rule = {
        "title": "Web request",
        "logsource": {"category": "webserver"},
        "detection": {"s": fields, "condition": "s"},
    }
    raw = yaml.safe_dump(rule)
    assert not compiler.transpile(raw)["elastic_eql"].success
    result = reference_translations(compiler, raw, [fields])
    assert result["splunk_spl"].success
    assert "http.request.headers.cookie" in result["elastic_eql"].query
    assert not result["rapid7_leql"].success
    assert not result["crowdstrike_cql"].success
    partial = reference_translations(compiler, raw, [{"cs-method": "GET"}])
    assert not partial["elastic_eql"].success
    assert not partial["splunk_spl"].success
    fields["unknown_attribute"] = "x"
    result = reference_translations(compiler, yaml.safe_dump(rule), [fields])
    assert not result["splunk_spl"].success
    assert not result["elastic_eql"].success


def test_changed_spl_fails_translation_check_independently_of_inventory(tmp_path):
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler
    from scripts.customer_pack import check_rules

    pack = tmp_path / "preview"
    build(pack, preview=True)
    hunt = HUNTS[0]
    path = next((pack / "queries" / hunt).glob("*.spl"))
    path.write_text(path.read_text() + "\n| head 1\n")
    with pytest.raises(ValueError, match="differs from current translation"):
        check_rules(pack, hunt, SigmaTranspiler())
