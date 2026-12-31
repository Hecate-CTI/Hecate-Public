"""Build and verify the five-hunt customer pack without transforming reviewed bytes."""

from __future__ import annotations

import argparse
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import re
import tempfile

import yaml
from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from hecate_agent.core.sigma_transpiler import SigmaTranspiler, TranspiledQuery
from hecate_runner.deploy_safety import live_deploy_blockers, release_query_blockers
from hecate_runner.lifecycle import parse_hunt_frontmatter
from hecate_runner.source_review import source_review_blocker
from hecate_runner.workspace_paths import read_artifact

ROOT = Path(__file__).resolve().parents[1]
HUNTS = ("H-0030", "H-0033", "H-0038", "H-0041", "H-0042")
PRIVATE = re.compile(
    r"slack:U[A-Z0-9]{6,}|<@U[A-Z0-9]{6,}>|/home/[^/ ]+/|"
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|(?:10\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01]))\.\d{1,3}\.\d{1,3})\b(?!/)|"
    r"^### Automated Hunt Execution|^(?:bas_run_id|bas_search_job_id|analyst_disposition_by):|"
    r"\bevt-[0-9a-f]{6,}\b|^[- ]*\*\*Hosts:\*\*|^.*\b(?:api_key|password|token)=[^ <\n]{8,}",
    re.M | re.I,
)
LINK = re.compile(r"\]\(([^)\s]+)\)")


def require(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


def check_public_text(path: Path, text: str) -> None:
    if path.parent.name == "replay_cases" and path.suffix == ".json":
        # Only the fabricated address in a negative control may use private space.
        doc = json.loads(text)
        for row in doc["rules"].values():
            for event in row["benign"]:
                if (
                    "DestinationIp" in event
                    and ip_address(event["DestinationIp"]).is_private
                ):
                    del event["DestinationIp"]
        text = json.dumps(doc, indent=2)
    require(
        not PRIVATE.search(text.replace("[.]", ".")),
        f"{path.name} contains operational details",
    )


def check_links(root: Path, path: Path, text: str) -> None:
    for target in LINK.findall(text):
        if target.startswith(("https://", "#")):
            continue
        resolved = (path.parent / target.split("#")[0]).resolve()
        require(
            resolved.is_relative_to(root) and resolved.is_file(),
            f"{path.name} has a broken or escaping link to {target}",
        )


# The reference lab ingests flat JSON into Splunk and uses a custom
# Elastic header mapping. These are pack assumptions, never tenant defaults.
_SPLUNK_LAB_FIELDS = frozenset(
    {
        "cs-method",
        "cs-cookie",
        "cs-uri-stem",
        "cs-uri-query",
        "CommandLine",
        "Image",
        "TargetFilename",
        "QueryName",
        "DestinationIp",
        "DestinationPort",
    }
)


def reference_translations(
    compiler: SigmaTranspiler, raw: str, positive: list[dict]
) -> dict[str, TranspiledQuery]:
    """Constrain the lab declarations to fields exercised by positive controls."""
    observed = {name for event in positive for name in event}
    declarations = {
        compiler.TARGET_SPLUNK: _SPLUNK_LAB_FIELDS & observed,
        compiler.TARGET_ELASTIC: {"http.request.headers.cookie"}
        if "cs-cookie" in observed
        else set(),
    }
    results = {}
    for target in compiler.SUPPORTED_TARGETS:
        results.update(
            compiler.transpile(
                raw, targets=[target], native_fields=declarations.get(target, ())
            )
        )
    return results


def check_rules(root: Path, hunt_id: str, compiler: SigmaTranspiler) -> None:
    directory = root / "queries" / hunt_id
    rules = sorted(directory.glob("*.yml"))
    cases = json.loads(read_artifact(root / "replay_cases" / f"{hunt_id}.json", root))
    require(
        cases["hunt_id"] == hunt_id and cases["schema"] == 1, "Wrong fixture identity"
    )
    require(
        rules and set(cases["rules"]) == {p.name for p in rules},
        f"{hunt_id} missing cases",
    )
    expected = set(rules)
    for path in rules:
        raw = read_artifact(path, root)
        rule = yaml.safe_load(raw)
        require(rule.get("hunt_id") == hunt_id, f"{path.name} wrong owner")
        examples = cases["rules"][path.name]
        require(
            examples["rule_sha256"] == hashlib.sha256(raw.encode()).hexdigest(),
            f"{path.name} stale replay cases",
        )
        require(
            examples["positive"] and examples["benign"], f"{path.name} empty controls"
        )
        score = SigmaEvaluator.evaluate_rule(
            raw, examples["positive"], examples["benign"]
        )
        require(score.is_perfect and not score.errors, f"{path.name} regression failed")
        # Known ambiguous events must stay visible for investigation without paging.
        for event in examples.get("context_only", []):
            require(
                rule["level"] == "low" and SigmaEvaluator(raw).matches(event),
                f"{path.name} changed investigation scope",
            )
        for result in reference_translations(
            compiler, raw, examples["positive"]
        ).values():
            native = path.with_suffix(result.file_extension)
            if not result.success:
                require(
                    native.suffix not in {".spl", ".eql"},
                    f"{native.name} conversion failed",
                )
                continue
            expected.add(native)
            require(
                read_artifact(native, root).strip() == result.query.strip(),
                f"{native.name} differs from current translation",
            )
    require(
        set(directory.iterdir()) == expected, f"{hunt_id} unexpected query artifacts"
    )


def verify(root: Path, *, preview: bool = False) -> None:
    root = root.resolve()
    allowed = {root / "README.md"}
    compiler = SigmaTranspiler()
    for hunt_id in HUNTS:
        path = root / "hunts/2026/Q4" / f"{hunt_id}.md"
        text = read_artifact(path, root)
        fm, _, _ = parse_hunt_frontmatter(text)
        require(
            fm.get("hunt_id") == hunt_id and fm.get("status") == "active",
            f"{hunt_id} absent, misidentified or inactive",
        )
        require(
            fm.get("release_tier") == "experimental-baseline-required",
            f"{hunt_id} missing release tier",
        )
        require(
            fm.get("query_sha256"),
            f"{hunt_id} missing inventory",
        )
        require(
            not release_query_blockers(root, hunt_id, fm),
            f"{hunt_id} inventory mismatch",
        )
        if fm.get("source_claims_reviewed") is True:
            require(
                fm.get("source_claims_reviewed_by")
                and fm.get("source_claims_reviewed_at"),
                f"{hunt_id} missing reviewer record",
            )
            require(
                not source_review_blocker(text, fm), f"{hunt_id} stale source review"
            )
        if not preview:
            blockers = live_deploy_blockers(root, hunt_id)
            require(not blockers, f"{hunt_id} blocked: {', '.join(blockers)}")
            require(
                fm.get("readiness") in {"lab_probed", "lab_validated", "validated"}
                and "requires-human-review" not in fm.get("tags", [])
                and not fm.get("publish_findings"),
                f"{hunt_id} validation incomplete",
            )
        else:
            require(
                "source_claims_reviewed" in fm
                and fm.get("review_decision") in {"approved", "pending"},
                f"{hunt_id} missing or rejected review",
            )
        allowed.add(path)
        allowed.add(root / "replay_cases" / f"{hunt_id}.json")
        allowed.update((root / "queries" / hunt_id).iterdir())
        check_rules(root, hunt_id, compiler)
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Symlink in release")
        if path.is_dir():
            continue
        require(path in allowed, f"Unexpected file {path.name}")
        text = read_artifact(path, root)
        check_public_text(path, text)
        if path.suffix == ".md":
            check_links(root, path, text)
    require((root / "README.md").is_file(), "Missing pack instructions")
    require(
        preview or "REVIEW ONLY" not in (root / "README.md").read_text(),
        "Preview cannot be released",
    )


def build(destination: Path, *, preview: bool = False, source: Path = ROOT) -> None:
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose a new directory to preserve previous evidence")
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        root = Path(staging) / "pack"
        root.mkdir()
        instructions = read_artifact(source / "customer-pack.md", source)
        instructions = instructions.replace("(reference-manual/hunts/", "(hunts/")
        if preview:
            instructions = (
                "> **REVIEW ONLY** — Pending approval. Do not deploy.\n\n"
                + instructions
            )
        (root / "README.md").write_text(instructions)
        content_root = (
            source / "reference-manual"
            if (source / "reference-manual" / "hunts").is_dir()
            else source
        )
        for h in HUNTS:
            record = Path("hunts/2026/Q4") / f"{h}.md"
            fixtures = Path("replay_cases") / f"{h}.json"
            files = {
                record: content_root / record,
                fixtures: source / "tests" / fixtures,
            }
            folder = Path("queries") / h
            files.update(
                {
                    folder / p.name: content_root / folder / p.name
                    for p in (content_root / folder).iterdir()
                }
            )
            for out, original in files.items():
                path = root / out
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(read_artifact(original, source))
        verify(root, preview=preview)
        root.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--preview", action="store_true", help="Inspect unreleased content only"
    )
    args = parser.parse_args()
    try:
        (build if args.action == "build" else verify)(
            args.directory, preview=args.preview
        )
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    print("Verified review preview" if args.preview else "Verified release")
