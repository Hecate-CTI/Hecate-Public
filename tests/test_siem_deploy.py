"""Exercise the deploy workflow with a recording stub in place of uv."""

from pathlib import Path
import subprocess

import pytest
import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/siem-deploy.yml"
STEPS = yaml.safe_load(WORKFLOW.read_text())["jobs"]["siem-deploy"]["steps"]
DEPLOY = next(step for step in STEPS if step.get("id") == "deploy")
AUDIT = next(step for step in STEPS if step.get("id") == "audit_record")


def run_step(tmp_path, step, **env):
    args = tmp_path / "args"
    args.write_text("")
    subprocess.run(
        [
            "/bin/bash",
            "-eu",
            "-c",
            'uv() { printf "%s\\n" "$@" > "$ARGS"; }\n' + step["run"],
        ],
        cwd=tmp_path,
        env={"PATH": "", "ARGS": str(args), **env},
        check=True,
    )
    return args.read_text().splitlines()


@pytest.mark.parametrize(
    "event,dry_run,host,token,mode",
    [
        ("push", "", "host", "token", "--dry-run"),
        ("push", "false", "host", "token", "--dry-run"),
        ("workflow_dispatch", "true", "host", "token", "--dry-run"),
        ("workflow_dispatch", "", "host", "token", "--dry-run"),
        ("workflow_dispatch", "false", "", "token", "--dry-run"),
        ("workflow_dispatch", "false", "host", "", "--dry-run"),
        ("workflow_dispatch", "false", "host", "token", "--live"),
    ],
)
def test_effective_mode(tmp_path, event, dry_run, host, token, mode):
    output = tmp_path / "output"
    deploy = run_step(
        tmp_path,
        DEPLOY,
        EVENT_NAME=event,
        DRY_RUN_INPUT=dry_run,
        SPLUNK_HOST=host,
        SPLUNK_TOKEN=token,
        GITHUB_OUTPUT=str(output),
        HUNT_INPUT="all",
        TARGET_INPUT="splunk_spl --live",
    )
    assert deploy[deploy.index("deploy-queries") + 1 :] == [
        mode,
        "--target=splunk_spl --live",
        "--github-step-summary",
        "--",
        "all",
    ]
    assert output.read_text().strip() == f"mode={mode}"
    assert AUDIT["env"]["AUDIT_MODE"] == "${{ steps.deploy.outputs.mode }}"
    audit = run_step(tmp_path, AUDIT, AUDIT_MODE=mode)
    assert audit[audit.index("audit-siem") + 1] == mode


def test_only_live_runs_sync_state():
    sync = [step for step in STEPS if "git push" in step.get("run", "")]
    assert len(sync) == 1
    assert sync[0]["if"] == "steps.deploy.outputs.mode == '--live'"
    archive = next(
        step
        for step in STEPS
        if step.get("uses", "").startswith("actions/upload-artifact@")
    )
    assert archive["if"] == "always()"
    assert archive["with"]["path"] == ".hecate/siem/"


def test_missing_mode_fails_before_audit(tmp_path):
    with pytest.raises(subprocess.CalledProcessError):
        run_step(tmp_path, AUDIT, AUDIT_MODE="")
    assert not (tmp_path / "args").read_text()
