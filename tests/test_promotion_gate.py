"""Approval checks must use repository authority when membership is hidden."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/promotion_gate.py"
SPEC = importlib.util.spec_from_file_location("promotion_gate_test_target", SCRIPT)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class ReviewGateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        event = Path(directory.name) / "event.json"
        self.event = event
        self.pull = {
            "number": 2, "node_id": "PR_2", "state": "open",
            "head": {"sha": "current-head"}, "base": {"sha": "base"},
            "user": {"login": "hecate-publisher[bot]"}, "auto_merge": None,
        }
        event.write_text(json.dumps({"pull_request": self.pull}))
        self.policy = {
            "review": {"minimum_approvals": 1, "allowed_associations": ["OWNER", "MEMBER", "COLLABORATOR"]},
            "publisher_login": "hecate-publisher[bot]",
            "auto_merge": {"enabled": True, "merge_method": "squash"},
        }
        self.reviews = [self.review()]
        self.permission = "admin"
        self.lookup_failure = False
        self.permission_calls = []
        self.environment = patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event)})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        api = patch.object(gate, "github_api", side_effect=self.api)
        api.start()
        self.addCleanup(api.stop)
        merging = patch.object(gate, "set_auto_merge")
        self.auto_merge = merging.start()
        self.addCleanup(merging.stop)
        command = patch.object(
            gate.subprocess, "run",
            side_effect=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(self.policy)),
        )
        command.start()
        self.addCleanup(command.stop)

    @staticmethod
    def review(**updates):
        result = {
            "user": {"login": "BrizoSec"}, "author_association": "CONTRIBUTOR",
            "commit_id": "current-head", "submitted_at": "2026-10-30T16:24:44Z",
            "state": "APPROVED",
        }
        result.update(updates)
        return result

    def api(self, path):
        if path == "pulls/2":
            return self.pull
        if path == "pulls/2/commits?per_page=100":
            return [{"author": {"login": "hecate-publisher[bot]"}}]
        if path == "pulls/2/reviews?per_page=100":
            return self.reviews
        if path.startswith("collaborators/"):
            self.permission_calls.append(path)
            if self.lookup_failure:
                raise SystemExit("repository authority lookup failed")
            return {"permission": self.permission}
        raise AssertionError(path)

    def enforce(self, *, manual_edits=False):
        self.event.write_text(json.dumps({"pull_request": self.pull}))
        gate.enforce_review(json.dumps({"review_required": True}), manual_edits)

    def assert_denied(self):
        with self.assertRaises(SystemExit):
            self.enforce()
        self.auto_merge.assert_not_called()

    def test_private_member_reported_as_contributor_with_admin_access(self):
        self.enforce()
        self.auto_merge.assert_called_once_with("PR_2", enabled=True, merge_method="squash")
        self.assertEqual(self.permission_calls, ["collaborators/brizosec/permission"])

    def test_writer_with_no_visible_association_can_approve(self):
        self.reviews = [self.review(author_association="NONE")]
        self.permission = "write"
        self.enforce()
        self.auto_merge.assert_called_once()

    def test_read_only_contributors_cannot_approve(self):
        for permission in ("read", "none", "triage"):
            with self.subTest(permission=permission):
                self.permission = permission
                self.assert_denied()

    def test_explicit_member_association_remains_supported(self):
        self.reviews = [self.review(author_association="MEMBER")]
        self.enforce()
        self.assertEqual(self.permission_calls, [])

    def test_owner_only_policy_does_not_gain_collaborator_fallback(self):
        self.policy["review"]["allowed_associations"] = ["OWNER"]
        self.assert_denied()
        self.assertEqual(self.permission_calls, [])

    def test_old_commit_approval_is_not_accepted(self):
        self.reviews = [self.review(commit_id="old-head")]
        self.assert_denied()
        self.assertEqual(self.permission_calls, [])

    def test_author_cannot_approve_own_pull_request(self):
        self.pull["user"] = {"login": "BrizoSec"}
        self.assert_denied()
        self.assertEqual(self.permission_calls, [])

    def test_bot_cannot_supply_human_approval(self):
        self.reviews = [self.review(user={"login": "other[bot]"})]
        self.assert_denied()
        self.assertEqual(self.permission_calls, [])

    def test_repeated_approval_is_counted_once(self):
        self.policy["review"]["minimum_approvals"] = 2
        self.reviews.append(self.review(submitted_at="2026-10-30T16:25:00Z"))
        self.assert_denied()
        self.assertEqual(len(self.permission_calls), 1)

    def test_requested_changes_still_block_approval(self):
        self.reviews.append(self.review(state="CHANGES_REQUESTED", submitted_at="2026-10-30T16:25:00Z"))
        self.assert_denied()

    def test_later_approval_resolves_requested_changes(self):
        self.reviews.insert(0, self.review(state="CHANGES_REQUESTED", submitted_at="2026-10-30T16:00:00Z"))
        self.enforce()
        self.auto_merge.assert_called_once()

    def test_comment_does_not_withdraw_approval(self):
        self.reviews.append(self.review(state="COMMENTED", submitted_at="2026-10-30T16:25:00Z"))
        self.enforce()
        self.auto_merge.assert_called_once()

    def test_dismissed_approval_does_not_count(self):
        self.reviews.append(self.review(state="DISMISSED", submitted_at="2026-10-30T16:25:00Z"))
        self.assert_denied()

    def test_failed_authority_lookup_never_enables_merge(self):
        self.lookup_failure = True
        self.assert_denied()

    def test_control_changes_still_require_qualified_approval(self):
        self.enforce(manual_edits=True)
        self.auto_merge.assert_called_once()

    def test_gate_tests_are_control_files(self):
        with patch.object(gate, "git_changed_paths", return_value=["scripts/promotion_gate.py", "tests/test_promotion_gate.py"]):
            result = gate.inspect_bundle("base", "head")
        self.assertTrue(result["control_change"])
        self.assertTrue(result["manual_edits"])

    def test_control_changes_cannot_include_hunt_artifacts(self):
        with patch.object(gate, "git_changed_paths", return_value=["scripts/promotion_gate.py", "hunts/2026/Q4/H-0001.md"]):
            with self.assertRaises(SystemExit):
                gate.inspect_bundle("base", "head")



class ReviewedFileGateTests(unittest.TestCase):
    def test_license_and_readme_changes_require_review(self):
        with patch.object(gate, "git_changed_paths", return_value=["LICENSE", "LICENSES.md", "README.md"]):
            result = gate.inspect_bundle("base", "head")
        self.assertTrue(result["promotion"])
        self.assertTrue(result["control_change"])
        self.assertTrue(result["manual_edits"])
        self.assertEqual(result["hunt_id"], "")

    def test_license_change_cannot_smuggle_a_hunt_or_unrelated_file(self):
        for extra in ["hunts/2026/Q4/H-9999.md", "research/R-9999.md", ".env", "unexpected.py", "catalog/catalog.yaml"]:
            with self.subTest(extra=extra), patch.object(gate, "git_changed_paths", return_value=["LICENSES.md", extra]):
                with self.assertRaises(SystemExit):
                    gate.inspect_bundle("base", "head")

    def test_only_the_exact_known_fixture_can_be_removed_without_a_hunt_bundle(self):
        original = '---\nresearch_id: R-0100\ntopic: Lumma Stealer\nmitre_techniques:\n  - T1059.001\nstatus: completed\ndepth: basic\nlinked_hunts:\n  - H-0010\ngrounding: web_and_local\ncreated_date: 2026-10-25T12:00:00+00:00\n---\n\n# R-0100: Lumma Stealer Analysis\nDetailed analysis of Lumma Stealer loader and C2.\n'
        for contents, expected in [(original, True), (original + "changed", False)]:
            with patch.object(gate, "git_changed_paths", return_value=["research/R-0100.md"]), patch.object(Path, "exists", return_value=False), patch.object(gate.subprocess, "run", return_value=SimpleNamespace(stdout=contents.encode())):
                if expected:
                    self.assertTrue(gate.inspect_bundle("base", "head")["manual_edits"])
                else:
                    with self.assertRaises(SystemExit):
                        gate.inspect_bundle("base", "head")

if __name__ == "__main__":
    unittest.main()


class FixtureCleanupPathTests(unittest.TestCase):
    def test_cleanup_exception_does_not_accept_a_dangling_symlink(self):
        with patch.object(gate, "git_changed_paths", return_value=["research/R-0100.md"]), patch.object(Path, "exists", return_value=False), patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaises(SystemExit):
                gate.inspect_bundle("base", "head")


class MaintenanceBundleGateTests(unittest.TestCase):
    def test_multi_hunt_and_query_only_changes_require_manual_review(self):
        paths = [
            "hunts/2026/Q4/H-0030.md",
            "queries/H-0030/rule.yml",
            "queries/H-0053/rule.eql",
        ]
        with patch.object(gate, "git_changed_paths", return_value=paths), patch.object(Path, "exists", return_value=False):
            result = gate.inspect_bundle("base", "head")
        self.assertTrue(result["promotion"])
        self.assertTrue(result["maintenance"])
        self.assertTrue(result["manual_edits"])
        self.assertFalse(result["control_change"])
        self.assertEqual(result["hunt_id"], "")

    def test_manifest_with_multiple_hunts_is_still_rejected(self):
        paths = [
            "hunts/2026/Q4/H-0030.md",
            "hunts/2026/Q4/H-0033.md",
            "promotion-manifests/H-0030-abcdef123456.json",
        ]
        with patch.object(gate, "git_changed_paths", return_value=paths):
            with self.assertRaises(SystemExit):
                gate.inspect_bundle("base", "head")

    def test_maintenance_pr_cannot_smuggle_outside_allowlist(self):
        paths = [
            "queries/H-0030/rule.eql",
            "scripts/promotion_gate.py",
        ]
        with patch.object(gate, "git_changed_paths", return_value=paths):
            with self.assertRaises(SystemExit):
                gate.inspect_bundle("base", "head")

    def test_maintenance_validate_skips_deleted_files_but_rejects_symlinks(self):
        info = {"maintenance": True, "changed_paths": ["queries/H-0030/deleted.eql"]}
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "exists", return_value=False):
            gate.validate_bundle(info)
        with patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaises(SystemExit):
                gate.validate_bundle(info)


class ReplayBundleGateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(directory.name)
        self.hunt = "hunts/2026/Q4/H-0038.md"
        self.fixture = "tests/replay_cases/H-0038.json"
        self.payload = {"schema": 1, "hunt_id": "H-0038", "rules": {"example.yml": {}}}
        Path(self.hunt).parent.mkdir(parents=True)
        Path(self.hunt).write_text("---\nhunt_id: H-0038\n---\n")
        Path(self.fixture).parent.mkdir(parents=True)
        Path(self.fixture).write_text(json.dumps(self.payload))

    def inspect(self, *paths):
        with patch.object(gate, "git_changed_paths", return_value=list(paths)):
            return gate.inspect_bundle("base", "head")

    def test_matching_replay_is_scanned_and_requires_review(self):
        result = self.inspect(self.hunt, self.fixture)
        self.assertEqual(result["hunt_id"], "H-0038")
        self.assertTrue(result["manual_edits"])
        self.assertIn(self.fixture, result["bundle_paths"])
        gate.validate_bundle(result)
        Path(self.fixture).write_text(json.dumps(dict(self.payload, example="ghp_" + "a" * 32)))
        with self.assertRaises(SystemExit):
            gate.validate_bundle(result)

    def test_valid_manifest_cannot_skip_review_of_replay_edits(self):
        files = {self.hunt: Path(self.hunt).read_text()}
        digest = gate.bundle_digest(files)
        path = f"promotion-manifests/H-0038-{digest[:12]}.json"
        Path(path).parent.mkdir()
        Path(path).write_text(json.dumps({
            "schema_version": 1, "publisher": "hecate-runner", "hunt_id": "H-0038",
            "files": list(files), "sha256": digest,
        }))
        self.assertFalse(self.inspect(self.hunt, path)["manual_edits"])
        self.assertTrue(self.inspect(self.hunt, path, self.fixture)["manual_edits"])

    def test_replays_must_belong_to_one_changed_hunt(self):
        for paths in [
            [self.fixture],
            ["queries/H-0038/new.yml", self.fixture],
            [self.hunt, "tests/replay_cases/H-0041.json"],
            [self.hunt, self.fixture, "queries/H-0041/new.yml"],
            [self.hunt, self.fixture, "hunts/2026/Q4/H-0041.md"],
            [self.hunt, "tests/replay_cases/nested/H-0038.json"],
            [self.hunt, "tests/replay_cases/H-0038.py"],
            [self.hunt, "tests/test_customer_pack.py"],
        ]:
            with self.subTest(paths=paths), self.assertRaises(SystemExit):
                self.inspect(*paths)

    def test_replay_file_must_exist_and_be_regular(self):
        path = Path(self.fixture)
        path.unlink()
        with self.assertRaises(SystemExit):
            self.inspect(self.hunt, self.fixture)
        path.symlink_to(Path(self.hunt).resolve())
        with self.assertRaises(SystemExit):
            self.inspect(self.hunt, self.fixture)

    def test_renaming_a_fixture_cannot_hide_its_removal(self):
        subprocess.run(["git", "init", "-q"], check=True)
        subprocess.run(["git", "add", "."], check=True)
        base = subprocess.check_output(["git", "write-tree"], text=True).strip()
        Path(self.fixture).rename("elsewhere.json")
        subprocess.run(["git", "add", "-A"], check=True)
        head = subprocess.check_output(["git", "write-tree"], text=True).strip()
        # Trees have no merge base. Use commits to exercise the real three-dot diff.
        def commit(tree, *parents):
            return subprocess.check_output([
                "git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                "commit-tree", tree, *parents, "-m", "test",
            ], text=True).strip()
        base = commit(base)
        head = commit(head, "-p", base)
        with self.assertRaises(SystemExit):
            gate.inspect_bundle(base, head)

    def test_invalid_replay_payload_is_rejected(self):
        for text in [
            "{", "[]", "{}", json.dumps(dict(self.payload, hunt_id="H-0041")),
            json.dumps(dict(self.payload, schema=True)), json.dumps(dict(self.payload, rules={})),
        ]:
            Path(self.fixture).write_text(text)
            with self.subTest(text=text), self.assertRaises(SystemExit):
                gate.validate_bundle(self.inspect(self.hunt, self.fixture))
