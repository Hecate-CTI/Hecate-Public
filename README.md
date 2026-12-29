# Hecate-Public

> **Provenance notice:** Autonomous hunt-pack generation from previously unseen
> threat reports (Hecate's product goal) is **still in active development**. No
> autonomously engine-generated hunt packs have been released here yet — top-level
> `hunts/` and `queries/` are intentionally empty.
>
> Existing curated and/or manually corrected reference hunts live under
> [`reference-manual/`](reference-manual/README.md) for supervised workflow testing
> and regression checks only. A catalog entry or merged PR does not prove live
> detection coverage in your environment.

## Start here

- **Curated reference pack (pre-release, not engine-generated):**
  [Hecate Elastic Pilot 1.0](https://github.com/Hecate-CTI/Hecate-Runner/releases/tag/elastic-pilot-v1.0)
  (`Hecate-Elastic-Pilot-1.0.zip` + `.sha256`) packages 19 curated/manually-corrected
  reference hunts for testing supervised read-only Elastic execution.
- **Reference contents under `reference-manual/` (21 hunts, all unvalidated pending tenant telemetry):**
  - **5 older experimental appliance/web hunts:** `H-0030` (GlobalProtect), `H-0033`
    (GPUStack), `H-0038` (macOS ClickFix), `H-0041` (Session Smart Conductor), and
    `H-0042` (Drupal JSON:API) — see [customer-pack.md](customer-pack.md).
  - **16 curated/manually-corrected library hunts:** `H-0097`–`H-0100` (Windows endpoints),
    `H-0101`–`H-0104` (Active Directory), `H-0105`–`H-0108` (Microsoft 365/Entra;
    `H-0107` is EQL sequence-only), and `H-0109`–`H-0112` (credentials/persistence).
    Offline synthetic regression cases live under `tests/replay_cases/`.

## Repository responsibilities

[Core](https://github.com/Hecate-CTI/Hecate-Core) supplies the engine and
`hecate-agent`; [Runner](https://github.com/Hecate-CTI/Hecate-Runner) supplies
orchestration, integrations, approvals and `hecate-runner`. Public supplies content.
Use a private workspace seeded with reviewed catalog content for enterprise use.

| Directory | Contents |
| --- | --- |
| `hunts/` | Engine-generated LOCK-format records (intentionally empty until released) |
| `queries/` | Engine-generated Sigma YAML and native query artifacts (intentionally empty) |
| `reference-manual/` | 21 manually curated/corrected reference hunts and queries (not engine output) |
| `research/` | Research dossiers (`R-XXXX.md`) |
| `knowledge/` | Starter environment profile and hunting guidance |
| `scripts/`, `.github/workflows/` | Review, promotion and deployment checks |

`.cql` is CrowdStrike LogScale; `.leql` is Rapid7 LEQL.

## Install and browse

Use Python 3.11.5+, Git, uv and Bash on Linux/macOS or WSL:

```bash
mkdir hecate-dev
cd hecate-dev
git clone https://github.com/Hecate-CTI/Hecate-Core.git
git clone https://github.com/Hecate-CTI/Hecate-Runner.git
git clone https://github.com/Hecate-CTI/Hecate-Public.git
uv venv .venv
source .venv/bin/activate
uv pip install -e './Hecate-Core[all,dev]' -e './Hecate-Runner[dev]'
export HECATE_WORKSPACE="$PWD/Hecate-Public"
export HECATE_BIN="$PWD/.venv/bin/hecate-agent"
cd Hecate-Public
hecate-runner demo
hecate-agent hunt list
```

The demo uses a temporary workspace, needs no keys and adds no hunt to Public.
For persistent shell setup, see [Runner onboarding](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md).
The organization `.github` repository is optional to clone.

## Select knowledge, credentials and output locations

Export `HECATE_WORKSPACE` before either CLI. Both use that workspace's `.env`;
existing environment values win and a cwd `.env` can override workspace values.
Installation creates no `.env` symlink or working API keys. Copy `.env.example`
only when `.env` does not already exist, and configure only enabled features.
Isolated systemd services ignore this file and read `/etc/hecate/*.env`; after
rotating `TAVILY_API_KEY`, run Runner's `scripts/sync-tavily-to-services.sh`.

Complete `knowledge/environment.md` with verified sources, fields, coverage and
retention. The public profile is an **unverified template**. Adapt
`knowledge/hunting-knowledge.md` to local guidance; `HECATE_HUNTING_KNOWLEDGE=false`
disables that optional guidance without removing evidence or execution gates.

Keep credentials, `.hecate/`, logs, private evidence and findings out of public
commits. Point `HECATE_WORKSPACE` to your private workspace for live use; applications
do not automatically merge it with Public.

## Run reference hunts without generating new H files

Point `HECATE_WORKSPACE` at `reference-manual/` (or a private copy of it) and use a reference hunt ID:

```bash
HECATE_WORKSPACE="$PWD/reference-manual" hecate-agent context --hunt H-0097 --format json
HECATE_WORKSPACE="$PWD/reference-manual" hecate-agent hunt update H-0097 --status active
HECATE_WORKSPACE="$PWD/reference-manual" hecate-runner sweep stage --hunt-id H-0097 --days 1
HECATE_WORKSPACE="$PWD/reference-manual" hecate-runner sweep pending
HECATE_WORKSPACE="$PWD/reference-manual" hecate-runner sweep approve "<SWEEP-ID>"
```

Keep `HECATE_RUNNER_QUERY_PROVIDER=mock` for practice and
`HECATE_AUTO_HUNT_APPROVAL_REQUIRED=true` while verifying mappings. Continuous
scheduling uses `HECATE_AUTO_HUNT_EXECUTION_ENABLED` and `hecate-runner sweep daemon`.
CTI intake and new-hunt generation are separate; optional analysis, pivots and
tuning may use models.

## Publication and validation boundaries

Generated hunts start in planning. Publication, deployment, execution and BAS have
separate opt-ins. Exact public snapshots require privacy/redistribution review.
Synthetic replay, local BAS matches, smoke checks, native search matches and
correlated fired alerts remain distinct evidence. See [BAS boundaries](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/BAS_AUTOMATION.md)
and [release controls](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/COMMUNITY_RELEASES.md).

## Native query caveats before production deployment

All rules in `queries/` remain `status: experimental` until baselined and validated on
production telemetry. Before enabling a native query in a customer SIEM:

- **Splunk (`.spl`):** Generated queries omit `index=` and `sourcetype=` scoping and use
  raw Sysmon/W3C field names (e.g. `Image`, `CommandLine`, `DestinationIp`, `Hashes`,
  `cs-uri-stem`) rather than CIM data-model fields. Add your environment's index/sourcetype
  or map fields to CIM before scheduling alerts.
- **Elastic (`.eql`):** Non-Windows and OS-neutral `process_creation`/`image_load` hash rules
  map to ECS `process.hash.*`/`file.hash.*`; `webserver` HTTP cookie rules reference
  `http.request.headers.cookie`, which may require custom ingestion mapping.
- **Microsoft Sentinel / MDE (`.kql`):** HTTP/proxy/webserver and `Initiated`-directional
  network rules are omitted where KQL table mappings are unavailable; DNS rules target
  `_Im_Dns` (ASIM).
- **CrowdStrike CQL (`.cql`), SentinelOne S1QL (`.s1ql`), Rapid7 LEQL (`.leql`):** Rules
  using unsupported predicates (e.g. non-Windows `Initiated`, combined `Hashes` on CQL/S1QL)
  are intentionally omitted rather than emitting broken queries.
- **Holdout tags:** `x_hecate_synthetic_holdout_status: failed` acts as a deployment safety
  blocker in `Hecate-Runner` and must only be cleared by re-running the holdout evaluation,
  not edited away manually.

## Synthetic lab query checks

From this workspace, run `../Hecate-Runner/.venv/bin/python scripts/synthetic_lab_check.py`
to ingest isolated synthetic fixtures into `hecate_synthetic` and test the current
Splunk queries for the five active hunts. The check needs the configured lab HEC
and read credentials. It generates cases from the rule predicates, so a pass is a
query and fixture compatibility check, not independent attack or alert validation.

## GitHub Actions deployment settings

Review `.github/workflows/siem-*.yml` before adding repository credentials. They use
GitHub secrets/variables, not local `.env` flags. Relevant `main` updates run the
deploy workflow in dry-run mode. Live deployment requires a manual workflow
dispatch with dry-run explicitly disabled and an endpoint/token configured.
Missing credentials select preview. Review triggers,
permissions and destination namespaces before enabling live access.

This checkout has no `catalog/catalog.yaml` or community-release workflow.
Runner's optional release tooling needs an explicit reviewed catalog and separate
publication workflow; ordinary hunt/query content is not a release bundle.

Review [LICENSE](LICENSE), [LICENSES.md](LICENSES.md) and source attribution before
redistributing imported content.

## Customer pack checks

Use the matching Runner and Core revisions in sibling checkouts. The fixed selection in
`scripts/customer_pack.py` excludes planning and retired material. Work in a private copy
for testing and keep real telemetry, reviewer identities and credentials there.

```bash
export HECATE_WORKSPACE="$PWD"
../Hecate-Runner/.venv/bin/hecate-agent hunt validate
../Hecate-Runner/.venv/bin/python -m pytest -q tests
../Hecate-Runner/.venv/bin/python scripts/customer_pack.py build ../candidate --preview
../Hecate-Runner/.venv/bin/python scripts/customer_pack.py verify ../candidate --preview
```

Preview is for review only. The package keeps the catalog's directory layout and copies
the reviewed Markdown verbatim. Hunt metadata binds the exact Sigma and native file
inventory. Refresh controls, regenerate supported translations and update the inventory
before submitting changed content for review. Old holdouts do not transfer to new rules.

1. Check sources, redistribution rights, privacy, rule scope, ambiguous cases and
   telemetry evidence. Review the actual fields and native queries, including any
   platform-specific assumptions. Resolve findings through the normal analyst review.
2. Finalize the lifecycle decision, validation evidence and publication checks before
   source attestation. Keep an unvalidated or pending revision blocked.
3. Run `hecate-runner source-review H-XXXX` against the final review workspace.
   Only the reviewer should attest the inspected digest using the command's approval
   option and a public-safe role identifier. Keep the identity mapping private.
4. Build into a fresh directory and verify it with the same commands without the preview
   flag. The release checks fail on stale content, unmatched translations, broken links,
   unapproved hunts and failed regression examples. CI only checks preview and test
   fixtures. It never approves, publishes or deploys an artifact.

Replay examples under `tests/replay_cases` are synthetic review material. They are
separate from private continuous replay and withheld evaluations. Never use these
examples as a production baseline.
