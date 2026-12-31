# Hecate-Public

This is the public **reference library** for Hecate, an open-source
threat hunting toolkit. Read the examples on GitHub or inspect them with
the Core CLI. Runner is optional for browsing.

**Where are the hunts?** The [21 reference hunts](reference-manual/README.md)
are curated or manually corrected. Top-level `hunts/` and `queries/` are
intentionally empty. No autonomously generated pack has been released here.
These examples support supervised practice and regression checks. Verify
coverage independently in your own environment.

| I want to… | Start here |
| --- | --- |
| Read an example without installing anything | [H-0097](reference-manual/hunts/2026/Q4/H-0097.md) and [its queries](reference-manual/queries/H-0097/) |
| Browse these records from a terminal | [Install and browse](#install-and-browse) |
| Create a private hunt record | [Core getting started](https://github.com/Hecate-CTI/Hecate-Core/blob/main/docs/getting-started.md) |
| Generate a review ZIP from a report | [Runner setup](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md) and [offline tutorial](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/first-hunt/README.md) |

## Reference collections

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

Start with Git, [uv](https://docs.astral.sh/uv/getting-started/installation/)
and Bash on Linux, macOS or WSL. Core requires Python 3.11.5 or later.
The commands select Python 3.13 and install Core separately from this content.
No API keys or SIEM access are needed.

```bash
mkdir hecate-dev
cd hecate-dev
git clone https://github.com/Hecate-CTI/Hecate-Core.git
git clone https://github.com/Hecate-CTI/Hecate-Public.git
cd Hecate-Core
uv sync --locked --no-dev --python 3.13
source .venv/bin/activate
cd ../Hecate-Public
```

If you installed Runner with Core already, keep that environment active
and enter the Public checkout. From `Hecate-Public` run these commands.

```bash
ref="$PWD/reference-manual"
HECATE_WORKSPACE="$ref" hecate-agent hunt list
HECATE_WORKSPACE="$ref" hecate-agent context --hunt H-0097 --format json
```

Expect 21 records and the context for a Windows process hunt. The
workspace override applies only to the command on that line. If you see
`No hunts found`, check `pwd` and `ls "$ref/hunts"`. The repository root
selects the empty release area. To come back later, reactivate the same
environment and repeat the two commands from this directory.

## Select knowledge, credentials and output locations

For your own work, switch to a private directory outside all public
checkouts. For example, in a fresh shell after activating Core or Runner,

```bash
export HECATE_WORKSPACE="$HOME/hecate-workspace"
mkdir -p "$HECATE_WORKSPACE"
cd "$HECATE_WORKSPACE"
hecate-agent hunt list
```

An empty directory starts with zero records. Hecate does not automatically
import reference content. Use [Core onboarding](https://github.com/Hecate-CTI/Hecate-Core/blob/main/docs/ONBOARDING.md)
for record creation and [Runner onboarding](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md)
for private workspace setup and optional integrations.

Treat [environment.md](knowledge/environment.md) as an unverified template.
Document confirmed sources, field mappings and retention in your private copy.
Keep `.env`, runtime state, findings and reviewer details there. A working
directory's `.env` may override workspace settings. The Public example uses
mock backends. Runner requires explicit permission for mocks in isolated
tests. Do not copy the template into an operational environment unchanged.

## Run reference hunts without generating new H files

Inspect the source, lifecycle status and queries before staging anything.
For an authorized trial, import reviewed content into an isolated private
workspace through your normal review process. Follow [Runner's sweep instructions](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md#existing-hunt-execution)
only for an approved active hunt. Sweep approval can execute the query.
Keep the original reference files unchanged.

## Publication and validation boundaries

Generated hunts start in planning. Publication, deployment, execution and BAS have
separate opt-ins. Exact public snapshots require privacy/redistribution review.
Synthetic replay, local BAS matches, smoke checks, native search matches and
correlated fired alerts remain distinct evidence. See [BAS boundaries](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/BAS_AUTOMATION.md)
and [release controls](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/COMMUNITY_RELEASES.md).

## Native query caveats before production deployment

Treat the artifacts in `reference-manual/queries/` as experimental until you verify them against the intended telemetry. Before enabling a native query in a customer SIEM:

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

`scripts/synthetic_lab_check.py` is an integration check for a configured
Splunk lab. It reads `queries/` relative to the current working directory
and expects the five older reference hunts. The repository root no longer
has those queries. Use a private copy of the reference workspace with the
expected rule counts, lab HEC and read credentials. It writes synthetic events
to `hecate_synthetic` and runs searches. Skip it for offline browsing.
Its cases derive from rule predicates and cannot establish alert delivery.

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

These maintainer checks compare saved artifacts byte for byte with a specific
translator. Use the revisions selected by the [customer pack workflow](.github/workflows/customer-pack.yml)
for the Public commit you are testing. Current Core and Runner branches can
produce different translations. No pinned checkout is needed to browse.

Start in the Public checkout with Git, Bash and uv. The commands below
read the commit pins from this checkout's workflow and fetch those revisions
into temporary directories. For the older workflow that uses repository
variables, the fallback revisions reproduce [the check for Public
849724e](https://github.com/Hecate-CTI/Hecate-Public/actions/runs/52548213741).
For other historical versions, confirm the values in that run's logs.

```bash
(
  set -e
  scratch="$(mktemp -d)"
  checkout_pack_dependency() {
    local repo="$1" ref
    ref=$(awk -v repo="Hecate-CTI/$repo" '
      $1 == "repository:" { selected = ($2 == repo) }
      selected && $1 == "ref:" { print $2; exit }
    ' .github/workflows/customer-pack.yml)
    if [[ "$ref" == '${{' ]]; then ref="$2"; fi
    [[ "$ref" =~ ^[a-f0-9]{40}$ ]] || return 1
    echo "Checking $repo at $ref"
    git init -q "$scratch/$repo"
    git -C "$scratch/$repo" fetch --depth=1 "https://github.com/Hecate-CTI/$repo.git" "$ref"
    git -C "$scratch/$repo" switch --detach FETCH_HEAD
  }
  checkout_pack_dependency Hecate-Core 8b4b53639a4a0f26315a6bcdfeefce8483e54ceb
  checkout_pack_dependency Hecate-Runner 0988088325d8abc8aa375d64b0cff99b32edb441
  uv sync --project "$scratch/Hecate-Runner" --frozen --dev --python 3.13
  source "$scratch/Hecate-Runner/.venv/bin/activate"
  export HECATE_WORKSPACE="$PWD"
  HECATE_WORKSPACE="$PWD/reference-manual" hecate-agent hunt validate
  python -m pytest -q tests
  python scripts/customer_pack.py build "$scratch/candidate" --preview
  python scripts/customer_pack.py verify "$scratch/candidate" --preview
  echo "Temporary checkouts and preview in $scratch"
)
```

If you see `differs from current translation`, check the revisions in the
workflow logs before changing any content. Keep the original artifacts
intact while investigating differences.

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
