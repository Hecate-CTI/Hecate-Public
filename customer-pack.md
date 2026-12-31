# Hecate experimental reference hunt pack

> **Provenance notice:** These five hunts were heavily hand-edited and are **not** autonomous end-to-end output of the Hecate engine. They are stored under `reference-manual/` for workflow and regression testing only.

This pack covers the five older experimental appliance/web reference hunts (`H-0030`, `H-0033`, `H-0038`, `H-0041`, `H-0042`) and 16 Sigma rules. For the 19-hunt curated/manually-corrected Windows/AD/M365/credentials/recovery Elastic reference pack, use the [Hecate Elastic Pilot 1.0 pre-release](https://github.com/Hecate-CTI/Hecate-Runner/releases/tag/elastic-pilot-v1.0). Open each hunt first to check its scope, assumptions and approval state. Use a private workspace and an authorized data source. No tenant coverage is implied.

| Hunt | Required scope | First check |
|---|---|---|
| [H-0030](reference-manual/hunts/2026/Q4/H-0030.md) | GlobalProtect gateway inventory | Verify session cookie visibility. Treat cron changes as investigation leads only. |
| [H-0033](reference-manual/hunts/2026/Q4/H-0033.md) | GPUStack service and proxy logs | Identify authorized writes and correlate service children with worker jobs. |
| [H-0038](reference-manual/hunts/2026/Q4/H-0038.md) | Managed macOS process logs | Compare LaunchAgent registration with removal and unrelated plists. |
| [H-0041](reference-manual/hunts/2026/Q4/H-0041.md) | Session Smart Conductor | Verify the minion ID field and registration route before using the query. |
| [H-0042](reference-manual/hunts/2026/Q4/H-0042.md) | Drupal on PostgreSQL | Optional JSON:API lead. Compare raw and encoded filter values. |

## Translation assumptions

The Splunk examples assume flat, case-preserving JSON fields for macOS
events and W3C request fields for web traffic. The Elastic cookie search
requires a custom mapping to `http.request.headers.cookie`. Confirm these
fields on your own data. Synthetic examples cannot establish availability.
The verifier uses separate field lists for each target. It omits optional
formats where Core cannot map all required fields.

The generated format tables and the files beside each Sigma rule identify
what this revision includes. Older validation notes and platform guidance
refer to earlier revisions. Recheck the current queries before approval.
For reproducible offline checks, use the Core and Runner commits pinned in
`.github/workflows/customer-pack.yml` at the same Public revision.

## Before use

1. Check event categories, logging policy, clock, ingestion delay, asset scope and field population. Bound the time window and verify a known event.
2. Map raw Sysmon and W3C fields for Splunk and select a scoped index. For Elastic, confirm ECS category, cookie extraction, full query strings and host-side egress. For Defender, verify how filename and directory fields are split. Check each platform's syntax and grouping on actual sample records.
3. Treat absent target files as unsupported combinations. A generated file still requires a native test. Confirm one labeled positive and near-miss controls under the installed rule revision. Retain event and alert receipts privately.
4. Measure normal traffic and expected maintenance before scheduling alerts. Keep context-only leads in investigation mode. Use an authorized analyst to review and approve the exact candidate.

The replay_cases directory contains inert regression inputs. The context_only group describes authorized actions that can match low-priority searches. These examples cannot establish sensitivity, alert delivery or production false-positive rates.
