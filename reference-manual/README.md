# Manually curated / corrected reference hunts (not engine-generated)

> **Provenance notice:** None of the 21 hunts in this directory were autonomously
> generated end-to-end by the Hecate engine from previously unseen threat reports.
> They are hand-authored, heavily edited, or manually corrected reference material
> kept strictly for workflow testing and regression checks — **not** proof of
> autonomous detection generation or production coverage.

Start with [the Windows example](hunts/2026/Q4/H-0097.md) and
[its query files](queries/H-0097/). To list the examples with Core,
follow [Install and browse](../README.md#install-and-browse) from the
repository root. Keep personal notes and operational changes in your own
private workspace.

- `hunts/2026/Q4/H-0030`, `H-0033`, `H-0038`, `H-0041`, `H-0042` — five older
  experimental appliance/web hunts (heavily hand-edited across review PRs).
- `hunts/2026/Q4/H-0097`–`H-0108` — twelve packaged Windows, Active Directory,
  and Microsoft 365/Entra library hunts (`H-0107` is EQL sequence-only).
- `hunts/2026/Q4/H-0109`–`H-0112` — four Windows credential-access and
  persistence hunts whose queries include manual corrections.

Top-level `hunts/` and `queries/` stay intentionally empty until Hecate's own
engine generates original, tested, analyst-reviewable hunt packs from previously
unseen threat reports without manual query authoring or fixes.
