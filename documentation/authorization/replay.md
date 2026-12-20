# Measuring opportunities for lower privilege

Use a reviewed candidate build, a trusted baseline build and a private config
snapshot matching the audit period. Both builds load the same snapshot locally.
Use a separate replay for each period where the profile identities are stable.

```sh
REPLAY_FROM_UTC=2025-01-01T00:00:00Z REPLAY_UNTIL_UTC=2025-01-08T00:00:00Z \
  node scripts/replay-authorization.mjs "$AUDIT_JSONL" "$CONFIG_TOML" "$BASELINE_BUILD"
```

The existing positional arguments still work. The start is inclusive and the
end exclusive. Either bound can be omitted. Use UTC timestamps with seconds
and optionally three fractional digits. With a bound, the summary separates
malformed or undated rows (`window.undated`) from rows outside the window
(`window.outside`). Optional private details preserve source line numbers.
Omit the fourth argument for aggregate-only reporting. Never publish logs,
profile snapshots or detailed replay output.

For each source role, read `allowedByRole` as follows.

- `allowed` counts logged allow decisions, including commands with nonzero exit
  codes. A row represents one event. It may be an individual batch entry.
- Subtract the sum of `excluded` to get `comparable`. Exclusions include missing
  identities, changed profile context, unavailable tool context, redactions,
  candidate denials and planner errors.
- `eligible` counts directly permitted lower roles selected by the candidate
  planner, once per comparable event. `needsApproval` counts lower roles that
  require approval separately. All remaining comparable events count toward
  `noLowerRole`.
- Divide the sum of `eligible` by `comparable` for the directly eligible share.
  Report no estimate for a zero denominator. Include the excluded count.
  Historical denials are outside this calculation. The older `strictLowerRole`
  and `lowerRoleSameIdentity` counters include broader comparisons.

These are local policy estimates. Replay never executes logged commands.
Host permissions and independent approvals still apply. Validate the result
against isolated fixtures before changing production routing.
