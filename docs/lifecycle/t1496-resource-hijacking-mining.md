# Lifecycle: proc_creation_lnx_resource_hijacking_mining

- **Rule id:** `7dd01f82-19ab-705c-e8cf-84af5a23048a`
- **Technique:** T1496
- **Series position:** Linux curated rule #47

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-15 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay, lab only: run a miner binary against a local stratum
      simulator with a pool URL and wallet argument. Must alert.
2. Negative replay: a CPU benchmark run and any service legitimately listening
      on one of the enumerated ports must be assessed; the wallet-plus-port branch
      must be confirmed not to match the fleet's own services before deployment.
3. A sustained-CPU analytic must exist before promotion to stable. The
      signature branches alone are not adequate coverage for this technique, and
      the lifecycle records that explicitly rather than implying the rule is
      complete.
4. Pool domain blocklist applied at DNS or egress, or an exception recorded.

## Promotion: test -> stable
1. **FP rate target:** < 1 alert per 1,000 hosts per week excluding research and engineering asset groups.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
