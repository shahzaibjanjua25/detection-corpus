# Lifecycle: proc_creation_lnx_inhibit_system_recovery

- **Rule id:** `bf913e5a-442a-cb66-fdb9-901e9fd5ac6a`
- **Technique:** T1490
- **Series position:** Linux curated rule #49

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-17 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Enumerate the fleet's actual backup mount points and repository paths before
      deployment and extend the path list; the shipped list is generic.
2. Positive replay, lab only: `lvremove -f vg/snap`,
      `btrfs subvolume delete /.snapshots/1`, and
      `restic forget --keep-last 0 --prune`. All three must alert.
3. Negative replay: the fleet's scheduled retention jobs must not alert - run
      a full cycle of each and confirm.
4. Confirm whether immutable or append-only backup modes are available and
      enabled, and record the answer here. If they are not, raise that as a
      finding in its own right; it is a more effective control than this rule.
5. Because this rule can justify automated isolation, the negative replay gate
      must pass cleanly for two consecutive weeks before any automated response is
      attached to it.

## Promotion: test -> stable
1. **FP rate target:** < 2 alerts per 1,000 hosts per week once scheduled retention jobs and test asset groups are scoped.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
