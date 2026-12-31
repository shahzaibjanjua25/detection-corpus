# Lifecycle: proc_creation_lnx_mass_file_encryption

- **Rule id:** `058d827b-2ac3-2194-eabf-4c1afc0ca138`
- **Technique:** T1486
- **Series position:** Linux curated rule #50

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-18 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay, lab only, on disposable data: a find pipeline encrypting a
      test directory with openssl enc, and a gpg --symmetric recursive run. Both
      must alert.
2. Negative replay: a duplicity and a restic backup cycle must not alert.
3. The mass-file-modification analytic must be deployed before this rule is
      promoted to stable. This rule is explicitly not adequate coverage for T1486
      on its own, and the lifecycle records that rather than allowing the mapping
      to imply the technique is covered.
4. Deploy canary files in the fleet's primary data directories, or record an
      exception.
5. Because containment speed is the measure of success here, record the time
      from alert to isolation during the positive replay and treat a figure above
      fifteen minutes as a gate failure for the response path, not for the rule.

## Promotion: test -> stable
1. **FP rate target:** < 2 alerts per 1,000 hosts per week once backup agents and engineering asset groups are scoped.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
