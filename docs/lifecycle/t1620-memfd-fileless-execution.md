# Lifecycle: proc_creation_lnx_memfd_fileless_execution

- **Rule id:** `cdcaf137-1686-e5d0-461b-75a855cf374b`
- **Technique:** T1620
- **Series position:** Linux curated rule #30

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-03-29 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Sensor capability gate, first: on each sensor type in the fleet, execute a
      known binary from a memfd and confirm the Image field as reported. If the
      path is blanked or resolved away, this rule cannot be deployed on that
      sensor and the auditd memfd_create hunt is used instead. No other gate may
      be attempted before this one.
2. Positive replay: a small memfd loader executing /bin/true from an anonymous
      fd must alert.
3. Negative replay: `diff <(ls /tmp) <(ls /var/tmp)` must not alert; on a
      container host, a full container start cycle must not alert once the runtime
      baseline is excluded.
4. Container-host baseline documented before deployment to that asset group.

## Promotion: test -> stable
1. **FP rate target:** < 1 alert per 1,000 hosts per week on non-container groups; container hosts require a documented runtime baseline before the rule is enabled there.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
