# Lifecycle: proc_creation_lnx_privileged_container_deploy

- **Rule id:** `d0ef2904-6012-091e-1a9d-1705a9548c0e`
- **Technique:** T1610
- **Series position:** Linux curated rule #40

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-08 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay, lab only: `docker run --rm --privileged alpine id`,
      `docker run --rm -v /:/host alpine ls /host/etc`, and
      `docker run --rm --pid=host alpine ps aux`. All three must alert.
2. Negative replay: a kubelet-initiated privileged DaemonSet start must not
      alert (parent filter), and an ordinary `docker run --rm alpine id` must not
      alert.
3. Inventory privileged workloads on plain-Docker hosts before deployment and
      record the justification for each; this is the exclusion list the rule
      depends on.
4. Confirm whether Pod Security Admission or a policy engine is enforcing on
      the cluster, and record the answer here. If it is not, raise that as a
      finding in its own right rather than relying on this rule.

## Promotion: test -> stable
1. **FP rate target:** < 2 alerts per 1,000 container hosts per week once inventoried privileged workloads are excluded.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
