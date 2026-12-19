# Lifecycle: proc_creation_lnx_container_resource_discovery

- **Rule id:** `70c28be2-5d1c-ba74-1f00-c9f0096f2665`
- **Technique:** T1613
- **Series position:** Linux curated rule #38

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-06 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Container-attribution capability gate, first: confirm the sensor reports the
      container ID or pod name for a process. If it does not, deploy only the
      service-account-token branch and record the limitation here.
2. Positive replay: from inside a test pod, `cat
      /var/run/secrets/kubernetes.io/serviceaccount/token`,
      `kubectl get secrets -A`, and `curl 169.254.169.254/latest/meta-data/`.
      All three must alert.
3. Negative replay: an operator running `kubectl get pods` from a bastion must
      be distinguishable from the in-pod case; a normal application start that
      reads the token via its SDK must be assessed and excluded by runtime path.
4. Confirm Kubernetes audit logging is enabled and ingested before promotion to
      stable, since the off-host token-use case is otherwise entirely uncovered.

## Promotion: test -> stable
1. **FP rate target:** < 5 alerts per 1,000 workload containers per week for the in-workload branches; operator and CI asset groups are scoped out rather than tuned.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
