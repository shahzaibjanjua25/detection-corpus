# Lifecycle: proc_creation_lnx_container_escape_to_host

- **Rule id:** `4bce94b9-b79f-7e6d-f616-d547d20aa14f`
- **Technique:** T1611
- **Series position:** Linux curated rule #39

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-07 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Container-attribution gate, first, as for the T1613 rule. If attribution is
      unavailable, the rule may still be deployed, but every node-agent exclusion
      must then be scoped by host asset group and the residual risk recorded.
2. Positive replay, in a lab cluster only: from a privileged test pod, run
      `nsenter -t 1 -m -u -i -n -p -- /bin/sh -c id`, `docker -H
      unix:///var/run/docker.sock ps`, and a chroot onto a mounted /host. All
      three must alert.
3. Negative replay: a full node-agent DaemonSet start cycle and a
      docker-in-docker CI job must not alert once their exclusions are in place.
4. Inventory every workload that legitimately mounts a runtime socket or uses
      nsenter before deployment, and record each with the reason. Promotion to
      stable requires that inventory to be complete and reviewed, because the
      exclusions are what the rule's precision rests on.

## Promotion: test -> stable
1. **FP rate target:** < 1 alert per 1,000 workload containers per week once node agents and docker-in-docker builders are inventoried and scoped.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
