# Hypothesis: T1613 - Linux Container and Kubernetes Resource Discovery

- **Rule:** `proc_creation_lnx_container_resource_discovery`
- **Rule id:** `70c28be2-5d1c-ba74-1f00-c9f0096f2665`
- **Technique:** T1613 - Container and Resource Discovery
- **Authored:** 2024-04-06 (Linux curated series, rule #38)

## Statement
An adversary who compromises a containerised application finds themselves in a
constrained namespace and must establish what else exists and what credentials
are available. The service account token and the cloud metadata endpoint are
the two highest-value items reachable from inside a pod, and both are read
with ordinary tools.

## Observable
A process_creation event enumerating containers or cluster resources, or
reading the Kubernetes service account token or cloud metadata endpoint, from
a process that is not the orchestrator or the application runtime.

## Telemetry prerequisite
process_creation with full command line and, critically, container
attribution - the sensor must be able to say which container a process belongs
to, or the primary tuning lever described above does not exist. Verify this
capability before deployment; without it the rule should be scoped to the
service-account-token branch only, which is specific enough to stand alone.

Kubernetes audit logs are the complementary source and are better for the API
side: they record which service account made which API call, including calls
made by a compromised pod using a stolen token from outside the cluster. Host
process telemetry and cluster audit logs answer different halves of the
question and both are needed.

## Why it beats alerting on the alternative
Detecting the API calls alone attributes them to the service account, not to
the process that stole the token. Detecting the token read on the host names
the process and the container, which is what identifies the compromised
workload.

## Known blind spots
1. API access from a token exfiltrated and used off-host, which leaves no
      process event in the cluster at all - covered only by Kubernetes audit
      logs.
2. Enumeration performed through client libraries inside the application
      process rather than via CLI tools.
3. Sensors without container attribution, which cannot separate operator
      activity from in-workload activity and therefore cannot meet the FP target
      for the kubectl branch.
4. Discovery via the orchestrator's own API from a sidecar that is
      legitimately permitted to do so, which is indistinguishable without RBAC
      context.
