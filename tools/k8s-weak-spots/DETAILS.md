# k8s-weak-spots

Finds Kubernetes workloads that look healthy today and fail on the next drain, spot reclaim,
reschedule or memory spike. One file, Python 3.9 or newer, standard library only, read-only.

## Quick start

```
curl -LO https://raw.githubusercontent.com/mfawazsec/looks-fine/main/tools/k8s-weak-spots/k8s-weak-spots.py
python3 k8s-weak-spots.py --demo
python3 k8s-weak-spots.py                      # current kubectl context
python3 k8s-weak-spots.py --context NAME -n shop
python3 k8s-weak-spots.py --check-images
python3 k8s-weak-spots.py --json --fail-on high
```

Exit codes: 0 finished, 1 a finding at or above `--fail-on`, 2 nothing could be checked or bad
arguments, 3 (only with `--fail-on`) no such finding, but something could not be checked. A `-n`
namespace with nothing in it is reported as not found, with exit code 2. Printed `kubectl` commands
carry the `--context` that was read; the network policy test asks for a non-production one.

Offline: save the output, then audit the directory on any machine.

```
mkdir audit
for r in pods deployments statefulsets daemonsets services horizontalpodautoscalers \
         poddisruptionbudgets networkpolicies nodes; do
  kubectl get $r -A -o json > audit/$r.json
done
kubectl top pod -A --containers > audit/top.txt
kubectl get configmap amazon-vpc-cni -n kube-system -o json > audit/configmap-amazon-vpc-cni.json  # EKS only
python3 k8s-weak-spots.py --from-dir audit
```

The saved files can contain passwords that were written directly into environment variables. Treat
the directory as sensitive.

## What it finds

| Check | What is wrong |
|---|---|
| `single-replica` | One replica (or an HPA that allows one) behind a Service. Worse on spot nodes. |
| `one-node` | Several replicas, all running on one node. |
| `no-pdb` | Several replicas and no PodDisruptionBudget. |
| `pdb-blocks` | A budget that allows no eviction, so drains hang. |
| `pdb-overlap` | Pods matched by two budgets, so eviction is refused. |
| `no-readiness-probe` | A container behind a Service gets traffic before it is ready. |
| `image-missing` | A running image that its registry no longer has. Needs `--check-images`. |
| `image-tag-moved` | A tag that now points at a different image than the running one. Needs `--check-images`. |
| `netpol-not-enforced` | NetworkPolicy objects exist and no known enforcer was found. |
| `oomkilled` | A container whose current or last termination reason is `OOMKilled`. |
| `memory-near-limit` | A container using more than 85% of its memory limit right now. |

## Sample output

```
HIGH  single-replica
  shop/Deployment/checkout
  1 replica behind a Service, running on a spot node
  Why: A node drain, spot reclaim or crash takes the only pod and the Service
       has no backend. A PodDisruptionBudget cannot fix this: with one pod it
       allows the eviction or blocks the drain.
  Fix: Run at least 2 replicas and add a PDB with maxUnavailable: 1. Check first
       that the app is safe to run twice.
```

## Permissions

`get` and `list` on pods, services, nodes, deployments, statefulsets, daemonsets,
horizontalpodautoscalers, poddisruptionbudgets and networkpolicies. `list` on `pods` in
`metrics.k8s.io` for `kubectl top` (needs metrics-server). `get` on the `amazon-vpc-cni` ConfigMap on
EKS. No Secrets.

`--check-images` uses your own login: `gcloud` for `*-docker.pkg.dev` (Artifact Registry read),
`aws` for private ECR (`ecr:DescribeImages`), otherwise `crane`, otherwise `docker manifest inspect`.
It contacts the registries named by the cluster, so anyone who can create a pod chooses a host your
machine connects to. Hosts that are localhost, link-local or a private IP address are skipped and
listed as not checked. DNS names are not resolved first, so a name that points at a private address is
still contacted. Only a "not found" answer is a finding. A refused or failed request is listed as not
checked.

## Good to know

- A PodDisruptionBudget cannot make one replica available. It blocks the drain, or it allows the
  eviction and the app is down until the new pod is ready. It does not make a provider wait when it
  takes a spot VM back.
- `kubectl exec` runs inside the container's memory limit. A heavy shell or script in a container
  near its limit can get the app killed.
- A missing liveness probe is not reported: a crashed process is restarted anyway, and a wrong
  liveness probe can cascade under load. Exit code 137 alone is not reported as out of memory.
- The network policy finding prints commands to test enforcement. The tool never runs them.

## False positives and blind spots

- `image-missing` asks with your credentials, not the node's. Pull-through caches, remote
  repositories and registry mirrors can serve an image that the direct lookup does not find.
- `image-tag-moved` compares the digest the registry returns with the digest in the pod's `imageID`.
  The same content pushed again under a new manifest looks moved. `docker manifest inspect` cannot
  do this comparison.
- `netpol-not-enforced` recognises enforcers by DaemonSet name. An enforcer installed under another
  name, or one built into the node, is missed. k3s, RKE2, kindnet and EKS Auto Mode are reported as
  not checked. It does not test traffic.
- A recognised enforcer is not proof that it works on every node (Windows and Fargate nodes differ).
- `memory-near-limit` is one sample. It misses peaks and needs a container limit. Pod level limits
  and native sidecars are not read.
- A child process killed for memory inside a container that keeps running may leave no `OOMKilled`
  reason.
- `no-readiness-probe` picks the container from declared ports. When a Service targets an undeclared
  port and at least one container has a probe, nothing is reported.
- `single-replica` ignores traffic that does not go through a Service, such as queue workers.
- DaemonSets are checked for readiness probes and memory only. Jobs and bare pods get no replica or
  budget checks.
- System namespaces are skipped unless you pass `--include-system` or name one with `-n`.

## How it compares

- [kube-score](https://github.com/zegl/kube-score), [kube-linter](https://github.com/stackrox/kube-linter)
  and [Polaris](https://github.com/FairwindsOps/polaris) already check replicas, probes and budgets,
  and are better for checking manifests in CI. Polaris also compares a budget with the HPA minimum.
  kube-score and kube-linter also check anti-affinity.
- [Popeye](https://github.com/derailed/popeye) scans a live cluster for missing probes and budgets,
  overlapping budgets and memory against limits, with many more checks than this.
- [Kubescape](https://github.com/kubescape/kubescape) checks probes, missing NetworkPolicies and
  whether the network plugin can enforce them, and is far broader on security.
- What this adds: placement of the running pods (spot, one node), the `OOMKilled` reason, whether the
  AWS VPC CNI policy agent is actually switched on, and whether running images can still be pulled. I
  did not find the last one in the check lists of the five tools above. `no-readiness-probe` adds
  only the narrowing to containers behind a Service.

## Sources

- Budgets, and one replica: <https://kubernetes.io/docs/tasks/run-application/configure-pdb/>,
  <https://kubernetes.io/docs/concepts/workloads/pods/disruptions/> (`single-replica`, `no-pdb`,
  `pdb-blocks`, `pdb-overlap`, `one-node`)
- Probes: <https://kubernetes.io/docs/concepts/workloads/pods/probes/> (`no-readiness-probe`)
- Spot labels: <https://cloud.google.com/kubernetes-engine/docs/concepts/spot-vms>,
  <https://docs.aws.amazon.com/eks/latest/userguide/managed-node-groups.html>,
  <https://karpenter.sh/docs/concepts/scheduling/>,
  <https://learn.microsoft.com/en-us/azure/aks/spot-node-pool>
- Network policy: <https://kubernetes.io/docs/concepts/services-networking/network-policies/>,
  <https://cloud.google.com/kubernetes-engine/docs/how-to/network-policy>,
  <https://cloud.google.com/kubernetes-engine/docs/how-to/dataplane-v2>,
  <https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html>,
  <https://github.com/Azure/azure-container-networking/blob/master/npm/azure-npm.yaml>
- Memory: <https://kubernetes.io/docs/tasks/configure-pod-container/assign-memory-resource/>. Exec
  joins the container's cgroup: <https://github.com/opencontainers/runc/blob/main/man/runc-exec.8.md>
- Registry answers: <https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html>,
  <https://github.com/google/go-containerregistry/blob/main/pkg/v1/remote/transport/error.go>,
  <https://github.com/docker/cli/blob/master/cli/command/manifest/inspect.go>, and the `Image not
  found` message in the Google Cloud SDK source
- The `enable-network-policy-controller` key: line 21 of
  <https://github.com/aws/amazon-vpc-cni-k8s/blob/master/charts/aws-vpc-cni/templates/configmap.yaml>,
  and <https://docs.aws.amazon.com/eks/latest/userguide/network-policies-troubleshooting.html> for
  PolicyEndpoint objects

Not confirmed: the tool has not been run against a real cluster or registry. The `imageID` format
behind `image-tag-moved` depends on the container runtime and was not checked in its source. The
DaemonSet names for Cilium (self managed), Canal, Antrea, kube-router, Weave, OVN-Kubernetes and
kube-network-policies were not checked against their manifests. Exec behaviour was checked for runc
only. The Helm chart writes the `enable-network-policy-controller` key. AWS does not say that the
managed add-on does, so confirm that finding with `kubectl get policyendpoints -A`.

## Tests

```
python3 -m unittest test_k8s-weak-spots.py
```
