#!/usr/bin/env python3
"""Find Kubernetes workloads that look fine today and fail on the next ordinary event.

Read-only. Python 3.9+, standard library only. Run with --demo to see it on fake data.
"""
import argparse
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import textwrap
import unicodedata

VERSION = "1.0.0"
TOOL = "k8s-weak-spots"
SEVERITY = {"high": 3, "medium": 2, "low": 1}

RESOURCES = ("pods", "deployments", "statefulsets", "daemonsets", "services",
             "horizontalpodautoscalers", "poddisruptionbudgets",
             "networkpolicies", "nodes")
CLUSTER_SCOPED = ("nodes",)
# DaemonSets are always read cluster-wide: network policy enforcers live outside your namespace.
ALWAYS_ALL = ("daemonsets",)

SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease", "gmp-system",
                     "gmp-public", "calico-system", "tigera-operator")
SYSTEM_PREFIXES = ("gke-managed-", "openshift")

# DaemonSets that enforce NetworkPolicy by themselves. aws-node is handled separately.
ENFORCERS = ("anetd", "cilium", "calico-node", "canal", "rke2-canal", "azure-npm",
             "antrea-agent", "kube-router", "weave-net", "kube-network-policies",
             "ovnkube-node")

WORKLOAD_KINDS = (("Deployment", "deployments"), ("StatefulSet", "statefulsets"))

# ---------------------------------------------------------------- command gate

_REF = r"[A-Za-z0-9][A-Za-z0-9._:/@-]*"
_NS = r"[a-z0-9][a-z0-9-]*"
_CTX = r"--context=.+"
_GET = "|".join(RESOURCES)

# Every external command must match one of these, argument by argument.
ALLOWED = [
    ["kubectl", "config", "current-context"],
    ["kubectl", _CTX, "get", _GET, "-A", "-o", "json"],
    ["kubectl", _CTX, "get", _GET, "-n", _NS, "-o", "json"],
    ["kubectl", _CTX, "get", "nodes", "-o", "json"],
    ["kubectl", _CTX, "get", "configmap", "amazon-vpc-cni", "-n", "kube-system", "-o", "json"],
    ["kubectl", _CTX, "top", "pod", "--containers", "-A"],
    ["kubectl", _CTX, "top", "pod", "--containers", "-n", _NS],
    ["gcloud", "artifacts", "docker", "images", "describe", _REF, "--format=json"],
    ["aws", "ecr", "describe-images", "--registry-id", r"\d{12}", "--repository-name", _REF,
     "--image-ids", r"image(Tag|Digest)=[A-Za-z0-9._:-]+", "--region", r"[a-z0-9-]+",
     "--output", "json"],
    ["crane", "digest", _REF],
    ["docker", "manifest", "inspect", _REF],
]


def allowed(argv):
    return any(len(argv) == len(shape) and all(re.fullmatch(p, a) for p, a in zip(shape, argv))
               for shape in ALLOWED)


def run(argv, timeout=120):
    """The only way this tool starts another program. Returns (code, stdout, stderr)."""
    if not allowed(argv):
        raise ValueError("refusing command that is not on the read allowlist: " + " ".join(argv))
    try:
        p = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                           timeout=timeout, errors="replace", universal_newlines=True)
    except FileNotFoundError:
        return 127, "", argv[0] + " is not installed or not on PATH"
    except subprocess.TimeoutExpired:
        return 124, "", "%s timed out after %ss" % (argv[0], timeout)
    except OSError as e:
        return 126, "", "%s could not be started: %s" % (argv[0], e)
    return p.returncode, p.stdout, p.stderr


# ---------------------------------------------------------------- input

def clean(value):
    """Strip control, format (bidi, zero width) and line separator characters everywhere."""
    if isinstance(value, str):
        text = "".join(" " if c in "\t\n\r" else c for c in value
                       if c in "\t\n\r" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
        return re.sub(r"\s{2,}", " ", text)  # padding could push cluster text onto a line of its own
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    return value


def first_line(text):
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return clean(lines[0][:200]) if lines else "no error message"


def is_system(ns):
    return ns in SYSTEM_NAMESPACES or ns.startswith(SYSTEM_PREFIXES)


class Cluster:
    """What was read. A resource that could not be read is None, never an empty list."""

    def __init__(self):
        self.data = {r: None for r in RESOURCES}
        self.top = None
        self.vpc_cni_config = None
        self.not_checked = []
        self.findings = []
        self.context = None  # set for a live read, repeated in printed kubectl commands
        self.failed = False  # something could not be checked, as opposed to a known limit

    def kubectl(self):
        return "kubectl --context=%s" % q(clean(self.context)) if self.context else "kubectl"

    def skip(self, what, reason, failed=True):
        self.failed = self.failed or failed
        entry = {"what": clean(what), "reason": clean(reason)}
        if entry not in self.not_checked:
            self.not_checked.append(entry)

    def add(self, check, severity, where, what, why, fix):
        self.findings.append({"check": check, "severity": severity, "where": where,
                              "what": what, "why": why, "fix": fix})

    def load_list(self, resource, text, source):
        try:
            doc = json.loads(text)
            items = doc["items"]
            if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError):
            self.skip(resource, source + " is not a JSON list from kubectl get -o json")
            return
        meta = doc.get("metadata") or {}
        if meta.get("continue") or meta.get("remainingItemCount"):
            self.skip(resource, source + " is truncated (paged list), only the first page was read")
        self.data[resource] = clean(items)

    def items(self, resource, namespace=None, system=False):
        """Items of a namespaced resource, filtered the way the user asked."""
        out = []
        for item in self.data[resource] or []:
            ns = (item.get("metadata") or {}).get("namespace", "default")
            if namespace:
                if ns == namespace:
                    out.append(item)
            elif system or not is_system(ns):
                out.append(item)
        return out


def parse_top(text):
    """Parse `kubectl top pod --containers` text into {(namespace, pod, container): bytes}."""
    rows = [ln.split() for ln in text.splitlines() if ln.strip()]
    if not rows:
        return {}
    head = rows[0]
    if not {"POD", "NAME", "MEMORY(bytes)"} <= set(head):
        return None
    out = {}
    for row in rows[1:]:
        if len(row) != len(head):
            return None
        col = dict(zip(head, row))
        mem = parse_bytes(col["MEMORY(bytes)"])
        if mem is not None:
            out[(clean(col.get("NAMESPACE", "")), clean(col["POD"]), clean(col["NAME"]))] = mem
    return out


def parse_bytes(q):
    m = re.fullmatch(r"([0-9.]+(?:[eE]\+?\d+)?)(m|k|Ki|M|Mi|G|Gi|T|Ti|P|Pi|E|Ei)?", str(q))
    if not m:
        return None
    units = {None: 1, "m": 0.001, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
             "Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40, "Pi": 2 ** 50,
             "Ei": 2 ** 60}
    try:
        return float(m.group(1)) * units[m.group(2)]
    except ValueError:
        return None


def read_live(c, context, namespace, runner):
    base = ["kubectl", "--context=" + context]
    for res in RESOURCES:
        if res in CLUSTER_SCOPED:
            scope = []
        elif namespace and res not in ALWAYS_ALL:
            scope = ["-n", namespace]
        else:
            scope = ["-A"]
        code, out, err = runner(base + ["get", res] + scope + ["-o", "json"])
        if code:
            c.skip(res, "kubectl get %s failed: %s" % (res, first_line(err)))
        else:
            c.load_list(res, out, "kubectl get " + res)
    scope = ["-n", namespace] if namespace else ["-A"]
    code, out, err = runner(base + ["top", "pod", "--containers"] + scope)
    if code:
        c.skip("memory usage", "kubectl top failed: " + first_line(err))
    else:
        set_top(c, out, namespace)
    if any(d.get("metadata", {}).get("name") == "aws-node" for d in c.data["daemonsets"] or []):
        code, out, err = runner(base + ["get", "configmap", "amazon-vpc-cni", "-n",
                                        "kube-system", "-o", "json"])
        if code == 0:
            set_config(c, out)


def set_top(c, text, namespace):
    top = parse_top(text)
    if top is None:
        c.skip("memory usage", "output of kubectl top was not in the expected format")
        return
    if namespace:  # with -n there is no NAMESPACE column
        top = {(ns or namespace, p, n): v for (ns, p, n), v in top.items()
               if ns in ("", namespace)}
    c.top = top


def set_config(c, text):
    try:
        doc = json.loads(text)
        c.vpc_cni_config = clean(dict(doc.get("data") or {}))
    except (ValueError, TypeError, AttributeError):
        c.skip("amazon-vpc-cni ConfigMap", "not valid JSON")


def read_dir(c, path, namespace):
    for res in RESOURCES:
        name = res + ".json"
        try:
            with open(os.path.join(path, name), encoding="utf-8") as fh:
                text = fh.read()
        except FileNotFoundError:
            c.skip(res, "no %s in the directory" % name)
            continue
        except (OSError, UnicodeError) as e:
            c.skip(res, "could not read %s: %s" % (name, e.__class__.__name__))
            continue
        c.load_list(res, text, name)
    for name, setter in (("top.txt", lambda t: set_top(c, t, namespace)),
                         ("configmap-amazon-vpc-cni.json", lambda t: set_config(c, t))):
        try:
            with open(os.path.join(path, name), encoding="utf-8") as fh:
                setter(fh.read())
        except FileNotFoundError:
            if name == "top.txt":
                c.skip("memory usage", "no top.txt in the directory")
        except (OSError, UnicodeError) as e:
            c.skip(name, "could not read: " + e.__class__.__name__)


# ---------------------------------------------------------------- object helpers

def meta(obj):
    return obj.get("metadata") or {}


def ns_of(obj):
    return meta(obj).get("namespace", "default")


def selector_matches(selector, labels):
    """LabelSelector semantics: missing selector matches nothing, empty one matches everything."""
    if selector is None:
        return False
    if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for e in selector.get("matchExpressions") or []:
        key, op, values = e.get("key"), e.get("operator"), e.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return False
    return True


def is_spot(node):
    lab = meta(node).get("labels") or {}
    return (lab.get("cloud.google.com/gke-spot") == "true"
            or lab.get("cloud.google.com/gke-preemptible") == "true"
            or lab.get("cloud.google.com/gke-provisioning") in ("spot", "preemptible")
            or lab.get("eks.amazonaws.com/capacityType") == "SPOT"
            or lab.get("karpenter.sh/capacity-type") == "spot"
            or lab.get("kubernetes.azure.com/scalesetpriority") == "spot")


def live_pods(pods):
    return [p for p in pods if (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
            and not meta(p).get("deletionTimestamp")]


def workloads(c, ns_filter, system, kinds=WORKLOAD_KINDS):
    pods = c.items("pods", ns_filter, system)
    out = []
    for kind, res in kinds:
        for obj in c.items(res, ns_filter, system):
            spec = obj.get("spec") or {}
            template = spec.get("template") or {}
            ns, name = ns_of(obj), meta(obj).get("name", "?")
            sel = spec.get("selector")
            own = [p for p in live_pods(pods)
                   if ns_of(p) == ns and sel and selector_matches(sel, meta(p).get("labels") or {})]
            replicas = spec.get("replicas")
            out.append({"kind": kind, "ns": ns, "name": name,
                        "replicas": 1 if replicas is None else replicas,
                        "labels": meta(template).get("labels") or {},
                        "spec": template.get("spec") or {}, "pods": own,
                        "where": "%s/%s/%s" % (ns, kind, name)})
    return out


def services_for(c, w):
    out = []
    for s in c.items("services", w["ns"], True):
        spec = s.get("spec") or {}
        sel = spec.get("selector")
        if sel and spec.get("type") != "ExternalName" and all(
                w["labels"].get(k) == v for k, v in sel.items()):
            out.append(s)
    return out


def hpa_for(c, w):
    for h in c.items("horizontalpodautoscalers", w["ns"], True):
        spec = h.get("spec") or {}
        ref = spec.get("scaleTargetRef") or {}
        if ref.get("kind") == w["kind"] and ref.get("name") == w["name"]:
            low = spec.get("minReplicas")
            return (1 if low is None else low), spec.get("maxReplicas", 0)
    return None


def pdbs_for(c, w):
    return [p for p in c.items("poddisruptionbudgets", w["ns"], True)
            if selector_matches((p.get("spec") or {}).get("selector"), w["labels"])]


def spot_nodes(c):
    return {meta(n).get("name") for n in c.data["nodes"] or [] if is_spot(n)}


def q(text):
    return shlex.quote(str(text))


def pdb_blocks(pdb, expected):
    """Does the budget, by its own numbers, forbid every voluntary eviction?"""
    spec = pdb.get("spec") or {}
    for field, value in (("maxUnavailable", spec.get("maxUnavailable")),
                         ("minAvailable", spec.get("minAvailable"))):
        if value is None:
            continue
        percent = isinstance(value, str) and value.endswith("%")
        try:
            number = int(str(value).rstrip("%"))
        except ValueError:
            return False
        if percent:
            if field == "maxUnavailable":
                return number == 0
            return number >= 100 or (expected > 0 and math.ceil(number * expected / 100) >= expected)
        if field == "maxUnavailable":
            return number == 0
        return expected > 0 and number >= expected
    return False


# ---------------------------------------------------------------- checks

def check_single_replica(c, ns, system):
    spot = spot_nodes(c)
    for w in workloads(c, ns, system):
        if w["replicas"] == 0 or not services_for(c, w):
            continue
        hpa = hpa_for(c, w)
        if hpa and hpa[0] >= 2:
            continue
        if not hpa and w["replicas"] != 1:
            continue
        on_spot = any((p.get("spec") or {}).get("nodeName") in spot for p in w["pods"])
        if hpa and hpa[1] == 1:
            what = "HPA maxReplicas is 1, behind a Service"
            now_one = True
        elif w["replicas"] == 1:
            what = "1 replica behind a Service" + (" (HPA minReplicas is 1)" if hpa else "")
            now_one = True
        else:
            what = "HPA minReplicas is 1, so it can shrink to 1 replica behind a Service"
            now_one = False
        if on_spot:
            what += ", running on a spot node"
        severity = ("high" if on_spot else "medium") if now_one else ("medium" if on_spot else "low")
        why = "A node drain, spot reclaim or crash takes the only pod and the Service has no backend."
        mine = pdbs_for(c, w)
        if mine:
            if any(pdb_blocks(p, w["replicas"]) for p in mine):
                why += " Its PDB does not keep it up either: it blocks node drains instead."
            else:
                why += " Its PDB allows the eviction, so it does not keep it up."
        else:
            why += " A PodDisruptionBudget cannot fix this: with one pod it allows the eviction or blocks the drain."
        if hpa:
            fix = "Set the HPA minReplicas (and maxReplicas) to at least 2, then add a PDB with maxUnavailable: 1."
        else:
            fix = "Run at least 2 replicas and add a PDB with maxUnavailable: 1. Check first that the app is safe to run twice."
        c.add("single-replica", severity, w["where"], what, why, fix)


def check_one_node(c, ns, system):
    spot = spot_nodes(c)
    for w in workloads(c, ns, system):
        running = [p for p in w["pods"] if (p.get("status") or {}).get("phase") == "Running"]
        nodes = {(p.get("spec") or {}).get("nodeName") for p in running}
        if len(running) < 2 or len(nodes) != 1 or None in nodes:
            continue
        node = nodes.pop()
        c.add("one-node", "high" if node in spot else "medium", w["where"],
              "All %d running replicas are on one %snode: %s"
              % (len(running), "spot " if node in spot else "", node),
              "Losing that node takes every replica at once. A PDB cannot stop a node from failing.",
              "Add topologySpreadConstraints on kubernetes.io/hostname (or pod anti-affinity), then restart the workload.")


def check_no_pdb(c, ns, system):
    for w in workloads(c, ns, system):
        n = w["replicas"]
        if n >= 2 and not pdbs_for(c, w):
            c.add("no-pdb", "low", w["where"], "%d replicas and no PodDisruptionBudget" % n,
                  "A drain or node upgrade may evict all of them at the same moment.",
                  "Create one:\n  $ %s create poddisruptionbudget %s -n %s --selector=KEY=VALUE --max-unavailable=1"
                  % (c.kubectl(), q(w["name"]), q(w["ns"])))


def check_pdb_blocks(c, ns, system):
    loads = workloads(c, ns, system)
    for pdb in c.items("poddisruptionbudgets", ns, system):
        name, pns = meta(pdb).get("name", "?"), ns_of(pdb)
        covered = [w for w in loads if w["ns"] == pns and selector_matches(
            (pdb.get("spec") or {}).get("selector"), w["labels"])]
        status = pdb.get("status") or {}
        expected = status.get("expectedPods")
        if expected is None:
            expected = sum(w["replicas"] for w in covered)
        where = "%s/PodDisruptionBudget/%s" % (pns, name)
        spec = pdb.get("spec") or {}
        rule = ", ".join("%s: %s" % (k, spec[k]) for k in ("minAvailable", "maxUnavailable") if k in spec)
        look = "\n  $ %s get pdb %s -n %s -o yaml" % (c.kubectl(), q(name), q(pns))
        if expected > 0 and pdb_blocks(pdb, expected):
            c.add("pdb-blocks", "high", where,
                  "%s with %d pods can never allow an eviction" % (rule, expected),
                  "kubectl drain and node upgrades retry against this budget and do not finish on their own.",
                  "Set maxUnavailable: 1 and keep at least 2 replicas. If blocking is deliberate, record who to call. See: " + look)
        elif expected > 0 and status.get("disruptionsAllowed") == 0:
            c.add("pdb-blocks", "medium", where,
                  "Allows no disruption right now (%s of %s needed pods healthy, %s expected)"
                  % (status.get("currentHealthy", "?"), status.get("desiredHealthy", "?"), expected),
                  "A drain started now would hang until the pods it covers become healthy.",
                  "Fix the unhealthy pods, or consider unhealthyPodEvictionPolicy: AlwaysAllow. See: " + look)


def check_pdb_overlap(c, ns, system):
    for w in workloads(c, ns, system):
        mine = pdbs_for(c, w)
        if len(mine) > 1 and w["pods"]:
            names = ", ".join(sorted(meta(p).get("name", "?") for p in mine))
            c.add("pdb-overlap", "high", w["where"], "Pods match more than one PDB: " + names,
                  "The eviction API refuses to evict a pod that matches two budgets, so drains hang.",
                  "Keep one PodDisruptionBudget per set of pods and delete or narrow the others.")


def check_readiness(c, ns, system):
    kinds = WORKLOAD_KINDS + (("DaemonSet", "daemonsets"),)
    if c.data["daemonsets"] is None:
        kinds = WORKLOAD_KINDS
    for w in workloads(c, ns, system, kinds):
        svcs = services_for(c, w)
        if not svcs:
            continue
        targets = set()
        for s in svcs:
            for p in (s.get("spec") or {}).get("ports") or []:
                targets.add(p.get("targetPort", p.get("port")))
        containers = w["spec"].get("containers") or []
        serving = [x for x in containers
                   if any(port.get("containerPort") in targets or port.get("name") in targets
                          for port in x.get("ports") or [])]
        if not serving:  # declared ports do not tell which one serves
            serving = containers if not any(x.get("readinessProbe") for x in containers) else []
        missing = [x.get("name", "?") for x in serving if not x.get("readinessProbe")]
        if missing:
            c.add("no-readiness-probe", "medium", w["where"],
                  "No readiness probe on container %s behind Service %s"
                  % (", ".join(missing), ", ".join(sorted(meta(s).get("name", "?") for s in svcs))),
                  "The pod gets traffic as soon as the process starts, so every restart or rollout can send requests to an app that is not ready.",
                  "Add a readinessProbe that succeeds only when the app can serve. Do not copy it into a liveness probe.")


def owner_index(c, ns, system):
    out = {}
    for w in workloads(c, ns, system, WORKLOAD_KINDS + (("DaemonSet", "daemonsets"),)):
        for p in w["pods"]:
            out[(ns_of(p), meta(p).get("name"))] = w["where"]
    return out


def pod_where(owners, pod):
    key = (ns_of(pod), meta(pod).get("name"))
    return owners.get(key, "%s/Pod/%s" % key)


EXEC_WARNING = ("Do not debug this with a heavy shell or script through kubectl exec: it runs under "
                "the same memory limit and can get the app killed.")


def check_oom(c, ns, system):
    owners = owner_index(c, ns, system)
    hits = {}
    for pod in c.items("pods", ns, system):
        status = pod.get("status") or {}
        for cs in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
            for field in ("lastState", "state"):
                term = (cs.get(field) or {}).get("terminated") or {}
                if term.get("reason") == "OOMKilled":
                    key = (pod_where(owners, pod), cs.get("name", "?"))
                    pods, restarts, last = hits.get(key, (set(), 0, ""))
                    pods.add(meta(pod).get("name"))
                    hits[key] = (pods, max(restarts, cs.get("restartCount", 0)),
                                 max(last, term.get("finishedAt") or ""))
                    break
    for (where, container), (pods, restarts, last) in hits.items():
        c.add("oomkilled", "high", where,
              "Container %s was OOMKilled in %d pod(s), up to %d restarts%s"
              % (container, len(pods), restarts, ", last " + last if last else ""),
              "The kernel killed it for running out of memory. The next spike does it again and drops in-flight work.",
              "Read kubectl describe pod and the app's memory graph, then raise the limit or fix the growth. " + EXEC_WARNING)


def check_memory_headroom(c, ns, system):
    owners = owner_index(c, ns, system)
    worst, unmeasured = {}, 0
    for pod in c.items("pods", ns, system):
        if (pod.get("status") or {}).get("phase") != "Running":
            continue
        for x in (pod.get("spec") or {}).get("containers") or []:
            raw = ((x.get("resources") or {}).get("limits") or {}).get("memory")
            limit = parse_bytes(raw) if raw is not None else None
            if not limit:
                continue
            used = c.top.get((ns_of(pod), meta(pod).get("name"), x.get("name")))
            if used is None:
                unmeasured += 1
                continue
            key = (pod_where(owners, pod), x.get("name", "?"))
            if used / limit > worst.get(key, (0, ""))[0]:
                worst[key] = (used / limit, raw)
    for (where, container), (ratio, raw) in worst.items():
        if ratio > 0.85:
            c.add("memory-near-limit", "medium", where,
                  "Container %s is using %d%% of its %s memory limit" % (container, round(ratio * 100), raw),
                  "A normal traffic or data spike takes it over the limit and the kernel kills it. This is one sample, not a peak.",
                  "Check the peak over a week in your monitoring, then raise the limit or reduce usage. " + EXEC_WARNING)
    if unmeasured:
        c.skip("memory usage of %d running container(s)" % unmeasured,
               "they have a limit but kubectl top returned no sample for them")


NETPOL_TEST = """Test it yourself in a non-production cluster, in a scratch namespace:
  $ CTX=your-non-production-context
  $ kubectl --context="$CTX" create namespace np-test
  $ kubectl --context="$CTX" -n np-test run server --image=nginx --labels=app=server --port=80 --expose
  $ kubectl --context="$CTX" -n np-test wait --for=condition=Ready pod/server
  $ printf '%s\\n' 'apiVersion: networking.k8s.io/v1' 'kind: NetworkPolicy' 'metadata: {name: deny-all}' 'spec: {podSelector: {}, policyTypes: [Ingress]}' | kubectl --context="$CTX" -n np-test apply -f -
  $ kubectl --context="$CTX" -n np-test run client --rm -i --restart=Never --image=busybox -- wget -qO- -T 5 http://server
If wget prints the nginx page, policies are not enforced. A timeout means they are.
  $ kubectl --context="$CTX" delete namespace np-test"""


def check_netpol(c, ns, system):
    policies = c.items("networkpolicies", ns, system)
    if not policies:
        return
    found, aws_state, odd = [], None, []
    for ds in c.data["daemonsets"]:
        name = meta(ds).get("name", "")
        if (ds.get("status") or {}).get("desiredNumberScheduled") == 0:
            continue
        if name in ENFORCERS:
            found.append(name)
        elif name == "kindnet":
            odd.append("kindnet may or may not enforce policies, depending on its version")
        elif name == "aws-node":
            aws_state = "off"
            for x in (((ds.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []:
                args = (x.get("args") or []) + (x.get("command") or [])
                if "--enable-network-policy=true" in args:
                    aws_state = "on"
    if found:
        return
    if aws_state == "on":
        if c.vpc_cni_config is None:
            c.skip("network policy enforcement by the AWS VPC CNI",
                   "the agent is switched on but the amazon-vpc-cni ConfigMap could not be read")
            return
        if str(c.vpc_cni_config.get("enable-network-policy-controller")).lower() == "true":
            return
        aws_state = "no-controller"
    nodes = c.data["nodes"]
    if not nodes:
        c.skip("network policy enforcement",
               "no known enforcer DaemonSet, but nodes could not be read to rule out a built-in one")
        return
    for n in nodes:
        version = ((n.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion", "")
        if "+k3s" in version or "+rke2" in version:
            odd.append("k3s and RKE2 can enforce policies inside their own process")
        if (meta(n).get("labels") or {}).get("eks.amazonaws.com/compute-type") == "auto":
            odd.append("EKS Auto Mode enforces policies without a DaemonSet, if enabled")
    if odd:
        c.skip("network policy enforcement", "; ".join(sorted(set(odd))), failed=False)
        return
    count = "%d NetworkPolicy object(s) exist" % len(policies)
    if aws_state == "off":
        severity, what = "high", count + ", but the AWS VPC CNI policy agent is off or absent and no other known enforcer was found"
    elif aws_state == "no-controller":
        severity, what = "medium", count + "; the AWS policy agent is on but enable-network-policy-controller is not \"true\" in ConfigMap amazon-vpc-cni"
    else:
        severity, what = "medium", count + ", and no known enforcer was found"
    fix = NETPOL_TEST
    if aws_state == "no-controller":
        # The amazon-vpc-cni Helm chart writes this key; AWS does not say the managed add-on does.
        fix = ("With the managed add-on, first check for PolicyEndpoint objects in the namespaces "
               "that have policies. If they exist, the controller is working and this finding is "
               "wrong:\n  $ %s get policyendpoints -A\n" % c.kubectl() + NETPOL_TEST)
    spaces = sorted({ns_of(p) for p in policies})
    c.add("netpol-not-enforced", severity, "cluster (policies in: %s)" % ", ".join(spaces[:5]),
          what,
          "A policy that nothing enforces changes nothing: traffic you think is blocked may flow. An enforcer this tool does not recognise is possible.",
          fix)


# ---------------------------------------------------------------- images

DENIED = re.compile(r"denied|unauthorized|forbidden|\b40[13]\b|AccessDenied|PERMISSION_DENIED|"
                    r"UnrecognizedClient|ExpiredToken|credential|reauth|login", re.I)
NOT_FOUND = {
    "gcloud": re.compile(r"Image not found"),
    "aws": re.compile(r"\((ImageNotFoundException|RepositoryNotFoundException)\)"),
    "crane": re.compile(r"MANIFEST_UNKNOWN|NAME_UNKNOWN"),
    "docker": re.compile(r"no such manifest|manifest unknown", re.I),
}
ECR = re.compile(r"(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?")


def parse_ref(ref):
    """Split an image reference the way the container runtime reads it."""
    if not re.fullmatch(_REF, ref):
        return None
    name, _, digest = ref.partition("@")
    tag = ""
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        host, repo = parts[0], "/".join(parts[1:])
    else:
        host, repo = "docker.io", name
    if host in ("index.docker.io", "registry-1.docker.io"):
        host = "docker.io"
    if host == "docker.io" and "/" not in repo:
        repo = "library/" + repo
    return host, repo, tag or ("" if digest else "latest"), digest


def is_local(host):
    """localhost, or a literal loopback, link-local or private address. DNS names are not resolved."""
    name = host.lower()
    if name.count(":") == 1:  # host:port, as opposed to a bare IPv6 address
        name = name.split(":")[0]
    name = name.rstrip(".")
    if name == "localhost" or name.endswith(".localhost") or name == "metadata.google.internal":
        return True
    try:
        address = ipaddress.ip_address(socket.inet_aton(name))  # also reads short forms such as 127.1
    except (OSError, ValueError):
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified


def resolve(ref, runner, which):
    """What would a new pull of ref get? Returns (status, digest, detail).

    status is ok, missing or unknown. digest is None when the CLI cannot give a comparable one.
    """
    parsed = parse_ref(ref)
    if not parsed:
        return "unknown", None, "not a plain image reference"
    host, repo, tag, digest = parsed
    if is_local(host):
        return "unknown", None, "registry host is localhost, link-local or private, not contacted"
    full = "%s/%s%s" % (host, repo, "@" + digest if digest else ":" + tag)
    ecr = ECR.fullmatch(host)
    if host.endswith("-docker.pkg.dev") and which("gcloud"):
        tool, argv = "gcloud", ["gcloud", "artifacts", "docker", "images", "describe", full, "--format=json"]
    elif ecr and which("aws"):
        tool = "aws"
        argv = ["aws", "ecr", "describe-images", "--registry-id", ecr.group(1), "--repository-name", repo,
                "--image-ids", "imageDigest=" + digest if digest else "imageTag=" + tag,
                "--region", ecr.group(2), "--output", "json"]
    elif which("crane"):
        tool, argv = "crane", ["crane", "digest", full]
    elif which("docker"):
        tool, argv = "docker", ["docker", "manifest", "inspect", full]
    else:
        return "unknown", None, "no CLI available for this registry (install crane, or gcloud or aws)"
    if not allowed(argv):
        return "unknown", None, "image reference has characters this tool will not pass to " + tool
    code, out, err = runner(argv, 60)
    if code:
        reason = err.replace(full, "").replace(repo, "")
        if not DENIED.search(reason) and NOT_FOUND[tool].search(reason):
            return "missing", None, tool
        return "unknown", None, "%s: %s" % (tool, first_line(err))
    try:
        if tool == "gcloud":
            found = json.loads(out)["image_summary"]["digest"]
        elif tool == "aws":
            found = json.loads(out)["imageDetails"][0]["imageDigest"]
        elif tool == "crane":
            found = out.strip()
        else:
            json.loads(out)  # docker shows per platform manifests, not the digest a tag points at
            return "ok", None, tool
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", found):
            raise ValueError
    except (ValueError, KeyError, IndexError, TypeError):
        return "unknown", None, tool + " answered in an unexpected format"
    return "ok", found, tool


def check_images(c, ns, system, runner, which):
    owners = owner_index(c, ns, system)
    used = {}  # ref -> [(where, running repo digest or None)]
    for pod in live_pods(c.items("pods", ns, system)):
        spec, status = pod.get("spec") or {}, pod.get("status") or {}
        ids = {s.get("name"): s.get("imageID", "") for s in
               (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or [])}
        for x in (spec.get("containers") or []) + (spec.get("initContainers") or []):
            if x.get("image") and x.get("imagePullPolicy") != "Never":
                used.setdefault(x["image"], []).append((pod_where(owners, pod), ids.get(x.get("name"), "")))
    for ref in sorted(used):
        state, digest, detail = resolve(ref, runner, which)
        places = sorted({w for w, _ in used[ref]})
        where = ", ".join(places[:3]) + (" and %d more" % (len(places) - 3) if len(places) > 3 else "")
        if state == "unknown":
            c.skip("image " + ref, detail)
            continue
        if state == "missing":
            c.add("image-missing", "high", where, "Image is not in its registry: " + ref,
                  "Pods run only because a node has it cached. The next reschedule to another node fails with ImagePullBackOff.",
                  "Push the image again or deploy a tag that exists. Confirm with the registry first, and check your registry cleanup rules. Checked with " + detail + ".")
            continue
        host, repo, tag, pinned = parse_ref(ref)
        if pinned:
            continue
        running = set()
        for _, image_id in used[ref]:
            name, at, got = image_id.split("://")[-1].partition("@")
            parsed = parse_ref(name) if at else None
            if parsed and parsed[:2] == (host, repo):
                running.add(got)
        if digest is None or not running:
            c.skip("moved tag for image " + ref,
                   "docker cannot show the digest a tag points at" if digest is None
                   else "the running pods report no repository digest to compare", failed=False)
        elif running - {digest}:
            c.add("image-tag-moved", "medium", where,
                  "Tag %s now points at a different image than the one running" % ref,
                  "The next pod on a fresh node gets other code than its siblings, with no rollout and no record.",
                  "Deploy by digest or by a tag you never overwrite. Registry now: " + digest)


# ---------------------------------------------------------------- run and report

CHECKS = (
    (check_single_replica, "single-replica", ("deployments|statefulsets", "services", "horizontalpodautoscalers?", "nodes?", "pods?", "poddisruptionbudgets?")),
    (check_one_node, "one-node", ("deployments|statefulsets", "pods", "nodes?")),
    (check_no_pdb, "no-pdb", ("deployments|statefulsets", "poddisruptionbudgets")),
    (check_pdb_blocks, "pdb-blocks", ("poddisruptionbudgets", "deployments?", "statefulsets?")),
    (check_pdb_overlap, "pdb-overlap", ("deployments|statefulsets", "poddisruptionbudgets", "pods")),
    (check_readiness, "no-readiness-probe", ("deployments|statefulsets", "services", "daemonsets?")),
    (check_oom, "oomkilled", ("pods",)),
    (check_memory_headroom, "memory-near-limit", ("pods", "top")),
    (check_netpol, "netpol-not-enforced", ("networkpolicies", "daemonsets")),
)


def run_checks(c, ns, system):
    """Needs: a plain name is required, a|b needs one of the two, name? only weakens the answer."""
    for func, check, needs in CHECKS:
        runnable = True
        for need in needs:
            optional = need.endswith("?")
            names = need.rstrip("?").split("|")
            have = [c.top if n == "top" else c.data[n] for n in names]
            gone = [n for n, v in zip(names, have) if v is None]
            if all(v is None for v in have) and not optional:
                c.skip("check " + check, "needs %s, which could not be read" % " or ".join(names))
                runnable = False
                break
            if gone:
                c.skip("part of check " + check, "%s could not be read, so results may be incomplete" % ", ".join(gone))
        if not runnable:
            continue
        try:
            func(c, ns, system)
        except (AttributeError, TypeError, KeyError, ValueError) as e:
            c.skip("check " + check, "stopped on data in an unexpected shape (%s)" % e.__class__.__name__)


def nothing_read(c):
    return all(c.data[r] is None for r in RESOURCES if r not in ("services", "nodes", "horizontalpodautoscalers"))


def report(c, demo):
    findings = sorted(c.findings, key=lambda f: (-SEVERITY[f["severity"]], f["check"], f["where"]))
    return {"tool": TOOL, "version": VERSION, "demo": demo, "findings": findings,
            "not_checked": c.not_checked}


def render(result, scope, color):
    def wrap(text, indent, first=None):
        return textwrap.fill(text, 80, initial_indent=indent if first is None else first,
                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False)

    codes = {"high": "31;1", "medium": "33;1", "low": "36"}
    out = []
    if result["demo"]:
        out.append("DEMO DATA. Nothing was read from any cluster or registry.")
    out.append(wrap(scope, ""))
    for f in result["findings"]:
        label = f["severity"].upper()
        if color:
            label = "\033[%sm%s\033[0m" % (codes[f["severity"]], label)
        out.append("")
        out.append("%s  %s" % (label, f["check"]))
        # cluster names live here: wrapped lines hang deeper than "  Fix:" so none can pose as one
        out.append(wrap(f["where"], "    ", "  "))
        out.append(wrap(f["what"], "    ", "  "))
        out.append(wrap(f["why"], "       ", "  Why: "))
        lines = f["fix"].split("\n")
        out.append(wrap(lines[0], "       ", "  Fix: "))
        for line in lines[1:]:
            # Commands stay on one line so they can be copied.
            out.append("     " + line if line.startswith("  $") else wrap(line, "       "))
    if result["not_checked"]:
        out.append("")
        out.append("NOT CHECKED (these are not passes)")
        for n in result["not_checked"]:
            out.append(wrap("%s: %s" % (n["what"], n["reason"]), "    ", "  - "))
    counts = [sum(f["severity"] == s for f in result["findings"]) for s in ("high", "medium", "low")]
    out.append("")
    out.append("%d findings: %d high, %d medium, %d low. %d not checked."
               % (len(result["findings"]), counts[0], counts[1], counts[2], len(result["not_checked"])))
    return "\n".join(out)


def parse_args(argv):
    p = argparse.ArgumentParser(prog=TOOL + ".py", description="Find Kubernetes workloads that look healthy and will not survive the next drain, spot reclaim or memory spike. Read-only.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--demo", action="store_true", help="run on built-in fake data")
    src.add_argument("--from-dir", metavar="DIR", help="audit saved kubectl output instead of a cluster")
    p.add_argument("--context", help="kubeconfig context to read (default: the current one)")
    p.add_argument("-n", "--namespace", help="only this namespace")
    p.add_argument("--include-system", action="store_true", help="also report on system namespaces")
    p.add_argument("--check-images", action="store_true",
                   help="ask each registry whether running images still exist, using gcloud, aws, crane or docker; "
                        "this contacts registries named by the cluster (localhost and private addresses are skipped)")
    p.add_argument("--json", action="store_true", help="print one JSON object")
    p.add_argument("--fail-on", choices=("high", "medium", "low"),
                   help="exit 1 on a finding at or above this, 3 if none but something could not be checked")
    p.add_argument("--version", action="version", version=VERSION)
    args = p.parse_args(argv)
    if args.namespace and not re.fullmatch(_NS, args.namespace):
        p.error("not a valid namespace name")
    return args


def audit(args, runner=run, which=shutil.which):
    """Returns (result, scope line, could_run, something_failed)."""
    c = Cluster()
    ns, system = args.namespace, args.include_system
    if args.demo:
        runner, which = demo_runner, lambda name: name
        context = "demo"
        read_live(c, context, ns, runner)
        source = "Context: demo (built-in fake data)."
    elif args.from_dir:
        read_dir(c, args.from_dir, ns)
        source = "Reading saved files in %s." % clean(args.from_dir)
    else:
        context = args.context
        if not context:
            code, out, err = runner(["kubectl", "config", "current-context"])
            context = out.strip()
            if code or not context:
                c.skip("cluster", "no context: " + first_line(err))
                return report(c, False), "Could not find a kubectl context.", False, True
        c.context = context
        source = "Context: %s." % clean(context)
        print("About to read kubectl context: " + clean(context), file=sys.stderr)
        read_live(c, context, ns, runner)
    if ns:
        source += " Namespace: %s." % ns
    elif system:
        source += " All namespaces, system ones included."
    else:
        source += " System namespaces (kube-system and similar) are skipped; use --include-system."
    # An empty answer for -n usually means a mistyped name, which must not read as clean.
    missing = bool(ns) and not any(c.items(r, ns) for r in RESOURCES if r not in CLUSTER_SCOPED)
    if missing:
        c.skip("namespace " + ns, "not found, or nothing in it: no object was read from it, check the name")
    run_checks(c, ns, system)
    if args.check_images or args.demo:
        if c.data["pods"] is None:
            c.skip("images", "pods could not be read")
        else:
            try:
                check_images(c, ns, system, runner, which)
            except (AttributeError, TypeError, KeyError, ValueError) as e:
                c.skip("images", "stopped on data in an unexpected shape (%s)" % e.__class__.__name__)
    else:
        c.skip("images still present in their registry", "off by default, add --check-images", failed=False)
    return report(c, args.demo), source, not (missing or nothing_read(c)), c.failed


def main(argv=None):
    args = parse_args(argv)
    result, scope, ran, failed = audit(args)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render(result, scope, sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    if not ran:
        print("Nothing could be checked.", file=sys.stderr)
        return 2
    if args.fail_on and any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on] for f in result["findings"]):
        return 1
    if args.fail_on and failed:
        return 3
    return 0


# ---------------------------------------------------------------- demo data

def _demo():
    def digest(ch):
        return "sha256:" + ch * 64

    registry = "europe-docker.pkg.dev/demo-project/apps/"
    ecr = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/"

    def obj(name, spec=None, status=None, labels=None, ns="shop"):
        return {"metadata": {"name": name, "namespace": ns, "labels": labels or {}},
                "spec": spec or {}, "status": status or {}}

    def workload(name, replicas, image, probe=True, limit="512Mi"):
        box = {"name": "app", "image": image, "ports": [{"containerPort": 8080}],
               "resources": {"limits": {"memory": limit}}}
        if probe:
            box["readinessProbe"] = {"httpGet": {"path": "/ready", "port": 8080}}
        return obj(name, {"replicas": replicas, "selector": {"matchLabels": {"app": name}},
                          "template": {"metadata": {"labels": {"app": name}},
                                       "spec": {"containers": [box]}}})

    def pods(w, nodes, ran=None, oom=False):
        name = w["metadata"]["name"]
        box = w["spec"]["template"]["spec"]["containers"][0]
        repo = box["image"].rsplit(":", 1)[0]
        out = []
        for i, node in enumerate(nodes):
            cs = {"name": "app", "restartCount": 0,
                  "imageID": repo + "@" + (ran or digest("a"))}
            if oom:
                cs["restartCount"] = 7
                cs["lastState"] = {"terminated": {"reason": "OOMKilled", "exitCode": 137,
                                                  "finishedAt": "2026-01-15T03:12:00Z"}}
            out.append(obj("%s-%d" % (name, i), {"nodeName": node, "containers": [box]},
                           {"phase": "Running", "containerStatuses": [cs]}, {"app": name}))
        return out

    web = workload("web", 3, registry + "web:1.4.0")
    checkout = workload("checkout", 1, registry + "checkout:2.0.1", probe=False)
    api = workload("api", 3, ecr + "api:3.1.0")
    worker = workload("worker", 2, registry + "worker:latest")
    cache = workload("cache", 2, ecr + "cache:7.2", limit="256Mi")
    search = workload("search", 2, registry + "search:0.9", limit="1Gi")
    deployments = [web, checkout, api, worker, cache, search]
    allpods = (pods(web, ["node-a", "node-b", "node-c"]) + pods(checkout, ["node-spot"])
               + pods(api, ["node-a"] * 3) + pods(worker, ["node-a", "node-b"])
               + pods(cache, ["node-a", "node-b"], oom=True) + pods(search, ["node-b", "node-c"]))

    def pdb(name, app, spec, allowed_now, expected):
        spec = dict(spec, selector={"matchLabels": {"app": app}})
        return obj(name, spec, {"disruptionsAllowed": allowed_now, "expectedPods": expected})

    nodes = [{"metadata": {"name": n, "labels": lab}, "status": {"nodeInfo": {"kubeletVersion": "v1.34.1"}}}
             for n, lab in (("node-a", {}), ("node-b", {}), ("node-c", {}),
                            ("node-spot", {"eks.amazonaws.com/capacityType": "SPOT"}))]
    aws_node = obj("aws-node", {"template": {"spec": {"containers": [
        {"name": "aws-node"},
        {"name": "aws-eks-nodeagent", "args": ["--enable-network-policy=false"]}]}}},
        {"desiredNumberScheduled": 4}, ns="kube-system")
    lists = {
        "pods": allpods,
        "deployments": deployments,
        "statefulsets": [],
        "daemonsets": [aws_node],
        "services": [obj(n, {"selector": {"app": n}, "ports": [{"port": 80, "targetPort": 8080}]})
                     for n in ("web", "checkout", "api")],
        "horizontalpodautoscalers": [],
        "poddisruptionbudgets": [
            pdb("web", "web", {"maxUnavailable": 1}, 1, 3),
            pdb("worker", "worker", {"maxUnavailable": 0}, 0, 2),
            pdb("cache", "cache", {"maxUnavailable": 1}, 1, 2),
            pdb("cache-old", "cache", {"minAvailable": 1}, 1, 2),
            pdb("search", "search", {"maxUnavailable": 1}, 1, 2)],
        "networkpolicies": [obj("default-deny", {"podSelector": {}, "policyTypes": ["Ingress"]})],
        "nodes": nodes,
    }
    used = {p["metadata"]["name"]: "200Mi" for p in allpods}
    used.update({"search-0": "980Mi", "search-1": "610Mi", "cache-0": "120Mi", "cache-1": "118Mi"})
    top = "NAMESPACE POD NAME CPU(cores) MEMORY(bytes)\n" + "".join(
        "shop %s app 5m %s\n" % kv for kv in sorted(used.items()))
    missing = {ecr.split("/")[0] + "/api:3.1.0"}
    moved = {registry + "worker:latest": digest("b")}
    return lists, top, missing, moved, digest("a")


def demo_runner(argv, timeout=0):
    lists, top, missing, moved, same = _demo()
    if argv[0] == "kubectl" and "top" in argv:
        return 0, top, ""
    if argv[0] == "kubectl" and "configmap" in argv:
        return 0, json.dumps({"data": {"enable-network-policy-controller": "false"}}), ""
    if argv[0] == "kubectl":
        return 0, json.dumps({"kind": "List", "items": lists[argv[3]]}), ""
    if argv[0] == "aws":
        ref = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/%s:%s" % (argv[6], argv[8].split("=")[1])
        if ref in missing:
            return 254, "", "An error occurred (ImageNotFoundException) when calling the DescribeImages operation"
        return 0, json.dumps({"imageDetails": [{"imageDigest": same}]}), ""
    return 0, json.dumps({"image_summary": {"digest": moved.get(argv[5], same)}}), ""


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
