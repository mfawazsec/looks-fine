"""Offline tests. No cluster, no registry, no network.

Fixture shapes follow `kubectl get <resource> -o json` (a List of API objects as described in the
Kubernetes API reference), `kubectl top pod --containers` (columns from kubectl's
pkg/metricsutil/metrics_printer.go), `aws ecr describe-images` (AWS CLI reference),
`gcloud artifacts docker images describe --format=json` (the Cloud SDK's docker_util.py),
and the error strings in go-containerregistry and the Docker CLI.
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "k8s-weak-spots.py")
spec = importlib.util.spec_from_file_location("weak_spots", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
AR = "europe-docker.pkg.dev/demo-project/apps/web:1.0"


def obj(name, spec_=None, status=None, labels=None, ns="shop"):
    return {"metadata": {"name": name, "namespace": ns, "labels": labels or {}},
            "spec": spec_ or {}, "status": status or {}}


def box(**kw):
    c = {"name": "app", "image": AR, "ports": [{"containerPort": 8080}],
         "readinessProbe": {"tcpSocket": {"port": 8080}}}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def deploy(replicas=2, container=None, name="web"):
    return obj(name, {"replicas": replicas, "selector": {"matchLabels": {"app": name}},
                      "template": {"metadata": {"labels": {"app": name}},
                                   "spec": {"containers": [container or box()]}}})


def pod(i=0, node="n1", status=None, container=None, name="web"):
    st = {"phase": "Running", "containerStatuses": [{"name": "app", "imageID": AR.split(":")[0] + "@" + A}]}
    st.update(status or {})
    return obj("%s-%d" % (name, i), {"nodeName": node, "containers": [container or box()]}, st, {"app": name})


def node(name, labels=None, version="v1.34.1"):
    return {"metadata": {"name": name, "labels": labels or {}},
            "status": {"nodeInfo": {"kubeletVersion": version}}}


def service(name="web", target=8080):
    return obj(name, {"selector": {"app": name}, "ports": [{"port": 80, "targetPort": target}]})


def pdb(spec_, expected=2, allowed=1, name="web", app="web"):
    return obj(name, dict(spec_, selector={"matchLabels": {"app": app}}),
               {"expectedPods": expected, "disruptionsAllowed": allowed})


def hpa(low, high):
    return obj("web", {"minReplicas": low, "maxReplicas": high,
                       "scaleTargetRef": {"kind": "Deployment", "name": "web"}})


def daemonset(name, args=None):
    containers = [{"name": "aws-eks-nodeagent", "args": args}] if args else [{"name": name}]
    return obj(name, {"template": {"spec": {"containers": containers}}},
               {"desiredNumberScheduled": 2}, ns="kube-system")


POLICY = obj("deny", {"podSelector": {}})
TOP_HEAD = "NAMESPACE   POD     NAME   CPU(cores)   MEMORY(bytes)\n"


def base():
    """A healthy cluster: nothing here may be flagged."""
    return {"pods": [pod(0, "n1"), pod(1, "n2")], "deployments": [deploy()], "statefulsets": [],
            "daemonsets": [daemonset("anetd")], "services": [service()], "horizontalpodautoscalers": [],
            "poddisruptionbudgets": [pdb({"maxUnavailable": 1})], "networkpolicies": [POLICY],
            "nodes": [node("n1"), node("n2")]}


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, content):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as fh:
            fh.write(content if isinstance(content, str) else json.dumps({"kind": "List", "items": content}))

    def audit(self, data=None, top=TOP_HEAD, argv=(), runner=None, which=lambda n: None, **changes):
        data = dict(base() if data is None else data, **changes)
        for res, items in data.items():
            if items is not None:
                self.write(res + ".json", items)
        if top is not None:
            self.write("top.txt", top)
        args = tool.parse_args(["--from-dir", self.dir] + list(argv))

        def refuse(cmd, timeout=0):
            raise AssertionError("unexpected command %r" % cmd)
        return tool.audit(args, runner=runner or refuse, which=which)[0]

    def found(self, check, **kw):
        return [f for f in self.audit(**kw)["findings"] if f["check"] == check]

    def skipped(self, result):
        return " | ".join("%s: %s" % (n["what"], n["reason"]) for n in result["not_checked"])


class Healthy(Case):
    def test_healthy_cluster_has_no_findings(self):
        self.assertEqual(self.audit()["findings"], [])


class SingleReplica(Case):
    one = {"deployments": [deploy(1)], "pods": [pod(0)], "poddisruptionbudgets": []}

    def test_flagged(self):
        f = self.found("single-replica", **self.one)
        self.assertEqual([x["severity"] for x in f], ["medium"])
        self.assertIn("allows the eviction or blocks the drain", f[0]["why"])

    def test_no_service_not_flagged(self):
        self.assertEqual(self.found("single-replica", services=[], **self.one), [])

    def test_two_replicas_not_flagged(self):
        self.assertEqual(self.found("single-replica"), [])

    def test_hpa(self):
        self.assertEqual(self.found("single-replica", horizontalpodautoscalers=[hpa(1, 5)])[0]["severity"], "low")
        self.assertEqual(self.found("single-replica", horizontalpodautoscalers=[hpa(1, 1)])[0]["severity"], "medium")
        self.assertEqual(self.found("single-replica", horizontalpodautoscalers=[hpa(2, 5)]), [])

    def test_every_spot_label_raises_severity(self):
        for label, value in (("cloud.google.com/gke-spot", "true"), ("cloud.google.com/gke-preemptible", "true"),
                             ("eks.amazonaws.com/capacityType", "SPOT"), ("karpenter.sh/capacity-type", "spot"),
                             ("kubernetes.azure.com/scalesetpriority", "spot")):
            f = self.found("single-replica", nodes=[node("n1", {label: value})], **self.one)
            self.assertEqual(f[0]["severity"], "high", label)
        f = self.found("single-replica", nodes=[node("n1", {"eks.amazonaws.com/capacityType": "ON_DEMAND"})], **self.one)
        self.assertEqual(f[0]["severity"], "medium")

    def test_pdb_wording(self):
        allows = self.found("single-replica", deployments=[deploy(1)], poddisruptionbudgets=[pdb({"maxUnavailable": "50%"}, 1)])
        self.assertIn("allows the eviction", allows[0]["why"])
        blocks = self.found("single-replica", deployments=[deploy(1)], poddisruptionbudgets=[pdb({"minAvailable": 1}, 1, 0)])
        self.assertIn("blocks node drains", blocks[0]["why"])


class Placement(Case):
    def test_all_on_one_node(self):
        f = self.found("one-node", pods=[pod(0, "n1"), pod(1, "n1")])
        self.assertEqual([x["severity"] for x in f], ["medium"])

    def test_spread_not_flagged(self):
        self.assertEqual(self.found("one-node"), [])

    def test_no_pdb(self):
        self.assertEqual(len(self.found("no-pdb", poddisruptionbudgets=[])), 1)

    def test_pdb_present_not_flagged(self):
        self.assertEqual(self.found("no-pdb"), [])

    def test_pdb_blocks(self):
        for rule, n in (({"maxUnavailable": 0}, 2), ({"maxUnavailable": "0%"}, 2), ({"minAvailable": "100%"}, 2),
                        ({"minAvailable": 2}, 2), ({"minAvailable": "90%"}, 5)):
            f = self.found("pdb-blocks", poddisruptionbudgets=[pdb(rule, n, 0)])
            self.assertEqual([x["severity"] for x in f], ["high"], rule)

    def test_pdb_that_allows_not_flagged(self):
        for rule, n in (({"maxUnavailable": 1}, 2), ({"maxUnavailable": "1%"}, 2), ({"minAvailable": 1}, 2),
                        ({"minAvailable": "50%"}, 2), ({"minAvailable": "75%"}, 4)):
            self.assertEqual(self.found("pdb-blocks", poddisruptionbudgets=[pdb(rule, n)]), [], rule)

    def test_pdb_currently_blocking(self):
        f = self.found("pdb-blocks", poddisruptionbudgets=[pdb({"maxUnavailable": 1}, 2, 0)])
        self.assertEqual([x["severity"] for x in f], ["medium"])

    def test_overlap(self):
        two = [pdb({"maxUnavailable": 1}), pdb({"minAvailable": 1}, name="old")]
        self.assertEqual(len(self.found("pdb-overlap", poddisruptionbudgets=two)), 1)

    def test_two_budgets_for_different_apps_not_flagged(self):
        two = [pdb({"maxUnavailable": 1}), pdb({"minAvailable": 1}, name="other", app="other")]
        self.assertEqual(self.found("pdb-overlap", poddisruptionbudgets=two), [])


class Readiness(Case):
    def test_missing(self):
        self.assertEqual(len(self.found("no-readiness-probe", deployments=[deploy(2, box(readinessProbe=None))])), 1)

    def test_readiness_without_liveness_not_flagged(self):
        self.assertEqual(self.found("no-readiness-probe"), [])

    def test_no_service_not_flagged(self):
        self.assertEqual(self.found("no-readiness-probe", services=[],
                                    deployments=[deploy(2, box(readinessProbe=None))]), [])

    def test_sidecar_on_another_port_not_flagged(self):
        d = deploy()
        d["spec"]["template"]["spec"]["containers"].append({"name": "sidecar", "image": AR})
        self.assertEqual(self.found("no-readiness-probe", deployments=[d]), [])


class Memory(Case):
    def oom(self, reason):
        status = {"containerStatuses": [{"name": "app", "restartCount": 3,
                  "lastState": {"terminated": {"reason": reason, "exitCode": 137}}}]}
        return self.found("oomkilled", pods=[pod(0, "n1", status)])

    def test_oomkilled(self):
        self.assertEqual([x["severity"] for x in self.oom("OOMKilled")], ["high"])

    def test_exit_137_alone_not_flagged(self):
        self.assertEqual(self.oom("Error"), [])

    def near(self, used):
        limited = box(resources={"limits": {"memory": "1000Mi"}})
        top = TOP_HEAD + "shop web-0 app 1m %s\n" % used
        return self.found("memory-near-limit", pods=[pod(0, container=limited)], top=top)

    def test_near_limit(self):
        f = self.near("860Mi")
        self.assertIn("kubectl exec", f[0]["fix"])

    def test_just_under_not_flagged(self):
        self.assertEqual(self.near("850Mi"), [])

    def test_missing_sample_is_not_a_pass(self):
        limited = box(resources={"limits": {"memory": "1Gi"}})
        r = self.audit(pods=[pod(0, container=limited)])
        self.assertIn("no sample", self.skipped(r))

    def test_no_top(self):
        r = self.audit(top=None)
        self.assertIn("memory-near-limit", self.skipped(r))


class NetworkPolicy(Case):
    def netpol(self, **kw):
        return self.found("netpol-not-enforced", **kw)

    def test_no_enforcer(self):
        f = self.netpol(daemonsets=[daemonset("kube-proxy")])
        self.assertIn("no known enforcer", f[0]["what"])
        self.assertIn('kubectl --context="$CTX" create namespace np-test', f[0]["fix"])

    def test_enforcers_not_flagged(self):
        for name in tool.ENFORCERS:
            self.assertEqual(self.netpol(daemonsets=[daemonset(name)]), [], name)

    def test_no_policies_not_flagged(self):
        self.assertEqual(self.netpol(daemonsets=[], networkpolicies=[]), [])

    def test_aws_agent(self):
        off = [daemonset("aws-node", ["--enable-network-policy=false"])]
        on = [daemonset("aws-node", ["--enable-network-policy=true"])]
        self.assertEqual(self.netpol(daemonsets=off)[0]["severity"], "high")
        r = self.audit(daemonsets=on)
        self.assertIn("ConfigMap could not be read", self.skipped(r))
        self.write("configmap-amazon-vpc-cni.json", json.dumps({"data": {"enable-network-policy-controller": "true"}}))
        self.assertEqual(self.netpol(daemonsets=on), [])
        self.write("configmap-amazon-vpc-cni.json", json.dumps({"data": {}}))
        no_controller = self.netpol(daemonsets=on)[0]
        self.assertEqual(no_controller["severity"], "medium")
        self.assertIn("kubectl get policyendpoints -A", no_controller["fix"])
        self.assertNotIn("policyendpoints", self.netpol(daemonsets=off)[0]["fix"])
        self.assertEqual(self.netpol(daemonsets=off + [daemonset("calico-node")]), [])

    def test_cannot_tell(self):
        for change in ({"nodes": [node("n1", version="v1.34.1+k3s1")]},
                       {"nodes": [node("n1", {"eks.amazonaws.com/compute-type": "auto"})]},
                       {"daemonsets": [daemonset("kindnet")]}, {"nodes": []}):
            r = self.audit(**dict({"daemonsets": []}, **change))
            self.assertEqual([f for f in r["findings"] if f["check"] == "netpol-not-enforced"], [], change)
            self.assertIn("network policy enforcement", self.skipped(r), change)


class Images(Case):
    def run_images(self, code=0, out="", err="", image=AR, image_id=None, cli="gcloud"):
        calls = []

        def runner(argv, timeout=0):
            calls.append(argv)
            return code, out, err
        c = box(image=image)
        repo = image.split("@")[0].rsplit(":", 1)[0]
        status = {"containerStatuses": [{"name": "app", "imageID": image_id or repo + "@" + A}]}
        r = self.audit(pods=[pod(0, status=status, container=c)], argv=["--check-images"],
                       runner=runner, which=lambda n: n if n == cli else None)
        return r, calls, [f["check"] for f in r["findings"] if f["check"].startswith("image")]

    def gc(self, digest):
        return json.dumps({"image_summary": {"digest": digest}})

    def test_missing(self):
        _, calls, found = self.run_images(1, err="ERROR: (gcloud.artifacts.docker.images.describe) Image not found.")
        self.assertEqual(found, ["image-missing"])
        self.assertEqual(calls[0][:5], ["gcloud", "artifacts", "docker", "images", "describe"])

    def test_present_and_same_not_flagged(self):
        self.assertEqual(self.run_images(out=self.gc(A))[2], [])

    def test_auth_and_network_errors_are_not_findings(self):
        for err in ("ERROR: PERMISSION_DENIED: Permission denied", "ERROR: Reauthentication failed",
                    "dial tcp: lookup registry: no such host", "unexpected EOF"):
            r, _, found = self.run_images(1, err=err)
            self.assertEqual(found, [], err)
            self.assertIn("image " + AR, self.skipped(r))

    def test_moved_tag(self):
        self.assertEqual(self.run_images(out=self.gc(B))[2], ["image-tag-moved"])

    def test_pinned_digest_is_never_moved(self):
        self.assertEqual(self.run_images(out=self.gc(B), image=AR.split(":")[0] + "@" + A)[2], [])

    def test_no_repo_digest_to_compare(self):
        r, _, found = self.run_images(out=self.gc(B), image_id=A)
        self.assertEqual(found, [])
        self.assertIn("moved tag", self.skipped(r))

    def test_ecr(self):
        image = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/login-service:1"
        err = "An error occurred (ImageNotFoundException) when calling: not in repository 'login-service'"
        _, calls, found = self.run_images(254, err=err, image=image, cli="aws")
        self.assertEqual(found, ["image-missing"])
        self.assertIn("imageTag=1", calls[0])
        out = json.dumps({"imageDetails": [{"imageDigest": B}]})
        self.assertEqual(self.run_images(out=out, image=image, cli="aws")[2], ["image-tag-moved"])
        self.assertEqual(self.run_images(254, err="An error occurred (AccessDeniedException)", image=image, cli="aws")[2], [])

    def test_crane(self):
        self.assertEqual(self.run_images(1, err="GET https://r/v2/x: MANIFEST_UNKNOWN: manifest unknown", image="nginx:9", cli="crane")[2], ["image-missing"])
        self.assertEqual(self.run_images(1, err="UNAUTHORIZED: authentication required", image="nginx:9", cli="crane")[2], [])
        self.assertEqual(self.run_images(out=B + "\n", image="nginx", cli="crane")[2], ["image-tag-moved"])

    def test_docker_cannot_compare_digests(self):
        r, calls, found = self.run_images(out="{}", image="nginx", cli="docker")
        self.assertEqual(found, [])
        self.assertEqual(calls[0], ["docker", "manifest", "inspect", "docker.io/library/nginx:latest"])
        self.assertIn("moved tag", self.skipped(r))

    def test_no_cli(self):
        r, calls, found = self.run_images(cli="none")
        self.assertEqual((calls, found), ([], []))
        self.assertIn("no CLI", self.skipped(r))

    def test_hostile_reference_reaches_no_cli(self):
        for image in ("--help", "a b", "x;rm -rf /", "$(id)"):
            self.assertEqual(self.run_images(image=image, cli="crane")[1], [], image)

    def test_off_by_default(self):
        r = self.audit()
        self.assertIn("--check-images", self.skipped(r))


class Gate(unittest.TestCase):
    def test_writes_and_secrets_refused(self):
        # No process can start here, even if the gate is broken.
        patcher = mock.patch.object(tool.subprocess, "run", side_effect=AssertionError("a process was started"))
        patcher.start()
        self.addCleanup(patcher.stop)
        for argv in (["kubectl", "--context=x", "delete", "pods", "-A"],
                     ["kubectl", "--context=x", "get", "secrets", "-A", "-o", "json"],
                     ["kubectl", "--context=x", "get", "pods,secrets", "-A", "-o", "json"],
                     ["kubectl", "--context=x", "apply", "-f", "-"],
                     ["kubectl", "--context=x", "exec", "p", "--", "sh"],
                     ["kubectl", "--context=x", "get", "configmap", "other", "-n", "kube-system", "-o", "json"],
                     ["crane", "delete", "r/i:1"], ["docker", "rm", "x"],
                     ["aws", "ecr", "batch-delete-image"], ["gcloud", "artifacts", "docker", "images", "delete", "x"]):
            with self.assertRaises(ValueError, msg=argv):
                tool.run(argv)


class CommandLine(Case):
    """Runs the real script as a subprocess, with a stub kubectl first on PATH."""

    def stub(self, deny=(), data=None, extra=None):
        data = data or base()
        data.update(extra or {})
        for res, items in data.items():
            self.write(res + ".json", items)
        lines = ["#!%s" % sys.executable, "import os, sys", "a = sys.argv[1:]",
                 "open(os.path.join(%r, 'calls'), 'a').write(' '.join(a) + '\\n')" % self.dir,
                 "if 'current-context' in a: print('stub'); sys.exit()",
                 "res = 'top' if 'top' in a else a[2]",
                 "if res in %r: sys.exit('Error from server (Forbidden): %%s is forbidden' %% res)" % (tuple(deny),),
                 "if res == 'top': sys.exit()",
                 "print(open(os.path.join(%r, res + '.json')).read())" % self.dir]
        path = os.path.join(self.dir, "kubectl")
        self.write("kubectl", "\n".join(lines) + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)

    def cli(self, *args):
        env = dict(os.environ, PATH=self.dir)
        return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True,
                              universal_newlines=True, env=env, timeout=60)

    def test_json_alone_on_stdout_and_context_announced(self):
        self.stub()
        p = self.cli("--json")
        out = json.loads(p.stdout)
        self.assertEqual(sorted(out), ["demo", "findings", "not_checked", "tool", "version"])
        self.assertIn("About to read kubectl context: stub", p.stderr)
        with open(os.path.join(self.dir, "calls")) as fh:
            for line in fh.read().splitlines():
                self.assertTrue(tool.allowed(["kubectl"] + line.split()), line)

    def test_permission_error_is_not_checked(self):
        self.stub(deny=["poddisruptionbudgets"])
        p = self.cli("--json")
        out = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0)
        self.assertIn("Forbidden", self.skipped(out))
        self.assertIn("check no-pdb", self.skipped(out))
        self.assertNotIn("no-pdb", [f["check"] for f in out["findings"]])

    def test_exit_codes(self):
        self.stub(extra={"poddisruptionbudgets": []})  # one low finding
        self.assertEqual(self.cli().returncode, 0)
        self.assertEqual(self.cli("--fail-on", "low").returncode, 1)
        self.assertEqual(self.cli("--fail-on", "medium").returncode, 0)
        self.stub(deny=tool.RESOURCES + ("top",))
        self.assertEqual(self.cli().returncode, 2)

    def test_no_kubectl_exits_2(self):
        p = self.cli("--json")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["findings"], [])

    def test_empty_directory_exits_2(self):
        self.assertEqual(self.cli("--from-dir", self.dir).returncode, 2)

    def test_demo_needs_nothing_and_shows_every_check(self):
        p = self.cli("--demo", "--json")
        out = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(out["demo"])
        self.assertEqual({f["check"] for f in out["findings"]},
                         {c[1] for c in tool.CHECKS} | {"image-missing", "image-tag-moved"})
        self.assertNotIn("Deployment/web", p.stdout)
        self.assertIn("DEMO DATA", self.cli("--demo").stdout)

    def test_text_fits_80_columns_without_colour(self):
        out = self.cli("--demo").stdout
        self.assertNotIn("\033", out)
        long_lines = [ln for ln in out.splitlines()
                      if len(ln) > 80 and "$ " not in ln and "sha256:" not in ln]
        self.assertEqual(long_lines, [])


class Hardening(Case):
    def live(self, data, context="prod a", argv=()):
        def runner(cmd, timeout=0):
            if "top" in cmd:
                return 0, TOP_HEAD, ""
            return 0, json.dumps({"kind": "List", "items": data[cmd[3]]}), ""
        return tool.audit(tool.parse_args(["--context", context] + list(argv)), runner=runner,
                          which=lambda n: None)

    def test_printed_kubectl_commands_carry_the_context(self):
        data = dict(base(), poddisruptionbudgets=[], daemonsets=[daemonset("kube-proxy")])
        with contextlib.redirect_stderr(io.StringIO()):
            result = self.live(data)[0]
        fix = {f["check"]: f["fix"] for f in result["findings"]}["no-pdb"]
        self.assertIn("\n  $ kubectl --context='prod a' create poddisruptionbudget web -n shop", fix)
        data["poddisruptionbudgets"] = [pdb({"maxUnavailable": 0})]
        with contextlib.redirect_stderr(io.StringIO()):
            result = self.live(data)[0]
        fix = {f["check"]: f["fix"] for f in result["findings"]}["pdb-blocks"]
        self.assertIn("\n  $ kubectl --context='prod a' get pdb web -n shop -o yaml", fix)

    def test_cluster_text_cannot_start_a_fix_line(self):
        d = deploy(1, box(readinessProbe=None, name="c" + " " * 6 + "A" * 70 + " Fix: run-this"))
        text = tool.render(self.audit(deployments=[d], pods=[]), "scope", False)
        self.assertNotIn("   " * 2 + "A", text)
        self.assertEqual([ln for ln in text.splitlines() if ln.startswith("  Fix: run-this")], [])
        self.assertEqual(tool.clean("a \u00a0\u3000  b"), "a b")

    def test_mistyped_namespace_is_not_clean(self):
        with contextlib.redirect_stderr(io.StringIO()):
            result, _, ran, failed = self.live(base(), argv=["-n", "shpo"])
        self.assertEqual((ran, failed), (False, True))
        self.assertIn("namespace shpo: not found", self.skipped(result))

    def test_exit_3_only_with_fail_on_and_a_failed_read(self):
        self.write("poddisruptionbudgets.json", [])
        for res, items in base().items():
            if res != "poddisruptionbudgets":
                self.write(res + ".json", items)
        self.write("top.txt", TOP_HEAD)

        def code(*argv):
            with contextlib.redirect_stdout(io.StringIO()):
                return tool.main(["--from-dir", self.dir] + list(argv))
        self.assertEqual(code("--fail-on", "medium"), 0)  # only known limits are not checked
        os.remove(os.path.join(self.dir, "nodes.json"))
        self.assertEqual(code(), 0)
        self.assertEqual(code("--fail-on", "medium"), 3)
        self.assertEqual(code("--fail-on", "low"), 1)

    def test_local_registries_are_not_contacted(self):
        def never(cmd, timeout=0):
            raise AssertionError("contacted %r" % cmd)
        for host in ("localhost:5000", "a.localhost", "127.0.0.1", "127.1", "10.0.0.5:8080", "192.168.1.9",
                     "172.16.0.1", "169.254.169.254", "0.0.0.0", "metadata.google.internal", "fe80::1"):
            state, _, why = tool.resolve(host + "/x/y:1", never, lambda n: n)
            self.assertEqual((state, "not contacted" in why), ("unknown", True), host)
        for host in ("8.8.8.8", "registry.example.com", "europe-docker.pkg.dev"):
            self.assertFalse(tool.is_local(host), host)

    def test_help_says_what_check_images_contacts(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(out):
            tool.parse_args(["--help"])
        text = " ".join(out.getvalue().split())
        self.assertIn("contacts registries named by the cluster", text)
        self.assertIn("3 if none but something could not be checked", text)


class Input(Case):
    def test_control_and_bidi_characters_stripped(self):
        evil = "web\x1b[31m\u202e\u200b\nHIGH  fake"
        d = deploy(1, box(readinessProbe=None))
        d["metadata"]["name"] = evil
        r = self.audit(deployments=[d], pods=[])
        self.assertTrue(r["findings"])
        text = tool.render(r, "scope", False)
        for bad in ("\x1b", "\u202e", "\u200b", "\nHIGH  fake"):
            self.assertNotIn(bad, text)
            self.assertNotIn(bad, "".join(f["where"] for f in r["findings"]))

    def test_truncated_and_unparseable_files(self):
        self.write("services.json", "{not json")
        self.write("nodes.json", json.dumps({"items": [], "metadata": {"continue": "abc"}}))
        r = self.audit(services=None, nodes=None)
        self.assertIn("not a JSON list", self.skipped(r))
        self.assertIn("truncated", self.skipped(r))

    def test_missing_file_is_not_checked(self):
        r = self.audit(poddisruptionbudgets=None)
        self.assertIn("no poddisruptionbudgets.json", self.skipped(r))
        self.assertEqual(r["findings"], [])

    def test_odd_shapes_do_not_crash(self):
        r = self.audit(deployments=[{"metadata": "x", "spec": []}])
        self.assertIn("unexpected shape", self.skipped(r))

    def test_system_namespaces_skipped_unless_asked(self):
        d = deploy(1)
        d["metadata"]["namespace"] = "kube-system"
        s = service()
        s["metadata"]["namespace"] = "kube-system"
        kw = {"deployments": [d], "services": [s], "pods": []}
        self.assertEqual(self.found("single-replica", **kw), [])
        self.assertEqual(len(self.found("single-replica", argv=["--include-system"], **kw)), 1)
        self.assertEqual(len(self.found("single-replica", argv=["-n", "kube-system"], **kw)), 1)

    def test_no_color_respected(self):
        self.write("poddisruptionbudgets.json", [])
        out = io.StringIO()
        out.isatty = lambda: True
        old = os.environ.get("NO_COLOR")
        try:
            os.environ["NO_COLOR"] = "1"
            with contextlib.redirect_stdout(out):
                tool.main(["--demo"])
            self.assertNotIn("\033", out.getvalue())
            del os.environ["NO_COLOR"]
            with contextlib.redirect_stdout(out):
                tool.main(["--demo"])
            self.assertIn("\033", out.getvalue())
        finally:
            if old is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = old


if __name__ == "__main__":
    unittest.main()
