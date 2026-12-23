#!/usr/bin/env python3
"""still-here: someone left. List what that email can still reach.

Read-only. It runs your own gcloud, aws, az and gh CLIs, only for the commands
listed in check_allowed(), and prints removal commands for you to run yourself.
"""
import argparse
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import textwrap
import unicodedata
from urllib.parse import quote

TOOL, VERSION = "still-here", "0.1.0"
PROVIDERS = ("gcp", "aws", "azure", "github")
NAMES = {"gcp": "Google Cloud", "aws": "AWS", "azure": "Azure / Entra", "github": "GitHub"}
RANK = {"high": 0, "medium": 1, "low": 2}
GRAPH = "https://graph.microsoft.com/v1.0/"

EMAIL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}")
IAM_NAME_RE = re.compile(r"[A-Za-z0-9_+=,.@][A-Za-z0-9_+=,.@-]{0,127}")
GH_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
SCOPE_RE = re.compile(r"(?:organizations|folders)/[0-9]{1,25}|projects/[a-z0-9][a-z0-9-]{0,62}")
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SEGMENT_RE = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")
KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")


def clean(value):
    """Strip control, bidi and other invisible characters, collapse runs of spaces, mask access key ids."""
    text = "".join(c for c in str(value) if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
    text = re.sub(r"\s{2,}", " ", text)  # padding could push cloud text onto a line of its own
    return KEY_ID_RE.sub(lambda m: "****" + m.group()[-4:], text)


def cmd(*args):
    out = []
    for arg in map(clean, args):
        # a value that starts with a dash would be read as an option: join it to its flag
        if out and arg.startswith("-") and out[-1].startswith("--") and "=" not in out[-1]:
            out[-1] += "=" + arg
        else:
            out.append(arg)
    return shlex.join(out)


# ---------------------------------------------------------------- CLI access

# command words -> flags that may follow them. Anything else is refused.
GCLOUD_OK = {
    ("organizations", "list"): {"--format"},
    ("asset", "search-all-iam-policies"): {"--scope", "--query", "--format", "--page-size"},
    ("projects", "get-iam-policy"): {"--format"},
    ("identity", "groups", "memberships", "search-transitive-groups"):
        {"--member-email", "--labels", "--page-token", "--format"},
}
_AWS_IAM = ("list-users", "list-roles", "get-login-profile", "list-access-keys", "get-access-key-last-used",
            "list-mfa-devices", "list-ssh-public-keys", "list-service-specific-credentials",
            "list-groups-for-user", "list-attached-user-policies")
AWS_OK = {("iam", op): {"--user-name", "--access-key-id"} for op in _AWS_IAM}
AWS_OK.update({
    ("sts", "get-caller-identity"): set(),
    ("sso-admin", "list-instances"): set(),
    ("sso-admin", "list-account-assignments-for-principal"): {"--instance-arn", "--principal-id", "--principal-type"},
    ("sso-admin", "describe-permission-set"): {"--instance-arn", "--permission-set-arn"},
    ("identitystore", "get-user-id"): {"--identity-store-id", "--alternate-identifier"},
    ("identitystore", "list-group-memberships-for-member"): {"--identity-store-id", "--member-id"},
    ("identitystore", "describe-group"): {"--identity-store-id", "--group-id"},
})
AZ_OK = {
    ("account", "show"): {"--output"},
    ("account", "list"): {"--all", "--output"},
    ("role", "assignment", "list"): {"--all", "--include-groups", "--assignee", "--subscription", "--output"},
    ("rest",): {"--method", "--url", "--output"},
}
BARE_FLAGS = {"--all", "--include-groups"}


class Refused(Exception):
    pass


def _flags(rest, allowed, argv):
    """Parse '--flag value' / '--flag=value', refusing unknown or repeated flags."""
    seen, i = {}, 0
    while i < len(rest):
        flag, eq, value = rest[i].partition("=")
        if flag not in allowed or flag in seen:
            raise Refused("flag not on the read allowlist: %s" % " ".join(argv))
        if not eq and flag not in BARE_FLAGS:
            i += 1
            if i >= len(rest):
                raise Refused("flag without a value: %s" % flag)
            value = rest[i]
        # aws loads file:// values and az loads @file values from disk
        if value.startswith(("-", "@", "file:", "fileb:")):
            raise Refused("unsafe value for %s" % flag)
        seen[flag] = value
        i += 1
    return seen


def check_allowed(argv):
    """The only gate to a CLI. Raises Refused for anything that is not a known read."""
    tool, args = argv[0], list(argv[1:])
    if tool == "gh":
        # exactly: gh api --method GET <path> [--paginate]. No field or input flags, so no POST.
        ok = (args[:3] == ["api", "--method", "GET"] and len(args) in (4, 5)
              and args[4:] in ([], ["--paginate"]) and not args[3].startswith("-")
              and args[3].split("?")[0].strip("/") != "graphql" and "://" not in args[3])
        if not ok:
            raise Refused("gh command is not a plain GET: %s" % " ".join(argv))
        return
    table = {"gcloud": GCLOUD_OK, "aws": AWS_OK, "az": AZ_OK}.get(tool, {})
    if tool == "aws":
        # our own trailing global options
        tail = {}
        while len(args) >= 2 and args[-2] in ("--output", "--region"):
            tail[args[-2]] = args[-1]
            args = args[:-2]
        if any(v.startswith("-") for v in tail.values()):
            raise Refused("unsafe value")
    for words, allowed in table.items():
        if tuple(args[:len(words)]) != words:
            continue
        rest = args[len(words):]
        if words == ("projects", "get-iam-policy"):
            if not rest or rest[0].startswith("-"):
                raise Refused("get-iam-policy needs a project id")
            rest = rest[1:]
        seen = _flags(rest, allowed, argv)
        if words == ("rest",) and (seen.get("--method") != "get" or not seen.get("--url", "").startswith(GRAPH)):
            raise Refused("az rest is limited to GET on Microsoft Graph v1.0")
        return
    raise Refused("command not on the read allowlist: %s" % " ".join(argv))


def subprocess_runner(argv, timeout):
    env = dict(os.environ, CLOUDSDK_CORE_DISABLE_PROMPTS="1", AWS_PAGER="", GH_PROMPT_DISABLED="1")
    proc = subprocess.run(argv, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


class CliError(Exception):
    def __init__(self, reason, raw=""):
        super().__init__(reason)
        self.reason, self.raw = reason, raw


def explain(err):
    low = err.lower()
    lines = [x.strip() for x in err.splitlines() if x.strip()]
    line = next((x for x in lines if "error" in x.lower() or "denied" in x.lower()), lines[0] if lines else "no message")
    if any(s in low for s in ("unable to locate credentials", "az login", "gh auth login", "not logged in",
                              "gcloud auth login", "do not currently have an active account", "token has expired",
                              "expiredtoken", "reauthentication", "invalidclienttokenid", "http 401")):
        kind = "not signed in or session expired"
    elif any(s in low for s in ("accessdenied", "access denied", "permission_denied", "permission denied",
                                "forbidden", "http 403", "insufficient privileges", "authorizationfailed",
                                "not authorized")):
        kind = "permission denied"
    elif "has not been used" in low or "service_disabled" in low or "is not enabled" in low:
        kind = "API not enabled"
    else:
        kind = "call failed"
    return "%s: %s" % (kind, clean(line)[:200])


def parse_json(text):
    """Parse one JSON value, or the concatenated arrays that gh --paginate prints."""
    decoder, values, pos, text = json.JSONDecoder(), [], 0, text.strip()
    while pos < len(text):
        value, pos = decoder.raw_decode(text, pos)
        values.append(value)
        while pos < len(text) and text[pos].isspace():
            pos += 1
    if len(values) > 1 and all(isinstance(v, list) for v in values):
        return [item for v in values for item in v]
    if len(values) != 1:
        raise ValueError("expected one JSON value")
    return values[0]


ABSENT = object()  # the CLI said the thing does not exist


class Report:
    def __init__(self, runner, aws_tail=()):
        self.runner = runner
        self.findings, self.skipped, self.checks = [], {}, 0
        self.aws_tail = list(aws_tail)  # --profile/--region this run used
        self.failed = False  # something could not be checked, as opposed to a known limit

    def aws(self, *args):
        return cmd("aws", *args, *self.aws_tail)

    def find(self, check, severity, where, what, why, fix, note=""):
        fix = clean(fix) + ("\n# " + clean(note) if note else "")
        row = {"check": check, "severity": severity, "where": clean(where), "what": clean(what),
               "why": clean(why), "fix": fix}
        if row not in self.findings:
            self.findings.append(row)

    def skip(self, what, reason, item=None, failed=True):
        self.failed = self.failed or failed
        items = self.skipped.setdefault((clean(what), clean(reason)), [])
        if item is not None and clean(item) not in items:
            items.append(clean(item))

    def not_checked(self):
        rows = []
        for (what, reason), items in self.skipped.items():
            if items:
                more = " and %d more" % (len(items) - 3) if len(items) > 3 else ""
                what = "%s (%s%s)" % (what, ", ".join(items[:3]), more)
            rows.append({"what": what, "reason": reason})
        return rows

    def call(self, argv, timeout=120):
        try:
            check_allowed(argv)
            code, out, err = self.runner(argv, timeout)
        except Refused as e:
            raise CliError("refused: %s" % clean(e))
        except FileNotFoundError:
            raise CliError("%s is not installed or not on PATH" % argv[0])
        except subprocess.TimeoutExpired:
            raise CliError("%s timed out after %d seconds" % (argv[0], timeout))
        except OSError as e:
            raise CliError("could not run %s: %s" % (argv[0], clean(e)))
        if code != 0:
            raw = err + out
            raise CliError(explain(err or out), raw)
        if not out.strip():
            return []
        try:
            return parse_json(out)
        except ValueError:
            raise CliError("could not parse the JSON that %s printed" % argv[0])

    def ask(self, what, argv, absent=(), item=None, timeout=120):
        """Run one read. Returns the data, ABSENT, or None after recording why not."""
        try:
            data = self.call(argv, timeout)
        except CliError as e:
            if any(marker in e.raw for marker in absent):
                self.checks += 1
                return ABSENT
            self.skip(what, e.reason, item)
            return None
        self.checks += 1
        return data


# ---------------------------------------------------------------- Google Cloud

GCP_HIGH = {"roles/owner", "roles/editor", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
            "roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin",
            "roles/resourcemanager.organizationAdmin", "roles/iam.serviceAccountKeyAdmin"}
IMPERSONATE = {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"}


def gcp_remove(resource, asset_type, member, role, condition):
    name = resource.split("/", 3)[-1] if resource.startswith("//") else resource
    tail = ["--member=" + member, "--role=" + role] + (["--all"] if condition else [])
    if name.split("/")[-1].startswith("-"):  # no way to pass this as a positional argument safely
        return "# the resource name starts with a dash, remove this binding in the console: %s" % cmd(name, *tail)
    kinds = {
        "cloudresourcemanager.googleapis.com/Organization": ["gcloud", "organizations"],
        "cloudresourcemanager.googleapis.com/Folder": ["gcloud", "resource-manager", "folders"],
        "cloudresourcemanager.googleapis.com/Project": ["gcloud", "projects"],
    }
    if asset_type in kinds:
        return cmd(*kinds[asset_type], "remove-iam-policy-binding", name.split("/")[-1], *tail)
    if asset_type == "iam.googleapis.com/ServiceAccount":
        return cmd("gcloud", "iam", "service-accounts", "remove-iam-policy-binding", name.split("/")[-1], *tail)
    if asset_type == "storage.googleapis.com/Bucket":
        return cmd("gcloud", "storage", "buckets", "remove-iam-policy-binding", "gs://" + name.split("/")[-1], *tail)
    return "# use the remove-iam-policy-binding command for %s on %s with %s" % (
        cmd(asset_type), cmd(name), cmd(*tail))


def gcp_row(rep, resource, asset_type, role, member, condition, email, group=None, source=""):
    where = resource[2:] if resource.startswith("//") else resource
    note = " (conditional)" if condition else ""
    fix = gcp_remove(resource, asset_type, member, role, condition)
    if member.startswith("deleted:"):
        rep.find("gcp-deleted-binding", "low", where, "%s still bound to the deleted account %s%s" % (role, member, note),
                 "A leftover entry. It hides real access in reviews and can return if the account is undeleted.", fix)
        return
    severity = "high" if role in GCP_HIGH else "medium"
    if role in IMPERSONATE:
        why = "This role lets the person act as a service account, with whatever that account can do."
    else:
        why = "A direct grant keeps working for as long as the Google account can sign in."
    if group:
        rep.find("gcp-group-binding", severity, where, "%s through group %s%s" % (role, group, note),
                 "The person is in this group, so they hold the group's roles. " + why,
                 cmd("gcloud", "identity", "groups", "memberships", "delete", "--group-email=" + group,
                     "--member-email=" + email))
        return
    check = "gcp-impersonation" if role in IMPERSONATE else "gcp-binding"
    rep.find(check, severity, where, "%s for %s%s%s" % (role, member, note, source), why, fix)


def is_member(member, address, kind):
    m, a = member.lower(), address.lower()
    return m == "%s:%s" % (kind, a) or m.startswith("deleted:%s:%s?uid=" % (kind, a))


def gcp_search(rep, scope, address, kind, email, projects):
    data = rep.ask("Google Cloud IAM policy search", [
        "gcloud", "asset", "search-all-iam-policies", "--scope=" + scope, '--query=policy:"%s"' % address,
        "--page-size=500", "--format=json"], item=scope, timeout=300)
    for result in data or []:
        resource = result.get("resource", "")
        asset_type = result.get("assetType", "")
        number = result.get("project", "").partition("/")[2]
        for binding in result.get("policy", {}).get("bindings", []):
            for member in binding.get("members", []):
                if not is_member(member, address, kind):
                    continue
                gcp_row(rep, resource, asset_type, binding.get("role", "?"), member, binding.get("condition"), email,
                        group=address if kind == "group" else None)
                if number:
                    pid = resource.rsplit("/", 1)[-1] if asset_type.endswith("/Project") else None
                    projects.setdefault(number, set())
                    if pid:
                        projects[number].add(pid)


def gcp_groups(rep, email):
    groups, token = [], None
    while True:
        argv = ["gcloud", "identity", "groups", "memberships", "search-transitive-groups",
                "--member-email=" + email, "--labels=cloudidentity.googleapis.com/groups.discussion_forum",
                "--format=json"]
        if token:
            argv.append("--page-token=" + token)
        data = rep.ask("Google group memberships (access held through a group)", argv)
        if data is None:
            return groups
        pages = data if isinstance(data, list) else [data]
        token = None
        for page in pages:
            rows = page.get("memberships", [page] if "groupKey" in page else [])
            for row in rows:
                key = row.get("groupKey", {})
                for k in key if isinstance(key, list) else [key]:
                    if EMAIL_RE.fullmatch(k.get("id", "")):
                        groups.append(k["id"])
            token = page.get("nextPageToken", token)
        if not token:
            return groups


def check_gcp(rep, opts):
    scopes = opts.scope
    if not scopes:
        orgs = rep.ask("Google Cloud", ["gcloud", "organizations", "list", "--format=json"])
        if orgs is None:
            return
        rep.checks -= 1  # finding the organization is not a check
        scopes = [o["name"] for o in orgs if SCOPE_RE.fullmatch(o.get("name", ""))]
        if not scopes:
            rep.skip("Google Cloud", "no organization is visible to this login; pass --scope")
            return
    before, projects = rep.checks, {}
    for scope in scopes:
        gcp_search(rep, scope, opts.email, "user", opts.email, projects)
    if rep.checks == before:
        return
    for group in gcp_groups(rep, opts.email):
        for scope in scopes:
            gcp_search(rep, scope, group, "group", opts.email, projects)
    if opts.cross_check:
        for number, ids in sorted(projects.items()):
            gcp_cross_check(rep, sorted(ids)[0] if ids else number, opts.email)
    rep.skip("Google Cloud resources outside " + ", ".join(scopes),
             "projects in other organizations or with no organization are not searched", failed=False)
    rep.skip("Google Cloud index freshness and coverage",
             "Cloud Asset Inventory is eventually consistent, not every resource type is searchable, and "
             "object ACLs, deny policies and BigQuery dataset ACL entries may not appear", failed=False)
    rep.skip("Google Cloud service account keys and other copied secrets",
             "keys the person downloaded cannot be traced to them from IAM", failed=False)
    rep.skip("Google account itself", "whether it is suspended or deleted in Workspace or Cloud Identity is not read",
             failed=False)


def gcp_cross_check(rep, project, email):
    """Compare the search index with the live project policy (direct user bindings only)."""
    policy = rep.ask("Google Cloud live policy cross-check", ["gcloud", "projects", "get-iam-policy", project,
                                                              "--format=json"], item=project)
    if policy is None:
        return
    for binding in policy.get("bindings", []):
        for member in binding.get("members", []):
            if not is_member(member, email, "user"):
                continue
            role = binding.get("role", "?")
            known = any(f["what"].startswith(clean("%s for %s" % (role, member))) or
                        f["what"].startswith(clean("%s still bound to the deleted account %s" % (role, member)))
                        for f in rep.findings if f["where"].endswith("/projects/" + project))
            if not known:
                gcp_row(rep, "//cloudresourcemanager.googleapis.com/projects/" + project,
                        "cloudresourcemanager.googleapis.com/Project", role, member, binding.get("condition"), email,
                        source=", seen in the live policy but not in the search index")


# ---------------------------------------------------------------- AWS

def aws(opts, *args):
    argv = ["aws"] + list(args) + ["--output", "json"]
    if opts.aws_region:
        argv += ["--region", opts.aws_region]
    return argv


def aws_pages(rep, what, data, key):
    """The CLI pages for us. A leftover token means the list is cut short."""
    if data is None or data is ABSENT:
        return []
    if data.get("IsTruncated") or data.get("NextToken"):
        rep.skip(what, "the list came back truncated")
    return data.get(key, [])


def age_days(stamp, today):
    try:
        return (today - datetime.date.fromisoformat(str(stamp)[:10])).days
    except ValueError:
        return None


def check_aws_user(rep, opts, name, exact):
    who = "IAM user " + name
    hint = "" if exact else " Matched on the part before the @ only: confirm it is the same person."
    keys = aws_pages(rep, "AWS access keys", rep.ask(
        "AWS access keys", aws(opts, "iam", "list-access-keys", "--user-name", name), item=name), "AccessKeyMetadata")
    login = rep.ask("AWS console passwords", aws(opts, "iam", "get-login-profile", "--user-name", name),
                    absent=("NoSuchEntity",), item=name)
    mfa = rep.ask("AWS MFA devices", aws(opts, "iam", "list-mfa-devices", "--user-name", name), item=name)
    groups = aws_pages(rep, "AWS user groups", rep.ask(
        "AWS user groups", aws(opts, "iam", "list-groups-for-user", "--user-name", name), item=name), "Groups")
    policies = aws_pages(rep, "AWS user policies", rep.ask(
        "AWS user policies", aws(opts, "iam", "list-attached-user-policies", "--user-name", name), item=name),
        "AttachedPolicies")
    admin = any(p.get("PolicyName") == "AdministratorAccess" for p in policies)
    mfa_text = "unknown" if mfa is None else ("%d device(s)" % len(mfa.get("MFADevices", [])))
    detail = "groups: %s; attached policies: %s; MFA: %s" % (
        ", ".join(g.get("GroupName", "?") for g in groups) or "none seen",
        ", ".join(p.get("PolicyName", "?") for p in policies) or "none seen", mfa_text)
    rep.find("aws-iam-user", "high" if admin else "medium", who, "IAM user still exists (%s)" % detail,
             "An IAM user is separate from your identity provider, so disabling the work account does not touch it."
             + hint, rep.aws("iam", "delete-user", "--user-name", name),
             note="only after its keys, password, MFA, groups and policies are removed")
    if login not in (None, ABSENT):
        rep.find("aws-console-password", "high", who, "has a console password (MFA: %s)" % mfa_text,
                 "They can sign in to the AWS console with it." + hint,
                 rep.aws("iam", "delete-login-profile", "--user-name", name))
    for key in keys:
        kid, active = key.get("AccessKeyId", ""), key.get("Status") == "Active"
        used = rep.ask("AWS access key last use", aws(opts, "iam", "get-access-key-last-used",
                                                      "--access-key-id", kid), item=name)
        last = "unknown" if used is None else str(used.get("AccessKeyLastUsed", {}).get("LastUsedDate", "never"))[:10]
        age = age_days(key.get("CreateDate"), opts.today)
        action = ["update-access-key", "--status", "Inactive"] if active else ["delete-access-key"]
        rep.find("aws-access-key", "high" if active else "low", who,
                 "%s access key ****%s, age %s days, last used %s" % (
                     "active" if active else "inactive", kid[-4:], "?" if age is None else age, last),
                 ("A long-lived key works from anywhere until it is turned off." if active else
                  "Inactive, but it can be switched on again.") + hint,
                 rep.aws("iam", *action, "--user-name", name, "--access-key-id", "KEY_ID"),
                 note="KEY_ID ends %s, get it with: %s" % (
                     clean(kid[-4:]), rep.aws("iam", "list-access-keys", "--user-name", name)))
    for row in aws_pages(rep, "AWS SSH keys", rep.ask(
            "AWS SSH keys", aws(opts, "iam", "list-ssh-public-keys", "--user-name", name), item=name), "SSHPublicKeys"):
        if row.get("Status") == "Active":
            rep.find("aws-other-credential", "medium", who, "active CodeCommit SSH key",
                     "It still pulls and pushes CodeCommit repositories." + hint,
                     rep.aws("iam", "delete-ssh-public-key", "--user-name", name, "--ssh-public-key-id",
                         row.get("SSHPublicKeyId", "?")))
    creds = rep.ask("AWS service-specific credentials",
                    aws(opts, "iam", "list-service-specific-credentials", "--user-name", name), item=name)
    for row in (creds or {}).get("ServiceSpecificCredentials", []):
        if row.get("Status") == "Active":
            rep.find("aws-other-credential", "medium", who,
                     "active service-specific credential for %s" % row.get("ServiceName", "?"),
                     "A separate password for one AWS service, not covered by key rotation." + hint,
                     rep.aws("iam", "delete-service-specific-credential", "--user-name", name,
                         "--service-specific-credential-id", row.get("ServiceSpecificCredentialId", "?")))


def check_aws_trust(rep, opts, account, names):
    data = rep.ask("AWS role trust policies", aws(opts, "iam", "list-roles"))
    wanted = {n.lower() for n in names}
    for role in aws_pages(rep, "AWS role trust policies", data, "Roles"):
        doc = role.get("AssumeRolePolicyDocument", {})
        if isinstance(doc, str):
            rep.skip("AWS role trust policies", "a trust policy came back as text, not JSON", role.get("RoleName"))
            continue
        statements = doc.get("Statement", [])
        for st in statements if isinstance(statements, list) else [statements]:
            if st.get("Effect") != "Allow":
                continue
            principal = st.get("Principal", {})
            values = principal.get("AWS", []) if isinstance(principal, dict) else []
            named = [v for v in ([values] if isinstance(values, str) else values)
                     if ":user/" in v and v.rsplit("/", 1)[-1].lower() in wanted]
            strings = []
            stack = [st.get("Condition", {})]
            while stack:
                x = stack.pop()
                if isinstance(x, dict):
                    stack.extend(x.values())
                elif isinstance(x, list):
                    stack.extend(x)
                else:
                    strings.append(str(x).lower())
            in_condition = any(opts.email.lower() == s or s.endswith((":" + opts.email.lower(),
                                                                     "/" + opts.email.lower())) for s in strings)
            if not (named or in_condition):
                continue
            rep.find("aws-trust-policy", "high", "IAM role %s (account %s)" % (role.get("RoleName", "?"), account),
                     "trust policy names %s" % (", ".join(named) or opts.email + " in a condition"),
                     "The role can still be assumed by this identity.",
                     rep.aws("iam", "get-role", "--role-name", role.get("RoleName", "?")),
                     note="edit the Trust policy, then aws iam update-assume-role-policy")


def check_aws_sso(rep, opts):
    data = rep.ask("AWS IAM Identity Center", aws(opts, "sso-admin", "list-instances"))
    if data is None:
        return
    instances = data.get("Instances", [])
    if not instances:
        rep.skip("AWS IAM Identity Center", "no instance visible in this region; pass --aws-region with its home region",
                 failed=False)
        return
    for inst in instances:
        arn, store = inst.get("InstanceArn", ""), inst.get("IdentityStoreId", "")
        found = None
        lookups = [("userName", opts.email), ("emails.value", opts.email)] + [("userName", u) for u in opts.username]
        for path, value in lookups:
            res = rep.ask("AWS Identity Center user lookup", aws(
                opts, "identitystore", "get-user-id", "--identity-store-id", store, "--alternate-identifier",
                json.dumps({"UniqueAttribute": {"AttributePath": path, "AttributeValue": value}})),
                absent=("ResourceNotFoundException",), item=value)
            if res not in (None, ABSENT):
                found = res.get("UserId")
                break
        if not found:
            continue
        rep.find("aws-sso-user", "medium", "Identity Center user " + found, "user still exists in the identity store",
                 "If this store is not fed by your identity provider, the person can still sign in to the access portal.",
                 rep.aws("identitystore", "delete-user", "--identity-store-id", store, "--user-id", found))
        groups = {}
        memberships = aws_pages(rep, "AWS Identity Center groups", rep.ask(
            "AWS Identity Center groups", aws(opts, "identitystore", "list-group-memberships-for-member",
                                              "--identity-store-id", store, "--member-id",
                                              json.dumps({"UserId": found}))), "GroupMemberships")
        for m in memberships:
            gid = m.get("GroupId", "")
            info = rep.ask("AWS Identity Center group names", aws(opts, "identitystore", "describe-group",
                                                                  "--identity-store-id", store, "--group-id", gid),
                           item=gid)
            groups[gid] = (info or {}).get("DisplayName", gid)
            rep.find("aws-sso-group", "low", "Identity Center group " + groups[gid], "still a member",
                     "Anything this group is assigned to, the person gets.",
                     rep.aws("identitystore", "delete-group-membership", "--identity-store-id", store,
                         "--membership-id", m.get("MembershipId", "?")))
        principals = [("USER", found)] + [("GROUP", g) for g in groups]
        seen, names = set(), {}
        for kind, pid in principals:
            rows = aws_pages(rep, "AWS account assignments", rep.ask(
                "AWS account assignments (needs the management or delegated admin account)",
                aws(opts, "sso-admin", "list-account-assignments-for-principal", "--instance-arn", arn,
                    "--principal-id", pid, "--principal-type", kind)), "AccountAssignments")
            for row in rows:
                account, ps = row.get("AccountId", "?"), row.get("PermissionSetArn", "")
                who_type, who = row.get("PrincipalType", kind), row.get("PrincipalId", pid)
                if (account, ps, who) in seen:
                    continue
                seen.add((account, ps, who))
                if ps not in names:
                    info = rep.ask("AWS permission set names", aws(opts, "sso-admin", "describe-permission-set",
                                                                   "--instance-arn", arn, "--permission-set-arn", ps),
                                   item=ps)
                    names[ps] = (info or {}).get("PermissionSet", {}).get("Name", ps)
                via = "" if who_type == "USER" else " through group " + groups.get(who, who)
                if who_type == "USER":
                    fix = rep.aws("sso-admin", "delete-account-assignment", "--instance-arn", arn, "--target-id",
                              account, "--target-type", "AWS_ACCOUNT", "--permission-set-arn", ps,
                              "--principal-type", "USER", "--principal-id", who)
                else:
                    fix = "# remove the person from the group, see the group membership row for the command"
                rep.find("aws-sso-assignment", "high" if "admin" in names[ps].lower() else "medium",
                         "AWS account " + account, "permission set %s%s" % (names[ps], via),
                         "They can get credentials for this account from the access portal while they can sign in.", fix)
    rep.skip("AWS Identity Center application assignments and live sessions", "not read", failed=False)


def check_aws(rep, opts):
    ident = rep.ask("AWS", aws(opts, "sts", "get-caller-identity"))
    if ident is None:
        return
    rep.checks -= 1  # signing in is not a check
    account = ident.get("Account", "?")
    data = rep.ask("AWS IAM users", aws(opts, "iam", "list-users"))
    local = opts.email.split("@")[0].lower()
    exact = {opts.email.lower()} | {u.lower() for u in opts.username}
    matched = []
    for user in aws_pages(rep, "AWS IAM users", data, "Users"):
        name = user.get("UserName", "")
        if name.lower() in exact or name.lower() == local:
            matched.append(name)
            check_aws_user(rep, opts, name, name.lower() in exact)
    check_aws_trust(rep, opts, account, matched + opts.username + [opts.email])
    check_aws_sso(rep, opts)
    rep.skip("AWS accounts other than %s (IAM users and trust policies)" % account,
             "IAM is per account; run again with AWS_PROFILE set to each one", failed=False)
    rep.skip("AWS IAM users under another name", "users are matched by user name, not by tags", failed=False)
    rep.skip("AWS resource policies, temporary sessions and shared or root credentials",
             "S3, KMS and other resource policies are not read; issued sessions live until they expire", failed=False)


# ---------------------------------------------------------------- Azure / Entra

AZ_HIGH = {"Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator"}


def graph(rep, what, path):
    """GET a Graph collection, following @odata.nextLink. None means it could not be read."""
    url, rows = GRAPH + path, []
    for page in range(200):
        data = rep.ask(what, ["az", "rest", "--method", "get", "--url", url, "--output", "json"])
        if data is None:
            return rows if page else None
        rows.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
        if not url:
            return rows
    rep.skip(what, "stopped after 200 pages; the list is incomplete")
    return rows


def az_role_row(rep, row, oid, deleted):
    role, scope = row.get("roleDefinitionName", "?"), row.get("scope", "?")
    high = "high" if role in AZ_HIGH else "medium"
    remove = cmd("az", "role", "assignment", "delete", "--ids", row.get("id", "?"))
    if row.get("principalId", "").lower() != oid.lower():
        group = row.get("principalName") or row.get("principalId", "?")
        rep.find("azure-role-group", high, scope, "%s through group %s" % (role, group),
                 "Group members hold the group's Azure roles.",
                 cmd("az", "ad", "group", "member", "remove", "--group", row.get("principalId", "?"),
                     "--member-id", oid))
    elif deleted:
        rep.find("azure-role-orphaned", "medium", scope, "%s still assigned to deleted user %s" % (role, oid),
                 "The assignment is keyed on the object id and outlived the deletion. Microsoft documents "
                 "that it shows as Identity not found, not what it does after a restore.", remove)
    else:
        rep.find("azure-role", high, scope, "%s assigned to object %s" % (role, oid),
                 "A live Azure RBAC grant.", remove)


def az_roles(rep, subs, live, gone):
    for sub in subs:
        base = ["az", "role", "assignment", "list", "--all", "--subscription", sub["id"], "--output", "json"]
        name = sub.get("name", sub["id"])
        for user in live:
            rows = rep.ask("Azure role assignments", base + ["--include-groups", "--assignee", user["id"]], item=name)
            for row in rows or []:
                az_role_row(rep, row, user["id"], False)
        if gone:
            # "--assignee" looks the id up in the directory first and fails for a deleted user,
            # so list everything and filter here.
            rows = rep.ask("Azure role assignments of deleted users", base, item=name)
            for row in rows or []:
                for user in gone:
                    if row.get("principalId", "").lower() == user["id"].lower():
                        az_role_row(rep, row, user["id"], True)


def check_azure(rep, opts):
    current = rep.ask("Azure / Entra", ["az", "account", "show", "--output", "json"])
    if current is None:
        return
    rep.checks -= 1
    tenant = current.get("tenantId")
    listed = rep.ask("Azure subscriptions", ["az", "account", "list", "--all", "--output", "json"])
    if listed is not None:
        rep.checks -= 1
    subs, other = [], []
    for sub in listed or []:
        if sub.get("tenantId") == tenant and sub.get("state") == "Enabled" and GUID_RE.fullmatch(sub.get("id", "")):
            subs.append(sub)
        else:
            other.append(sub.get("name", "?"))
    if listed is not None and not subs:
        rep.skip("Azure role assignments", "no enabled subscription is visible in the signed-in tenant")
    for name in other:
        rep.skip("Azure subscriptions", "disabled, or in another tenant than the signed-in one", name, failed=False)

    e = opts.email.replace("'", "''")
    select = "$select=id,userPrincipalName,mail,otherMails,accountEnabled,userType"
    flt = "mail eq '%s' or userPrincipalName eq '%s' or otherMails/any(x:x eq '%s')" % (e, e, e)
    live = graph(rep, "Entra users", "users?$filter=%s&%s" % (quote(flt, safe=""), select))
    gone = graph(rep, "Entra soft-deleted users",
                 "directory/deletedItems/microsoft.graph.user?$top=999&$select=id,userPrincipalName,mail,"
                 "otherMails,deletedDateTime")
    low = opts.email.lower()

    def mine(u):
        upn = (u.get("userPrincipalName") or "").lower()
        # Entra prefixes a deleted user's UPN with the object id, hyphens removed
        upn = upn[len(u.get("id", "").replace("-", "")):] if upn.startswith(u.get("id", "?").replace("-", "")) else upn
        return low in [upn, (u.get("mail") or "").lower()] + [m.lower() for m in u.get("otherMails") or []]

    directory_read = live is not None and gone is not None
    live = [u for u in live or [] if GUID_RE.fullmatch(u.get("id", "")) and mine(u)]
    gone = [u for u in gone or [] if GUID_RE.fullmatch(u.get("id", "")) and mine(u)]
    for user in live:
        oid, upn = user["id"], user.get("userPrincipalName", "?")
        if user.get("accountEnabled") is not False:
            state = "enabled" if user.get("accountEnabled") else "in an unknown state"
            rep.find("azure-account-enabled", "high", "Entra user " + upn,
                     "%s account is %s" % (user.get("userType") or "user", state),
                     "An enabled account can still sign in to every app and subscription it has access to.",
                     cmd("az", "ad", "user", "update", "--id", oid, "--account-enabled", "false"))
        member_of = graph(rep, "Entra groups and directory roles",
                          "users/%s/transitiveMemberOf?$select=id,displayName" % oid)
        for obj in member_of or []:
            kind, label = obj.get("@odata.type", ""), obj.get("displayName") or obj.get("id", "?")
            if kind.endswith("directoryRole"):
                rep.find("azure-directory-role", "high" if "Administrator" in label else "medium",
                         "Entra directory role " + label, "held by " + upn,
                         "Directory roles control users, apps and policies for the whole tenant.",
                         cmd("az", "rest", "--method", "delete", "--url", GRAPH + "directoryRoles/%s/members/%s/$ref"
                             % (obj.get("id"), oid)), note="if held through a group, remove the group membership")
            elif kind.endswith("group"):
                rep.find("azure-group", "low", "Entra group " + label, "%s is still a member" % upn,
                         "Groups grant app, file and Azure access.",
                         cmd("az", "ad", "group", "member", "remove", "--group", obj.get("id", "?"),
                             "--member-id", oid))
        owned = graph(rep, "Entra owned app registrations and service principals",
                      "users/%s/ownedObjects?$select=id,displayName,appId" % oid)
        for obj in owned or []:
            kind = obj.get("@odata.type", "").rsplit(".", 1)[-1]
            sub = {"application": "app", "servicePrincipal": "sp", "group": "group"}.get(kind)
            if not sub:
                continue
            label = obj.get("displayName") or obj.get("id", "?")
            oid_obj = obj.get("id", "?")
            if kind == "servicePrincipal":
                fix = cmd("az", "rest", "--method", "delete", "--url",
                          GRAPH + "servicePrincipals/%s/owners/%s/$ref" % (oid_obj, oid))
            else:
                fix = cmd("az", "ad", sub, "owner", "remove", "--id" if kind == "application" else "--group",
                          oid_obj, "--owner-object-id", oid)
            rep.find("azure-owned-object", "low" if kind == "group" else "medium", "%s %s" % (kind, label),
                     "owned by " + upn,
                     "An owner can manage it; for apps that includes adding a secret and signing in as the app. "
                     "Add a new owner and rotate its secrets.", fix)
    for user in gone:
        oid = user["id"]
        rep.find("azure-soft-deleted", "medium", "Entra deleted users, object " + oid,
                 "deleted on %s and still restorable" % str(user.get("deletedDateTime", "?"))[:10],
                 "For 30 days an administrator can restore it with the same object id, groups and roles.",
                 cmd("az", "rest", "--method", "delete", "--url", GRAPH + "directory/deletedItems/" + oid),
                 note="permanent, cannot be undone")
    az_roles(rep, subs, live, gone)
    if not live and not gone and not directory_read:
        rep.skip("Azure role assignments for this person", "the user could not be looked up, so none were listed")
    elif not live and not gone:
        rep.skip("Azure role assignments for this person",
                 "no live or soft-deleted Entra user matched; if the user was permanently deleted, leftover "
                 "assignments cannot be found by email", failed=False)
    rep.skip("Azure subscriptions and management groups this login cannot see",
             "only the listed subscriptions of the signed-in tenant are read", failed=False)
    rep.skip("Azure PIM eligible roles, access policies (Key Vault), shared keys, SAS tokens and app secrets",
             "not read", failed=False)


# ---------------------------------------------------------------- GitHub

def gh(path, paginate=False):
    return ["gh", "api", "--method", "GET", path] + (["--paginate"] if paginate else [])


GH_ABSENT = ("HTTP 404",)


def gh_list(rep, what, path, item=None):
    data = rep.ask(what, gh(path, True), item=item)
    return data if isinstance(data, list) else []


def check_github_org(rep, opts, org):
    users = {u.lower(): u for u in opts.github_user}
    for inv in gh_list(rep, "GitHub pending invitations (needs an org owner)",
                       "orgs/%s/invitations?per_page=100" % org, org):
        if (inv.get("email") or "").lower() == opts.email.lower() or (inv.get("login") or "").lower() in users:
            rep.find("github-invitation", "high" if inv.get("role") == "admin" else "medium", "org " + org,
                     "pending invitation for %s as %s" % (inv.get("email") or inv.get("login"), inv.get("role")),
                     "Accepting it gives them membership.",
                     cmd("gh", "api", "-X", "DELETE", "orgs/%s/invitations/%s" % (org, inv.get("id"))))
    if not users:
        return
    member_users = []
    for user in opts.github_user:
        res = rep.ask("GitHub org membership", gh("orgs/%s/memberships/%s" % (org, user)), absent=GH_ABSENT,
                      item="%s in %s" % (user, org))
        if res not in (None, ABSENT):
            member_users.append(user)
            owner = res.get("role") == "admin"
            rep.find("github-org-member", "high" if owner else "medium", "org " + org,
                     "%s is %s (%s)" % (user, "an owner" if owner else "a member", res.get("state", "?")),
                     "Members reach internal and private repositories through base permissions and teams.",
                     cmd("gh", "api", "-X", "DELETE", "orgs/%s/memberships/%s" % (org, user)))
    outside = gh_list(rep, "GitHub outside collaborators", "orgs/%s/outside_collaborators?per_page=100" % org, org)
    outside = {o.get("login", "").lower() for o in outside}
    for login in sorted(outside & set(users)):
        rep.find("github-outside-collaborator", "medium", "org " + org, "%s is an outside collaborator" % users[login],
                 "Not a member, so a member offboarding list will not include them.",
                 cmd("gh", "api", "-X", "DELETE", "orgs/%s/outside_collaborators/%s" % (org, users[login])))
    if member_users:
        for team in gh_list(rep, "GitHub teams", "orgs/%s/teams?per_page=100" % org, org):
            slug = team.get("slug", "")
            if not SEGMENT_RE.fullmatch(slug):
                rep.skip("GitHub teams", "unexpected team name", slug)
                continue
            for user in member_users:
                res = rep.ask("GitHub team membership", gh("orgs/%s/teams/%s/memberships/%s" % (org, slug, user)),
                              absent=GH_ABSENT, item=slug)
                if res in (None, ABSENT):
                    continue
                maint = res.get("role") == "maintainer"
                rep.find("github-team-maintainer" if maint else "github-team-member", "medium" if maint else "low",
                         "team %s/%s" % (org, slug), "%s is a %s" % (user, res.get("role", "member")),
                         "A maintainer can add people to the team." if maint else "The team's repositories are theirs.",
                         cmd("gh", "api", "-X", "DELETE", "orgs/%s/teams/%s/memberships/%s" % (org, slug, user)))
    for user in opts.github_user:
        res = rep.ask("GitHub SSO-authorized credentials (Enterprise Cloud with SAML, org owner)",
                      gh("orgs/%s/credential-authorizations?login=%s&per_page=100" % (org, user), True), item=org)
        for row in res if isinstance(res, list) else []:
            if (row.get("login") or "").lower() != user.lower():
                continue
            rep.find("github-sso-credential", "high", "org " + org,
                     "%s authorized a %s for SSO (%s)" % (user, row.get("credential_type", "credential"),
                                                          row.get("authorized_credential_title") or "no title"),
                     "A token or SSH key that reaches the organization without a browser sign-in.",
                     cmd("gh", "api", "-X", "DELETE", "orgs/%s/credential-authorizations/%s"
                         % (org, row.get("credential_id"))))
    repos = gh_list(rep, "GitHub repositories", "orgs/%s/repos?per_page=100&type=all" % org, org)
    if len(repos) > opts.max_repos:
        rep.skip("GitHub repositories", "%s has %d repositories; only the first %d were read (--max-repos)"
                 % (org, len(repos), opts.max_repos))
    for repo in repos[:opts.max_repos]:
        name = repo.get("name", "")
        if not SEGMENT_RE.fullmatch(name):
            rep.skip("GitHub repositories", "unexpected repository name", name)
            continue
        full = "%s/%s" % (org, name)
        for col in gh_list(rep, "GitHub direct repository access",
                           "repos/%s/collaborators?affiliation=direct&per_page=100" % full, full):
            login = (col.get("login") or "").lower()
            if login not in users:
                continue
            role = col.get("role_name", "?")
            kind = "an outside collaborator" if login in outside else "a direct collaborator"
            rep.find("github-repo-access", "high" if role in ("admin", "maintain") else "medium", "repo " + full,
                     "%s is %s with %s" % (users[login], kind, role),
                     "A grant on the repository itself, separate from teams.",
                     cmd("gh", "api", "-X", "DELETE", "repos/%s/collaborators/%s" % (full, users[login])))
        for key in gh_list(rep, "GitHub deploy keys (needs repository admin)",
                           "repos/%s/keys?per_page=100" % full, full):
            if (key.get("added_by") or "").lower() not in users:
                continue
            write = not key.get("read_only", False)
            rep.find("github-deploy-key", "high" if write else "medium", "repo " + full,
                     "deploy key \"%s\" (%s) added by %s, last used %s" % (
                         key.get("title", "?"), "read and write" if write else "read only", key.get("added_by"),
                         str(key["last_used"])[:10] if key.get("last_used") else "never or unknown"),
                     "A deploy key is not tied to the person. It keeps working after they are removed, if they "
                     "kept a copy. Replace it where it is used first.",
                     cmd("gh", "api", "-X", "DELETE", "repos/%s/keys/%s" % (full, key.get("id"))))


def check_github(rep, opts):
    if rep.ask("GitHub", gh("user")) is None:
        return
    rep.checks -= 1
    for user in opts.github_user:  # a mistyped name must not read as "has no access"
        found = rep.ask("GitHub user lookup", gh("users/%s" % user), absent=GH_ABSENT, item=user)
        if found is None:
            continue
        rep.checks -= 1  # looking the name up is not a check
        if found is ABSENT:
            rep.skip("GitHub user " + user, "not found on GitHub, check the spelling; nothing was verified for this name")
    orgs = opts.github_org
    if not orgs:
        listed = rep.ask("GitHub organization list", gh("user/orgs?per_page=100", True))
        if listed is None:
            return
        rep.checks -= 1  # finding the organizations is not a check
        orgs = [o.get("login", "") for o in listed]
        orgs = [o for o in orgs if GH_NAME_RE.fullmatch(o)]
        if not orgs:
            rep.skip("GitHub", "no organization is visible to this token; pass --github-org")
            return
    if not opts.github_user:
        rep.skip("GitHub membership, teams, repositories, deploy keys and SSO credentials",
                 "no --github-user given; a work email cannot be turned into a username reliably, so only "
                 "pending invitations to that email were checked", failed=False)
    for org in orgs:
        check_github_org(rep, opts, org)
    rep.skip("GitHub repositories this token cannot see", "only repositories returned to this token are read",
             failed=False)
    rep.skip("GitHub SAML and verified-email identity links", "they need the GraphQL API (POST), which is not allowed",
             failed=False)
    rep.skip("GitHub items on the person's own account",
             "personal tokens, SSH keys, forks and authorized apps are not visible to the organization here; "
             "secrets, webhooks and runners they know about are not traced", failed=False)


# ---------------------------------------------------------------- demo data

def demo_runner(argv, timeout):
    """Canned CLI output in the documented response shapes. Nothing is executed."""
    line = " ".join(argv)
    for needles, data in DEMO:
        if all(n in line for n in needles):
            if isinstance(data, str):
                return 1, "", data
            return 0, json.dumps(data), ""
    return 1, "", "An error occurred: demo has no data for this call"


_P = "//cloudresourcemanager.googleapis.com/projects/demo-project"
_PT = "cloudresourcemanager.googleapis.com/Project"
_ME = "user:alex@example.com"
_OID = "11111111-2222-3333-4444-555555555555"
_OLD = "99999999-8888-7777-6666-555555555555"
_SUB = "00000000-0000-0000-0000-000000000001"
_KEY = "AK" + "IA" + "EXAMPLEDEMO1234"  # fake, split so secret scanners stay quiet

DEMO = [
    # Google Cloud
    (["gcloud organizations list"], [{"name": "organizations/1000000000"}]),
    (["search-all-iam-policies", 'policy:"alex@example.com"'], [
        {"resource": _P, "assetType": _PT, "project": "projects/123456789012", "policy": {"bindings": [
            {"role": "roles/owner", "members": [_ME, "user:sam@example.com"]},
            {"role": "roles/viewer", "members": ["user:not-alex@example.com"]}]}},
        {"resource": "//iam.googleapis.com/projects/demo-project/serviceAccounts/deploy@demo-project.iam.gserviceaccount.com",
         "assetType": "iam.googleapis.com/ServiceAccount", "project": "projects/123456789012",
         "policy": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator", "members": [_ME]}]}},
        {"resource": "//storage.googleapis.com/demo-bucket", "assetType": "storage.googleapis.com/Bucket",
         "project": "projects/123456789012", "policy": {"bindings": [
             {"role": "roles/storage.objectViewer", "members": ["deleted:user:alex@example.com?uid=100000000000000000001"]}]}}]),
    (["search-transitive-groups"], {"memberships": [{"groupKey": [{"id": "platform@example.com"}]}]}),
    (["search-all-iam-policies", 'policy:"platform@example.com"'], [
        {"resource": _P, "assetType": _PT, "project": "projects/123456789012",
         "policy": {"bindings": [{"role": "roles/editor", "members": ["group:platform@example.com"]}]}}]),
    (["get-iam-policy"], {"bindings": [{"role": "roles/owner", "members": [_ME]},
                                       {"role": "roles/logging.viewer", "members": [_ME]}]}),
    # AWS
    (["get-caller-identity"], {"Account": "123456789012"}),
    (["iam list-users"], {"Users": [{"UserName": "alex@example.com"}, {"UserName": "sam@example.com"}]}),
    (["list-access-keys"], {"AccessKeyMetadata": [{"AccessKeyId": _KEY, "Status": "Active",
                                                   "CreateDate": "2025-01-10T00:00:00Z"}]}),
    (["get-access-key-last-used"], {"AccessKeyLastUsed": {"LastUsedDate": "2026-12-01T00:00:00Z"}}),
    (["get-login-profile"], {"LoginProfile": {"UserName": "alex@example.com"}}),
    (["list-mfa-devices"], {"MFADevices": []}),
    (["list-groups-for-user"], {"Groups": [{"GroupName": "developers"}]}),
    (["list-attached-user-policies"], {"AttachedPolicies": []}),
    (["list-ssh-public-keys"], {"SSHPublicKeys": [{"SSHPublicKeyId": "APKADEMO", "Status": "Active"}]}),
    (["list-service-specific-credentials"], {"ServiceSpecificCredentials": []}),
    (["iam list-roles"], {"Roles": [
        {"RoleName": "breakglass", "AssumeRolePolicyDocument": {"Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:user/alex@example.com"}}]}},
        {"RoleName": "ci", "AssumeRolePolicyDocument": {"Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}}]}}]}),
    (["list-instances"], {"Instances": [{"InstanceArn": "arn:aws:sso:::instance/ssoins-demo",
                                         "IdentityStoreId": "d-1234567890"}]}),
    (["get-user-id"], {"UserId": "user-demo-1"}),
    (["list-group-memberships-for-member"], {"GroupMemberships": [{"GroupId": "g-demo", "MembershipId": "m-demo"}]}),
    (["describe-group"], {"DisplayName": "cloud-admins"}),
    (["--principal-type USER"], {"AccountAssignments": []}),
    (["--principal-type GROUP"], {"AccountAssignments": [{
        "AccountId": "123456789012", "PermissionSetArn": "arn:aws:sso:::permissionSet/ssoins-demo/ps-demo",
        "PrincipalType": "GROUP", "PrincipalId": "g-demo"}]}),
    (["describe-permission-set"], {"PermissionSet": {"Name": "AdministratorAccess"}}),
    # Azure
    (["az account show"], {"tenantId": "demo-tenant"}),
    (["az account list"], [{"id": _SUB, "name": "demo-subscription", "tenantId": "demo-tenant", "state": "Enabled"}]),
    (["users?$filter"], {"value": [{"id": _OID, "userPrincipalName": "alex@example.com", "mail": "alex@example.com",
                                    "accountEnabled": True, "userType": "Member"}]}),
    (["deletedItems"], {"value": [{"id": _OLD, "mail": "alex@example.com", "deletedDateTime": "2026-12-01T00:00:00Z",
                                   "userPrincipalName": _OLD.replace("-", "") + "alex@example.com"}]}),
    (["transitiveMemberOf"], {"value": [
        {"@odata.type": "#microsoft.graph.directoryRole", "id": "r1", "displayName": "Application Administrator"},
        {"@odata.type": "#microsoft.graph.group", "id": "g1", "displayName": "engineering"}]}),
    (["ownedObjects"], {"value": [{"@odata.type": "#microsoft.graph.application", "id": "a1",
                                   "displayName": "demo-deployer"}]}),
    (["role assignment list", "--include-groups"], [
        {"id": "/subscriptions/%s/ra/1" % _SUB, "principalId": _OID, "roleDefinitionName": "Contributor",
         "scope": "/subscriptions/" + _SUB},
        {"id": "/subscriptions/%s/ra/2" % _SUB, "principalId": "g1", "principalName": "engineering",
         "roleDefinitionName": "Reader", "scope": "/subscriptions/" + _SUB}]),
    (["role assignment list"], [
        {"id": "/subscriptions/%s/ra/4" % _SUB, "principalId": "someone-else", "roleDefinitionName": "Owner",
         "scope": "/subscriptions/" + _SUB},
        {"id": "/subscriptions/%s/ra/3" % _SUB, "principalId": _OLD, "roleDefinitionName": "Reader",
         "scope": "/subscriptions/%s/resourceGroups/demo-rg" % _SUB}]),
    # GitHub
    (["GET user/orgs"], [{"login": "demo-org"}]),
    (["GET user"], {"login": "admin"}),
    (["/invitations"], [{"id": 7, "email": "alex@example.com", "login": None, "role": "direct_member"}]),
    (["demo-org/memberships/alex-dev"], "gh: Not Found (HTTP 404)"),
    (["demo-org/memberships/alex-gh"], {"role": "member", "state": "active"}),
    (["outside_collaborators"], [{"login": "alex-dev"}]),
    (["teams?per_page"], [{"slug": "platform"}, {"slug": "docs"}, {"slug": "design"}]),
    (["teams/docs/memberships/alex-gh"], {"role": "member", "state": "active"}),
    (["teams/platform/memberships/alex-gh"], {"role": "maintainer", "state": "active"}),
    (["teams/design/memberships/alex-gh"], "gh: Not Found (HTTP 404)"),
    (["credential-authorizations?login=alex-gh"], [{"login": "alex-gh", "credential_id": 9,
                                                    "credential_type": "personal access token",
                                                    "authorized_credential_title": None}]),
    (["credential-authorizations"], []),
    (["orgs/demo-org/repos"], [{"name": "infra"}, {"name": "website"}]),
    (["infra/collaborators"], [{"login": "alex-dev", "role_name": "admin"}, {"login": "sam", "role_name": "write"}]),
    (["website/collaborators"], []),
    (["infra/keys"], [{"id": 3, "title": "ci-push", "read_only": False, "added_by": "alex-gh"},
                      {"id": 4, "title": "mirror", "read_only": True, "added_by": "sam"}]),
    (["website/keys"], []),
]

DEMO_HEALTHY = ("sam@example.com's bindings and IAM user, the ci role, the design team, the website "
                "repository and sam's deploy key")


# ---------------------------------------------------------------- output

def ordered(findings):
    """Grouped by provider, the provider with the worst finding first, then worst first inside."""
    def provider(f):
        return f["check"].split("-")[0]
    best = {}
    for f in findings:
        best[provider(f)] = min(best.get(provider(f), 9), RANK[f["severity"]])
    return sorted(findings, key=lambda f: (best[provider(f)], PROVIDERS.index(provider(f)), RANK[f["severity"]]))


def render(result, color):
    codes = {"high": "31;1", "medium": "33", "low": "36"}

    def paint(sev):
        return "\033[%sm%s\033[0m" % (codes[sev], sev.upper()) if color else sev.upper()

    def wrap(text, indent="    ", hang=""):
        return textwrap.fill(text, 80, initial_indent=indent, subsequent_indent=indent + hang,
                             break_long_words=False, break_on_hyphens=False)

    out, current = [], None
    if result["demo"]:
        out += ["DEMO DATA. No cloud was contacted. Nothing below is real.",
                wrap("Healthy in the demo data and correctly not listed: %s." % DEMO_HEALTHY, "")]
    for f in result["findings"]:
        provider = f["check"].split("-")[0]
        if provider != current:
            current = provider
            out += ["", "== %s ==" % NAMES[provider]]
        # where and what hold cloud text: their wrapped lines hang deeper, so none can pose as "Fix:"
        out += ["", "%s  %s" % (paint(f["severity"]), f["check"]), wrap(f["where"], hang="  "),
                wrap(f["what"], hang="  "), wrap("Why: " + f["why"]), "    Fix: " + f["fix"].replace("\n", "\n    ")]
    if result["not_checked"]:
        out += ["", "== NOT CHECKED =="]
        for row in result["not_checked"]:
            out += [wrap("%s: %s" % (row["what"], row["reason"]), "  ")]
    counts = {s: sum(f["severity"] == s for f in result["findings"]) for s in RANK}
    total = "%d findings (%d high, %d medium, %d low)" % (
        len(result["findings"]), counts["high"], counts["medium"], counts["low"])
    if result["not_checked"]:
        total += ", %d not checked. NOT a clean result." % len(result["not_checked"])
    else:
        total += ", everything requested was checked."
    out += ["", "Total: " + total]
    return "\n".join(out).lstrip("\n")


def typed(pattern, label):
    def check(value):
        if len(value) > 254 or not pattern.fullmatch(value):
            raise argparse.ArgumentTypeError("not a valid %s: %r" % (label, value))
        return value
    return check


def parse_args(argv):
    p = argparse.ArgumentParser(prog=TOOL + ".py", allow_abbrev=False,
                                description="List what a departed person's work email can still reach.")
    p.add_argument("email", nargs="?", type=typed(EMAIL_RE, "email address"))
    p.add_argument("--username", action="append", default=[], type=typed(IAM_NAME_RE, "user name"),
                   help="extra AWS user name (repeatable)")
    p.add_argument("--github-user", action="append", default=[], type=typed(GH_NAME_RE, "GitHub user name"))
    p.add_argument("--github-org", action="append", default=[], type=typed(GH_NAME_RE, "GitHub organization"))
    p.add_argument("--scope", action="append", default=[], type=typed(SCOPE_RE, "scope"),
                   help="organizations/ID, folders/ID or projects/ID (default: every visible organization)")
    p.add_argument("--only", help="comma list of: " + ",".join(PROVIDERS))
    p.add_argument("--aws-region", type=typed(re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]"), "region"),
                   help="home region of IAM Identity Center")
    p.add_argument("--cross-check", action="store_true",
                   help="also read the live IAM policy of each Google project found")
    p.add_argument("--max-repos", type=int, default=500)
    p.add_argument("--demo", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=list(RANK),
                   help="exit 1 on a finding at or above this, 3 if none but something could not be checked")
    opts = p.parse_args(argv)
    opts.only = [x.strip() for x in opts.only.split(",")] if opts.only else list(PROVIDERS)
    if not set(opts.only) <= set(PROVIDERS):
        p.error("--only takes: " + ", ".join(PROVIDERS))
    if opts.demo:
        opts.email, opts.github_user, opts.github_org = "alex@example.com", ["alex-gh", "alex-dev"], []
        opts.username, opts.scope, opts.cross_check, opts.aws_region = [], [], True, None
    elif not opts.email:
        p.error("an email address is required (or use --demo)")
    opts.today = datetime.date(2026, 12, 15) if opts.demo else datetime.date.today()
    return opts


def scan(opts, runner):
    tail = []
    if not opts.demo:
        profile = os.environ.get("AWS_PROFILE")
        tail += ["--profile", profile] if profile else []
        tail += ["--region", opts.aws_region] if opts.aws_region else []
    rep = Report(runner, tail)
    checks = {"gcp": check_gcp, "aws": check_aws, "azure": check_azure, "github": check_github}
    for name in PROVIDERS:
        if name not in opts.only:
            rep.skip(NAMES[name], "left out by --only", failed=False)
            continue
        try:
            checks[name](rep, opts)
        except (KeyError, TypeError, AttributeError, ValueError, IndexError) as e:
            rep.skip(NAMES[name], "stopped early on an unexpected response (%s)" % type(e).__name__)
    result = {"tool": TOOL, "version": VERSION, "demo": opts.demo, "findings": ordered(rep.findings),
              "not_checked": rep.not_checked()}
    opts.failed = rep.failed
    return result, rep.checks


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        result, done = scan(opts, demo_runner if opts.demo else subprocess_runner)
    except KeyboardInterrupt:
        print("interrupted: the result is incomplete", file=sys.stderr)
        return 2
    if opts.json:
        print(json.dumps(result, indent=2))
    else:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        print(render(result, color))
    if not done:
        if not opts.json:
            print("Nothing could be checked.")
        return 2
    if opts.fail_on and any(RANK[f["severity"]] <= RANK[opts.fail_on] for f in result["findings"]):
        return 1
    if opts.fail_on and opts.failed:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
