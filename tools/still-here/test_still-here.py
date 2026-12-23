"""Offline tests. No test reaches a real CLI: the runner is faked in process, or PATH holds only stubs.

Fixture shapes follow the CLI and API reference pages listed in README.md. They are written from the
documentation, not captured from a real account.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "still-here.py")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("still_here", SCRIPT)
sh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sh)

EMAIL = "alex@example.com"
PROJECT = "//cloudresourcemanager.googleapis.com/projects/demo-project"
OID = "11111111-2222-3333-4444-555555555555"
OLD = "99999999-8888-7777-6666-555555555555"
SUB = "00000000-0000-0000-0000-000000000001"
KEY = "AK" + "IA" + "TESTTESTTEST9876"
DENIED = "ERROR: PERMISSION_DENIED: the caller does not have permission"


def iam(*pairs):
    return [{"resource": PROJECT, "assetType": "cloudresourcemanager.googleapis.com/Project",
             "project": "projects/123456789012",
             "policy": {"bindings": [{"role": r, "members": [m]} for r, m in pairs]}}]


def value(*rows):
    return {"value": list(rows)}


def assignment(n, principal, role="Contributor"):
    return {"id": "/subscriptions/%s/ra/%d" % (SUB, n), "principalId": principal, "roleDefinitionName": role,
            "scope": "/subscriptions/" + SUB}


# A world is a list of (needles, response). A str response is stderr with exit code 1.
# The first rule whose needles all appear in the command line wins.
GCP = [
    (["organizations list"], [{"name": "organizations/1000000000"}]),
    (['policy:"alex@example.com"'], iam(("roles/viewer", "user:alex@example.com"),
                                         ("roles/iam.serviceAccountTokenCreator", "user:alex@example.com"),
                                         ("roles/viewer", "deleted:user:alex@example.com?uid=1000"))),
    (["search-transitive-groups"], {"memberships": [{"groupKey": [{"id": "eng@example.com"}]}]}),
    (['policy:"eng@example.com"'], iam(("roles/editor", "group:eng@example.com"))),
]
AWS = [
    (["get-caller-identity"], {"Account": "123456789012"}),
    (["list-users"], {"Users": [{"UserName": EMAIL}]}),
    (["list-access-keys"], {"AccessKeyMetadata": [{"AccessKeyId": KEY, "Status": "Active",
                                                   "CreateDate": "2026-01-01T00:00:00+00:00"}]}),
    (["get-access-key-last-used"], {"AccessKeyLastUsed": {"ServiceName": "N/A", "Region": "N/A"}}),
    (["get-login-profile"], {"LoginProfile": {"UserName": EMAIL}}),
    (["list-mfa-devices"], {"MFADevices": []}),
    (["list-groups-for-user"], {"Groups": []}),
    (["list-attached-user-policies"], {"AttachedPolicies": []}),
    (["list-ssh-public-keys"], {"SSHPublicKeys": [{"SSHPublicKeyId": "APKATEST", "Status": "Active"}]}),
    (["list-service-specific-credentials"], {"ServiceSpecificCredentials": []}),
    (["list-roles"], {"Roles": [{"RoleName": "ops", "AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::123456789012:user/team/alex@example.com"]}}]}}]}),
    (["list-instances"], {"Instances": [{"InstanceArn": "arn:aws:sso:::instance/ssoins-test",
                                         "IdentityStoreId": "d-1234567890"}]}),
    (["get-user-id"], {"UserId": "u-1"}),
    (["list-group-memberships-for-member"], {"GroupMemberships": [{"GroupId": "g-1", "MembershipId": "m-1"}]}),
    (["describe-group"], {"DisplayName": "ops"}),
    (["--principal-type USER"], {"AccountAssignments": [
        {"AccountId": "123456789012", "PermissionSetArn": "ps-1", "PrincipalType": "USER", "PrincipalId": "u-1"}]}),
    (["--principal-type GROUP"], {"AccountAssignments": []}),
    (["describe-permission-set"], {"PermissionSet": {"Name": "ReadOnly"}}),
]
AZURE = [
    (["account show"], {"tenantId": "t"}),
    (["account list"], [{"id": SUB, "name": "demo", "tenantId": "t", "state": "Enabled"}]),
    (["users?$filter"], value({"id": OID, "userPrincipalName": EMAIL, "accountEnabled": True})),
    (["deletedItems"], value({"id": OLD, "userPrincipalName": OLD.replace("-", "") + EMAIL,
                              "deletedDateTime": "2026-12-01T00:00:00Z"})),
    (["transitiveMemberOf"], value(
        {"@odata.type": "#microsoft.graph.directoryRole", "id": "r1", "displayName": "Global Administrator"},
        {"@odata.type": "#microsoft.graph.group", "id": "g1", "displayName": "eng"})),
    (["ownedObjects"], value({"@odata.type": "#microsoft.graph.servicePrincipal", "id": "s1", "displayName": "ci"})),
    (["role assignment list", "--include-groups"], [assignment(1, OID), assignment(2, "g1", "Reader")]),
    (["role assignment list"], [assignment(3, OLD), assignment(4, "other")]),
]
GITHUB = [
    (["GET user/orgs"], [{"login": "demo-org"}]),
    (["GET user"], {"login": "admin"}),
    (["/invitations"], [{"id": 1, "email": "Alex@Example.com", "role": "direct_member"}]),
    (["orgs/demo-org/memberships/alex-gh"], {"role": "member", "state": "active"}),
    (["outside_collaborators"], [{"login": "Alex-GH"}]),
    (["teams?per_page"], [{"slug": "a"}, {"slug": "b"}]),
    (["teams/a/memberships"], {"role": "maintainer"}),
    (["teams/b/memberships"], {"role": "member"}),
    (["credential-authorizations"], [{"login": "alex-gh", "credential_id": 5, "credential_type": "SSH key",
                                      "token_last_eight": "abcd1234"}]),
    (["orgs/demo-org/repos"], [{"name": "infra"}]),
    (["infra/collaborators"], [{"login": "alex-gh", "role_name": "write"}]),
    (["infra/keys"], [{"id": 2, "title": "k", "read_only": True, "added_by": "alex-gh"}]),
]
WORLDS = {"gcp": GCP, "aws": AWS, "azure": AZURE, "github": GITHUB}
ARGS = {"gcp": [], "aws": [], "azure": [], "github": ["--github-user", "alex-gh"]}


class Fake:
    def __init__(self, rules):
        self.rules, self.calls = rules, []

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        line = " ".join(argv).replace("%27", "'")
        line = line.replace("%24", "$")
        for needles, data in self.rules:
            if all(n in line for n in needles):
                if isinstance(data, str):
                    return 1, "", data
                return 0, data.raw if isinstance(data, Raw) else json.dumps(data), ""
        return 1, "", "unexpected call in test: " + line


class Raw:
    def __init__(self, raw):
        self.raw = raw


def scan(provider, override=(), extra=()):
    fake = Fake(list(override) + WORLDS[provider])
    opts = sh.parse_args([EMAIL, "--only", provider] + ARGS[provider] + list(extra))
    result, done = sh.scan(opts, fake)
    return result, done, fake


def checks(result):
    return {f["check"] for f in result["findings"]}


def reasons(result):
    return " | ".join(r["what"] + ": " + r["reason"] for r in result["not_checked"])


class EveryCheck(unittest.TestCase):
    def pair(self, provider, check, *good):
        """The check fires on the bad world, and not once the near-miss rules replace part of it."""
        bad, _, _ = scan(provider)
        self.assertIn(check, checks(bad))
        ok, _, _ = scan(provider, good)
        self.assertNotIn(check, checks(ok))
        self.assertNotIn("unexpected", reasons(ok))

    near_gcp = (['policy:"alex@example.com"'], iam(
        ("roles/viewer", "user:not-alex@example.com"), ("roles/viewer", "user:alex@example.com.au"),
        ("roles/viewer", "group:alex@example.com"), ("roles/viewer", "deleted:user:alex@example.co?uid=1")))

    def test_gcp_binding(self):
        self.pair("gcp", "gcp-binding", self.near_gcp)

    def test_gcp_impersonation(self):
        self.pair("gcp", "gcp-impersonation",
                  (['policy:"alex@example.com"'], iam(("roles/iam.serviceAccountViewer", "user:alex@example.com"))))

    def test_gcp_deleted_binding(self):
        self.pair("gcp", "gcp-deleted-binding", self.near_gcp)

    def test_gcp_group_binding(self):
        self.pair("gcp", "gcp-group-binding",
                  (['policy:"eng@example.com"'], iam(("roles/editor", "group:data-eng@example.com"))))

    def test_aws_iam_user(self):
        self.pair("aws", "aws-iam-user", (["list-users"], {"Users": [{"UserName": "alexa"}, {"UserName": "sam"}]}))

    def test_aws_console_password(self):
        self.pair("aws", "aws-console-password",
                  (["get-login-profile"], "An error occurred (NoSuchEntity): Login Profile cannot be found."))

    def test_aws_access_key(self):
        self.pair("aws", "aws-access-key", (["list-access-keys"], {"AccessKeyMetadata": []}))

    def test_aws_other_credential(self):
        self.pair("aws", "aws-other-credential", (["list-ssh-public-keys"], {"SSHPublicKeys": [
            {"SSHPublicKeyId": "APKATEST", "Status": "Inactive"}]}))

    def test_aws_trust_policy(self):
        self.pair("aws", "aws-trust-policy", (["list-roles"], {"Roles": [{"RoleName": "ops", "AssumeRolePolicyDocument": {
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:user/alex@example.com.au"}},
                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/alex@example.com"}},
                {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::123456789012:user/alex@example.com"}}]}}]}))

    no_sso_user = (["get-user-id"], "An error occurred (ResourceNotFoundException): USER not found.")

    def test_aws_sso_user(self):
        self.pair("aws", "aws-sso-user", self.no_sso_user)

    def test_aws_sso_group(self):
        self.pair("aws", "aws-sso-group", (["list-group-memberships-for-member"], {"GroupMemberships": []}))

    def test_aws_sso_assignment(self):
        self.pair("aws", "aws-sso-assignment", (["--principal-type USER"], {"AccountAssignments": []}))

    def test_azure_account_enabled(self):
        self.pair("azure", "azure-account-enabled",
                  (["users?$filter"], value({"id": OID, "userPrincipalName": EMAIL, "accountEnabled": False})))

    def test_azure_directory_role(self):
        self.pair("azure", "azure-directory-role", (["transitiveMemberOf"], value(
            {"@odata.type": "#microsoft.graph.group", "id": "g1", "displayName": "Global Administrators list"})))

    def test_azure_group(self):
        self.pair("azure", "azure-group", (["transitiveMemberOf"], value()))

    def test_azure_owned_object(self):
        self.pair("azure", "azure-owned-object", (["ownedObjects"], value(
            {"@odata.type": "#microsoft.graph.device", "id": "d1", "displayName": "laptop"})))

    def test_azure_role(self):
        self.pair("azure", "azure-role", (["role assignment list", "--include-groups"], [assignment(2, "g1")]))

    def test_azure_role_group(self):
        self.pair("azure", "azure-role-group", (["role assignment list", "--include-groups"], [assignment(1, OID)]))

    def test_azure_role_orphaned(self):
        self.pair("azure", "azure-role-orphaned", (["role assignment list"], [assignment(4, "other")]),
                  (["role assignment list", "--include-groups"], []))
        others, _, _ = scan("azure", [(["role assignment list", "--include-groups"], []),
                                      (["role assignment list"], [assignment(4, "other")])])
        self.assertFalse({c for c in checks(others) if c.startswith("azure-role")}, "someone else's assignment is listed")

    def test_azure_soft_deleted(self):
        self.pair("azure", "azure-soft-deleted", (["deletedItems"], value(
            {"id": OLD, "userPrincipalName": OLD.replace("-", "") + "not-alex@example.com"})))

    def test_github_invitation(self):
        self.pair("github", "github-invitation", (["/invitations"], [{"id": 1, "email": "alexa@example.com"}]))

    def test_github_org_member(self):
        self.pair("github", "github-org-member",
                  (["orgs/demo-org/memberships/alex-gh"], "gh: Not Found (HTTP 404)"))

    def test_github_outside_collaborator(self):
        self.pair("github", "github-outside-collaborator", (["outside_collaborators"], [{"login": "alex-gh2"}]))

    def test_github_team_maintainer(self):
        self.pair("github", "github-team-maintainer", (["teams/a/memberships"], {"role": "member"}))

    def test_github_team_member(self):
        self.pair("github", "github-team-member", (["teams/b/memberships"], "gh: Not Found (HTTP 404)"),
                  (["teams/a/memberships"], "gh: Not Found (HTTP 404)"))

    def test_github_repo_access(self):
        self.pair("github", "github-repo-access", (["infra/collaborators"], [{"login": "alex-g"}]))

    def test_github_deploy_key(self):
        self.pair("github", "github-deploy-key", (["infra/keys"], [{"id": 2, "added_by": "sam"}]))

    def test_github_sso_credential(self):
        self.pair("github", "github-sso-credential", (["credential-authorizations"], [{"login": "sam"}]))


class Behaviour(unittest.TestCase):
    def test_every_scan_of_a_bad_world_is_clean_of_parse_errors(self):
        for provider in WORLDS:
            result, _, _ = scan(provider)
            self.assertNotIn("unexpected", reasons(result), provider)

    def test_severity_and_commands(self):
        rows = {f["check"]: f for p in WORLDS for f in scan(p)[0]["findings"]}
        self.assertEqual(rows["gcp-impersonation"]["severity"], "high")
        self.assertEqual(rows["azure-directory-role"]["severity"], "high")
        self.assertIn("gcloud projects remove-iam-policy-binding demo-project", rows["gcp-impersonation"]["fix"])
        self.assertIn("--member=user:alex@example.com", rows["gcp-impersonation"]["fix"])
        self.assertIn("servicePrincipals/s1/owners/", rows["azure-owned-object"]["fix"])
        self.assertIn("never or unknown", rows["github-deploy-key"]["what"])

    def test_access_key_is_masked_and_token_tail_not_printed(self):
        text = json.dumps(scan("aws")[0]) + json.dumps(scan("github")[0])
        self.assertNotIn(KEY, text)
        self.assertIn("****9876", text)
        self.assertNotIn("abcd1234", text)

    def test_local_part_match_is_flagged_as_unconfirmed(self):
        result, _, _ = scan("aws", [(["list-users"], {"Users": [{"UserName": "alex"}]})])
        row = next(f for f in result["findings"] if f["check"] == "aws-iam-user")
        self.assertIn("confirm it is the same person", row["why"])

    def test_cross_check_reports_what_the_index_missed(self):
        live = (["get-iam-policy"], {"bindings": [{"role": "roles/owner", "members": ["user:alex@example.com"]},
                                                  {"role": "roles/viewer", "members": ["user:alex@example.com"]}]})
        result, _, _ = scan("gcp", [live], ["--cross-check"])
        missed = [f for f in result["findings"] if "not in the search index" in f["what"]]
        self.assertEqual([f["what"].split()[0] for f in missed], ["roles/owner"])

    def test_permission_error_is_not_checked_never_clean(self):
        for provider, needle in (("gcp", "search-all-iam-policies"), ("aws", "list-users"),
                                 ("azure", "users?$filter"), ("github", "/repos?")):
            result, _, _ = scan(provider, [([needle], DENIED)])
            self.assertIn("permission denied", reasons(result), provider)
            text = sh.render(result, False)
            self.assertIn("NOT CHECKED", text)
            self.assertTrue(text.splitlines()[-1].endswith("NOT a clean result."), provider)

    def test_not_signed_in_names_the_provider(self):
        for provider, needle, name, message in (
                ("gcp", "organizations list", "Google Cloud", "You do not currently have an active account"),
                ("aws", "get-caller-identity", "AWS", "Unable to locate credentials"),
                ("azure", "account show", "Azure / Entra", "Please run 'az login' to setup account."),
                ("github", "GET user", "GitHub", "please run: gh auth login")):
            result, done, _ = scan(provider, [([needle], message)])
            self.assertEqual(done, 0, provider)
            self.assertTrue(any(r["what"].startswith(name) and "not signed in" in r["reason"]
                                for r in result["not_checked"]), provider)

    def test_discovery_alone_is_not_a_check(self):
        self.assertEqual(scan("gcp", [(["search-all-iam-policies"], DENIED)])[1], 0)
        self.assertEqual(scan("gcp", [(["organizations list"], [])])[1], 0)

    def test_failed_directory_read_does_not_claim_no_user(self):
        result, _, _ = scan("azure", [(["users?$filter"], DENIED), (["deletedItems"], DENIED)])
        self.assertIn("could not be looked up", reasons(result))
        self.assertNotIn("matched", reasons(result))

    def test_left_out_providers_are_listed(self):
        result, _, _ = scan("aws")
        for name in ("Google Cloud", "Azure / Entra", "GitHub"):
            self.assertIn(name + ": left out by --only", reasons(result))

    def test_no_github_user_is_not_checked(self):
        fake = Fake(GITHUB)
        result, _ = sh.scan(sh.parse_args([EMAIL, "--only", "github"]), fake)
        self.assertIn("no --github-user", reasons(result))
        self.assertEqual(checks(result), {"github-invitation"})

    def test_truncated_list_is_not_checked(self):
        result, _, _ = scan("aws", [(["list-users"], {"Users": [], "IsTruncated": True})])
        self.assertIn("truncated", reasons(result))

    def test_repo_cap_is_not_checked(self):
        result, _, _ = scan("github", extra=["--max-repos", "0"])
        self.assertIn("--max-repos", reasons(result))

    def test_graph_next_page_is_followed(self):
        first = {"value": [], "@odata.nextLink": sh.GRAPH + "page2"}
        second = value({"id": OID, "userPrincipalName": EMAIL, "accountEnabled": True})
        result, _, _ = scan("azure", [(["users?$filter"], first), (["v1.0/page2"], second)])
        self.assertIn("azure-account-enabled", checks(result))

    def test_gh_concatenated_pages(self):
        pages = Raw('[{"name":"one"}]\n[{"name":"infra"}]')
        result, _, _ = scan("github", [(["orgs/demo-org/repos"], pages), (["one/collaborators"], []),
                                       (["one/keys"], [])])
        self.assertIn("github-repo-access", checks(result))

    def test_unparseable_output_is_not_checked(self):
        result, _, _ = scan("aws", [(["list-users"], Raw("<html>"))])
        self.assertIn("could not parse", reasons(result))

    def test_control_and_bidi_characters_are_stripped(self):
        evil = "o\x1b[31mps\u202e\u2066\n\x9b"
        result, _, _ = scan("azure", [(["transitiveMemberOf"], value(
            {"@odata.type": "#microsoft.graph.group", "id": "g1", "displayName": evil}))])
        text = sh.render(result, False) + json.dumps(result, ensure_ascii=False)
        for bad in ("\x1b", "\u202e", "\u2066", "\x9b", "\\u001b"):
            self.assertNotIn(bad, text)
        self.assertIn("Entra group o[31mps", text)

    def test_hostile_names_are_shell_quoted(self):
        name = "x; rm -rf ~"
        self.assertEqual(sh.cmd("gcloud", name), "gcloud 'x; rm -rf ~'")


HOSTILE = ["a'b", "a;b", "a\nb", "a$(x)", "a`x`", "-a", "--all=1", "a' ; x $(x) `x`"]


def everything(name):
    """An answer to every read, with the hostile name wherever a cloud value can sit."""
    def runner(argv, timeout):
        line = " ".join(argv)
        data = {}
        if "list-access-keys" in line:
            data = {"AccessKeyMetadata": [{"AccessKeyId": name, "Status": "Active"}]}
        elif "list-ssh-public-keys" in line:
            data = {"SSHPublicKeys": [{"SSHPublicKeyId": name, "Status": "Active"}]}
        elif "list-service-specific" in line:
            data = {"ServiceSpecificCredentials": [{"ServiceSpecificCredentialId": name, "Status": "Active"}]}
        elif "list-roles" in line:
            data = {"Roles": [{"RoleName": name, "AssumeRolePolicyDocument": {"Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:user/" + name}}]}}]}
        elif "list-instances" in line:
            data = {"Instances": [{"InstanceArn": name, "IdentityStoreId": name}]}
        elif "get-user-id" in line:
            data = {"UserId": name}
        elif "list-group-memberships" in line:
            data = {"GroupMemberships": [{"GroupId": name, "MembershipId": name}]}
        elif "list-account-assignments" in line:
            data = {"AccountAssignments": [{"AccountId": name, "PermissionSetArn": name,
                                            "PrincipalType": "USER", "PrincipalId": name}]}
        elif "users?$filter" in line.replace("%24", "$"):
            data = value({"id": OID, "userPrincipalName": EMAIL, "accountEnabled": True})
        elif "transitiveMemberOf" in line:
            data = value({"@odata.type": "#microsoft.graph.directoryRole", "id": name},
                         {"@odata.type": "#microsoft.graph.group", "id": name})
        elif "ownedObjects" in line:
            data = value(*[{"@odata.type": "#microsoft.graph." + kind, "id": name}
                           for kind in ("application", "servicePrincipal", "group")])
        elif "/invitations" in line:
            data = [{"id": name, "email": EMAIL}]
        elif "credential-authorizations" in line:
            data = [{"login": name, "credential_id": name}]
        elif "/teams?" in line:
            data = [{"slug": "docs"}]
        elif "/repos?" in line:
            data = [{"name": "infra"}]
        elif "infra/keys" in line:
            data = [{"id": name, "added_by": name}]
        elif "collaborators" in line:
            data = [{"login": name}]
        return 0, json.dumps(data), ""
    return runner


class Hardening(unittest.TestCase):
    def removals(self, name):
        rep = sh.Report(everything(name))
        opts = sh.parse_args([EMAIL])
        opts.github_user = [name]
        # the read gate refuses some of these names, switch it off so every removal gets built
        with mock.patch.object(sh, "check_allowed"):
            sh.check_aws_user(rep, opts, name, True)
            sh.check_aws_trust(rep, opts, "1", [name])
            sh.check_aws_sso(rep, opts)
            sh.check_azure(rep, opts)
            sh.check_github_org(rep, opts, name)
        for n, deleted, principal in ((1, False, OID), (2, True, OID), (3, False, name)):
            sh.az_role_row(rep, {"id": name, "principalId": principal, "scope": str(n)}, OID, deleted)
        for kind in ("Organization", "Folder", "Project"):
            sh.gcp_row(rep, "//x/" + name, "cloudresourcemanager.googleapis.com/" + kind, name,
                       "user:" + name, True, EMAIL)
        for kind in ("iam.googleapis.com/ServiceAccount", "storage.googleapis.com/Bucket", "other/Thing"):
            sh.gcp_row(rep, "//x/" + name, kind, name, "user:" + name, None, EMAIL)
        sh.gcp_row(rep, "//x/p", "other", "roles/x", "group:" + name, None, EMAIL, group=name)
        return rep.findings

    def test_hostile_names_stay_one_argument_and_are_never_options(self):
        literal = {"-X", "--user-name", "--access-key-id", "--status", "--ssh-public-key-id",
                   "--service-specific-credential-id", "--role-name", "--identity-store-id", "--user-id",
                   "--membership-id", "--instance-arn", "--target-id", "--target-type", "--permission-set-arn",
                   "--principal-type", "--principal-id", "--ids", "--group", "--member-id", "--id",
                   "--account-enabled", "--method", "--url", "--owner-object-id", "--all"}
        for name in HOSTILE:
            shown = sh.clean(name)
            findings = self.removals(name)
            self.assertEqual({f["check"] for f in findings}, {
                "aws-iam-user", "aws-console-password", "aws-access-key", "aws-other-credential",
                "aws-trust-policy", "aws-sso-user", "aws-sso-group", "aws-sso-assignment",
                "azure-account-enabled", "azure-directory-role", "azure-group", "azure-owned-object",
                "azure-role", "azure-role-orphaned", "azure-role-group", "github-invitation",
                "github-org-member", "github-outside-collaborator", "github-team-member", "github-sso-credential",
                "github-repo-access", "github-deploy-key", "gcp-binding", "gcp-group-binding"})
            for f in findings:
                command = f["fix"].split("\n")[0]
                if command.startswith("#"):  # advice only, nothing to run
                    continue
                words = shlex.split(command)
                if shown in command or shlex.quote(shown) in command:
                    self.assertTrue(any(shown in w for w in words), command)
                for w in words:
                    if w.startswith("-") and w not in literal:
                        self.assertRegex(w, r"^--[a-z-]+=", command)
                self.assertNotIn(shown, words if shown.startswith("-") else [], command)
                for stray in (";", "x", "$(x)", "`x`"):
                    self.assertNotIn(stray, words, command)

    def test_printed_aws_commands_carry_profile_and_region(self):
        with mock.patch.dict(os.environ, {"AWS_PROFILE": "audit"}):
            result, _, _ = scan("aws", extra=["--aws-region", "eu-west-1"])
        commands = [line for f in result["findings"] for line in f["fix"].split("\n") if "aws " in line
                    and not line.startswith("# edit")]
        printed = [c for c in commands if re.search(r"aws (iam|identitystore|sso-admin) [a-z-]+ --", c)]
        self.assertTrue(printed)
        for command in printed:
            self.assertIn("--profile audit --region eu-west-1", command)

    def test_comments_are_on_their_own_line(self):
        result, _, _ = scan("aws")
        for f in result["findings"]:
            for line in f["fix"].split("\n"):
                self.assertTrue(line.startswith("#") or " # " not in line, line)
        self.assertIn("\n    # only after", sh.render(result, False))

    def test_cloud_text_cannot_start_a_fix_line(self):
        rep = sh.Report(None)
        rep.find("github-deploy-key", "high", "repo o/r", "ci" + " " * 9 + "A" * 70 + " Fix: run-this", "w", "gh x")
        text = sh.render({"demo": False, "findings": rep.findings, "not_checked": []}, False)
        self.assertEqual([ln for ln in text.splitlines() if ln.startswith("    Fix: run-this")], [])
        self.assertNotIn("ci  ", text)

    def test_mistyped_github_user_is_reported(self):
        result, _, _ = scan("github", [(["users/alex-gh"], "gh: Not Found (HTTP 404)")])
        self.assertIn("GitHub user alex-gh: not found", reasons(result))

    def test_exit_3_only_with_fail_on_and_a_failed_read(self):
        clean_world = [(['policy:"alex@example.com"'], []), (["search-transitive-groups"], {"memberships": []})] + GCP

        def code(rules, *extra):
            with mock.patch.object(sh, "subprocess_runner", Fake(rules)), \
                    contextlib.redirect_stdout(io.StringIO()):
                return sh.main([EMAIL, "--only", "gcp"] + list(extra))
        self.assertEqual(code(clean_world, "--fail-on", "low"), 0)
        denied = [(["search-transitive-groups"], DENIED)] + clean_world
        self.assertEqual(code(denied), 0)
        self.assertEqual(code(denied, "--fail-on", "low"), 3)


class Gate(unittest.TestCase):
    def test_reads_are_allowed(self):
        for argv in (["gcloud", "projects", "get-iam-policy", "demo-project", "--format=json"],
                     ["aws", "iam", "list-users", "--output", "json"],
                     ["az", "rest", "--method", "get", "--url", sh.GRAPH + "users", "--output", "json"],
                     ["gh", "api", "--method", "GET", "user", "--paginate"]):
            sh.check_allowed(argv)

    def test_writes_are_refused(self):
        url = sh.GRAPH + "users"
        for argv in (
                ["gcloud", "projects", "remove-iam-policy-binding", "p", "--member=user:a@example.com"],
                ["gcloud", "projects", "set-iam-policy", "p", "policy.json"],
                ["gcloud", "projects", "get-iam-policy", "p", "--impersonate-service-account=x@example.com"],
                ["aws", "iam", "delete-user", "--user-name", "x"],
                ["aws", "iam", "list-users", "--endpoint-url", "https://example.com"],
                ["aws", "iam", "list-users", "--user-name", "file:///etc/passwd"],
                ["az", "role", "assignment", "delete", "--ids", "x"],
                ["az", "rest", "--method", "delete", "--url", url],
                ["az", "rest", "--method", "get", "--url", url, "--method", "delete"],
                ["az", "rest", "--method", "get", "--url", url, "--body", "{}"],
                ["az", "rest", "--method", "get", "--url", "https://example.com/"],
                ["az", "rest", "--url", url],
                ["gh", "api", "-X", "DELETE", "orgs/o/members/u"],
                ["gh", "api", "--method", "DELETE", "orgs/o/members/u"],
                ["gh", "api", "--method", "GET", "x", "-f", "a=b"],
                ["gh", "api", "--method", "GET", "x", "-F", "a=b"],
                ["gh", "api", "--method", "GET", "x", "--field=a=b"],
                ["gh", "api", "--method", "GET", "x", "--raw-field=a=b"],
                ["gh", "api", "--method", "GET", "x", "--input", "f"],
                ["gh", "api", "--method", "GET", "x", "-X", "PUT"],
                ["gh", "api", "--method", "GET", "graphql"],
                ["gh", "repo", "delete", "o/r"],
                ["rm", "-rf", "x"]):
            with self.assertRaises(sh.Refused, msg=argv):
                sh.check_allowed(argv)

    def test_refused_call_never_reaches_the_runner(self):
        fake = Fake([])
        with self.assertRaises(sh.CliError):
            sh.Report(fake).call(["aws", "iam", "delete-user", "--user-name", "x"])
        self.assertEqual(fake.calls, [])

    def test_injection_in_arguments_is_rejected(self):
        bad = ["a' or '1'='1@example.com", 'a"@example.com', "alex@example.com' or startswith(mail,'",
               "alex@example.com OR policy:*", "alex @example.com", "alex@example.com ", "alex@example.com\n",
               "-x@example.com", "@file@example.com", "alex@example", "alex@@example.com", "a@b.com)&$top=1",
               "o'brien@example.com", "*@example.com", "x" * 300 + "@example.com"]
        for email in bad:
            with self.assertRaises(SystemExit, msg=repr(email)) as caught:
                with contextlib.redirect_stderr(io.StringIO()):
                    sh.parse_args([email])
            self.assertEqual(caught.exception.code, 2)
        for args in (["--github-user", "a/../b"], ["--github-org", "o?x=1"], ["--username", "-x"],
                     ["--scope", "organizations/1 --impersonate"]):
            with self.assertRaises(SystemExit, msg=args), contextlib.redirect_stderr(io.StringIO()):
                sh.parse_args([EMAIL] + args)

    def test_plus_and_percent_are_url_encoded(self):
        fake = Fake(AZURE)
        sh.scan(sh.parse_args(["a+b%c@example.com", "--only", "azure"]), fake)
        url = next(a[5] for a in fake.calls if a[1] == "rest" and "users?" in a[5])
        self.assertIn("a%2Bb%25c%40example.com", url)


class Demo(unittest.TestCase):
    def test_demo_shows_every_check(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(sh.main(["--demo", "--json"]), 0)
        data = json.loads(out.getvalue())
        self.assertTrue(data["demo"])
        wanted = {n[5:].replace("_", "-") for n in dir(EveryCheck) if n.startswith("test_")}
        self.assertEqual(checks(data), wanted)
        self.assertNotIn("sam@example.com", out.getvalue())
        self.assertEqual(set(data), {"tool", "version", "demo", "findings", "not_checked"})
        for f in data["findings"]:
            self.assertEqual(set(f), {"check", "severity", "where", "what", "why", "fix"})


STUB = """#!%s
import json, os, sys
name = os.path.basename(sys.argv[0])
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps([name] + sys.argv[1:]) + "\\n")
line = " ".join([name] + sys.argv[1:])
for needles, data in json.load(open(os.environ["STUB_DATA"])):
    if all(n in line for n in needles):
        if isinstance(data, str):
            sys.exit(data)
        print(json.dumps(data))
        sys.exit(0)
sys.exit("unexpected call: " + line)
"""


class CommandLine(unittest.TestCase):
    """Runs the script as a user would, with PATH holding nothing but stub CLIs."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def run_tool(self, args, rules=None, tools=("gcloud",)):
        for tool in tools:
            path = os.path.join(self.dir, tool)
            with open(path, "w") as f:
                f.write(STUB % sys.executable)
            os.chmod(path, 0o755)
        data = os.path.join(self.dir, "data.json")
        with open(data, "w") as f:
            json.dump(GCP if rules is None else rules, f)
        env = {"PATH": self.dir, "STUB_DATA": data, "STUB_LOG": os.path.join(self.dir, "log"), "HOME": self.dir}
        return subprocess.run([sys.executable, "-B", SCRIPT] + args, capture_output=True, text=True, env=env)

    def test_exit_codes(self):
        base = [EMAIL, "--only", "gcp"]
        self.assertEqual(self.run_tool(base).returncode, 0)
        self.assertEqual(self.run_tool(base + ["--fail-on", "high"]).returncode, 1)
        viewer = [GCP[0], (['policy:"alex@example.com"'], iam(("roles/viewer", "user:alex@example.com"))),
                  (["search-transitive-groups"], {"memberships": []})]
        self.assertEqual(self.run_tool(base + ["--fail-on", "high"], viewer).returncode, 0)
        self.assertEqual(self.run_tool(base + ["--fail-on", "medium"], viewer).returncode, 1)
        self.assertEqual(self.run_tool(["not-an-email"]).returncode, 2)
        self.assertEqual(self.run_tool([]).returncode, 2)

    def test_nothing_installed_exits_2_and_names_each_provider(self):
        done = self.run_tool([EMAIL, "--json"], tools=())
        self.assertEqual(done.returncode, 2)
        rows = json.loads(done.stdout)["not_checked"]
        self.assertEqual({r["what"] for r in rows}, {"Google Cloud", "AWS", "Azure / Entra", "GitHub"})
        self.assertTrue(all("not installed" in r["reason"] for r in rows))

    def test_json_is_alone_on_stdout_and_only_reads_are_run(self):
        done = self.run_tool([EMAIL, "--json", "--only", "gcp", "--cross-check"],
                             GCP + [(["get-iam-policy"], {"bindings": []})])
        self.assertEqual(done.returncode, 0, done.stderr)
        json.loads(done.stdout)
        with open(os.path.join(self.dir, "log")) as f:
            calls = [json.loads(line) for line in f]
        self.assertEqual(len(calls), 5)
        for argv in calls:
            sh.check_allowed(argv)

    def test_text_output_last_line_and_no_colour(self):
        done = self.run_tool([EMAIL, "--only", "gcp"])
        self.assertIn("NOT a clean result.", done.stdout.strip().splitlines()[-1])
        self.assertNotIn("\x1b", done.stdout)

    def test_demo_needs_no_cli(self):
        done = self.run_tool(["--demo"], tools=())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("DEMO DATA", done.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "log")))


if __name__ == "__main__":
    unittest.main()
