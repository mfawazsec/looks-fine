# still-here

Someone left. Give it their work email and it lists what they can still reach in Google Cloud, AWS,
Azure / Entra and GitHub, with the command to remove each item. It reads only. It never runs the removals.

## What it finds

| Cloud | Findings |
|---|---|
| Google Cloud | direct IAM bindings, roles that let them act as a service account, roles held through a group, bindings left for `deleted:user:` |
| AWS | IAM user, console password, access keys, SSH and service credentials, role trust policies naming them, Identity Center user, groups and account assignments |
| Azure / Entra | enabled account, soft-deleted user, Azure role assignments (direct, through groups, and left behind by a deleted user), directory roles, groups, owned apps and service principals |
| GitHub | pending invitation, membership, outside collaborator, team member or maintainer, direct repository access, deploy keys they added, SSO-authorized tokens and SSH keys |

## Quick start

```
curl -O https://raw.githubusercontent.com/mfawazsec/looks-fine/main/tools/still-here/still-here.py
python3 still-here.py --demo                      # fake data, needs no cloud and no login
python3 still-here.py alex@example.com --github-user alex-gh
python3 still-here.py alex@example.com --only gcp --scope organizations/1000000000 --cross-check
python3 still-here.py alex@example.com --json --fail-on high
```

Python 3.9 or newer, standard library only. It uses whichever of `gcloud`, `aws`, `az` and `gh` are
installed and signed in. Other options: `--username` (extra AWS user name), `--github-org`,
`--aws-region` (home region of Identity Center), `--max-repos` (default 500).

A work email cannot be reliably turned into a GitHub username, so pass `--github-user`. Without it only
pending invitations to that email are checked.

## Sample output

```
== Google Cloud ==

HIGH  gcp-impersonation
    iam.googleapis.com/projects/demo-project/serviceAccounts/deploy@demo-project.iam.gserviceaccount.com
    roles/iam.serviceAccountTokenCreator for user:alex@example.com
    Why: This role lets the person act as a service account, with whatever that
    account can do.
    Fix: gcloud iam service-accounts remove-iam-policy-binding deploy@demo-project.iam.gserviceaccount.com --member=user:alex@example.com --role=roles/iam.serviceAccountTokenCreator

== NOT CHECKED ==
  Google Cloud service account keys and other copied secrets: keys the person
  downloaded cannot be traced to them from IAM

Total: 29 findings (13 high, 12 medium, 4 low), 13 not checked. NOT a clean result.
```

Anything not signed in, not installed, denied, truncated or left out by `--only` is listed under
NOT CHECKED. Some limits always apply, so read that section even when there are no findings.
Exit codes: 0 finished, 1 a finding at or above `--fail-on`, 2 nothing could be checked or bad arguments,
3 (only with `--fail-on`) no such finding, but a read failed, was denied or came back incomplete. A
`--github-user` that does not exist is reported as not found. Printed `aws` commands carry the
`AWS_PROFILE` and `--aws-region` the run used.

## Minimum permissions

- **Google Cloud:** `roles/cloudasset.viewer` on the organization, the Cloud Asset API enabled, and
  permission to see the organization (or pass `--scope`). `--cross-check` needs
  `resourcemanager.projects.getIamPolicy`. Group lookup needs Cloud Identity read access and may need a
  paid edition. If it fails it is reported as not checked.
- **AWS:** `iam:ListUsers`, `ListRoles`, `GetLoginProfile`, `ListAccessKeys`, `GetAccessKeyLastUsed`,
  `ListMFADevices`, `ListSSHPublicKeys`, `ListServiceSpecificCredentials`, `ListGroupsForUser`,
  `ListAttachedUserPolicies`; `sso:ListInstances`, `ListAccountAssignmentsForPrincipal`,
  `DescribePermissionSet`; `identitystore:GetUserId`, `ListGroupMembershipsForMember`, `DescribeGroup`.
  Account assignments need the management or delegated administrator account.
- **Azure / Entra:** Reader on the subscriptions, and a directory role that can read users, deleted
  users, memberships and owned objects. Which built-in role is the least for deleted users was not verified.
- **GitHub:** an organization owner signed in to `gh` with `read:org` and `repo`. Deploy keys need
  repository admin. SSO credential listing needs GitHub Enterprise Cloud with SAML. Running the removal
  commands needs more, for example `admin:org`.

## Azure role assignments after a user is deleted

Azure RBAC assignments are keyed on the object id. Microsoft's RBAC troubleshooting page says:

> "If you assign a role to a security principal and then you later delete that security principal
> without first removing the role assignment, the security principal will be listed as **Identity not
> found** and an **Unknown** type."

Microsoft's recovery page says a soft-deleted object "can be restored for 30 days", and for users: "All
properties maintained, including ObjectID, group memberships, roles, licenses, and application
assignments". I found no Microsoft page that says in so many words that Azure RBAC assignments work
again after a restore. Because the object id is kept, assume they do until you have removed them.

## What it does not cover

- Google: Workspace or Cloud Identity account status, service account keys they downloaded, projects
  outside the searched scopes, deny policies, object ACLs. The asset index is eventually consistent and
  not every resource type is searchable.
- AWS: one account per run for IAM and trust policies (use `AWS_PROFILE`), resource policies, Identity
  Center application assignments, sessions already issued. IAM users are matched by name, not tags.
- Azure: other tenants, subscriptions the login cannot see, PIM eligible roles, Key Vault access
  policies, shared keys, SAS tokens, app secrets. A user deleted more than 30 days ago cannot be found
  by email, so their leftover assignments are not found.
- GitHub: SAML and verified-email links (GraphQL is POST only), the person's own tokens, forks and keys,
  secrets and webhooks they know.
- Other SaaS tools, VPNs, databases, SSH authorized_keys and shared passwords.

## Known false positives and limits

- An IAM user named like the part before the @ is reported, marked "confirm it is the same person".
- A deploy key "added by" the person may be in real use. Replace it before deleting it.
- The Google index can still list a binding that was just removed. `--cross-check` adds live project
  bindings the index missed; it does not remove stale ones.
- Emails containing an apostrophe or other unusual characters are rejected rather than searched.
- The CLI responses in the tests are written from the reference pages, not captured from real accounts.
  Not verified against a live account: that the Google `policy:"email"` query also returns `deleted:`
  members, and the Entra behaviour of `az` and Graph calls as your tenant configures them.

## How it compares

- [Google Policy Analyzer](https://docs.cloud.google.com/policy-intelligence/docs/analyze-iam-policies)
  is better for one cloud: it analyzes a principal's effective access including groups. It has a daily
  query quota without a paid Security Command Center tier.
- [Entra Lifecycle Workflows](https://learn.microsoft.com/en-us/entra/id-governance/lifecycle-workflow-tasks)
  actually disables accounts, removes groups and licenses, and revokes tokens. Its task list has no
  Azure RBAC, AWS or Google Cloud removal. If you have an identity lifecycle product, use it first.
- [Baton](https://github.com/ConductorOne/baton) connectors sync access from many systems into one file
  you can query per user. It covers far more systems. It needs a connector and credentials per system. The
  `baton` CLI repository is marked archived, with work moved to `baton-sdk`.
- [Prowler](https://github.com/prowler-cloud/prowler) and the Steampipe compliance mods check posture,
  such as unused IAM keys. Their control lists have no "what can this email reach" check. Steampipe and
  CloudQuery can answer it if you write the queries.

What this adds: one file, one email, four places, removal commands, and a list of what was not looked at.

## Sources per check

- Google bindings: [search-all-iam-policies](https://docs.cloud.google.com/sdk/gcloud/reference/asset/search-all-iam-policies),
  [searching IAM policies](https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies),
  [index consistency](https://docs.cloud.google.com/asset-inventory/docs/asset-inventory-overview)
- Deleted members: [principal identifiers](https://docs.cloud.google.com/iam/docs/principal-identifiers)
- Groups: [search-transitive-groups](https://docs.cloud.google.com/sdk/gcloud/reference/identity/groups/memberships/search-transitive-groups)
- AWS trust policies: [Principal element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
- Identity Center: [get-user-id](https://docs.aws.amazon.com/cli/latest/reference/identitystore/get-user-id.html),
  [list-group-memberships-for-member](https://docs.aws.amazon.com/cli/latest/reference/identitystore/list-group-memberships-for-member.html),
  [list-account-assignments-for-principal](https://docs.aws.amazon.com/cli/latest/reference/sso-admin/list-account-assignments-for-principal.html)
- IAM user, keys, password, MFA: [IAM CLI reference](https://docs.aws.amazon.com/cli/latest/reference/iam/)
- Azure: [role troubleshooting](https://learn.microsoft.com/en-us/azure/role-based-access-control/troubleshooting),
  [list assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-cli),
  [deleted items](https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-list?view=graph-rest-1.0),
  [recover from deletions](https://learn.microsoft.com/en-us/entra/architecture/recover-from-deletions),
  [how az resolves --assignee](https://github.com/Azure/azure-cli/blob/dev/src/azure-cli/azure/cli/command_modules/role/custom.py)
- GitHub: [members](https://docs.github.com/en/rest/orgs/members),
  [team membership](https://docs.github.com/en/rest/teams/members),
  [collaborators](https://docs.github.com/en/rest/collaborators/collaborators),
  [deploy keys](https://docs.github.com/en/rest/deploy-keys/deploy-keys),
  [SSO authorizations](https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs)

## Tests

```
python3 test_still-here.py
```
