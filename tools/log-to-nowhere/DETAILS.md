# log-to-nowhere

If something happened 60 days ago, would you have the log? This reads your AWS and Google Cloud
logging setup and answers per source, then lists where records go nowhere, are dropped or are
deleted early.

## What it finds

AWS:

- `aws-no-trail`: no CloudTrail trail, or regions no trail covers. Only the 90-day event history exists there.
- `aws-trail-bucket-missing`: the trail's S3 bucket does not exist.
- `aws-trail-not-delivering`: logging stopped, a delivery error, or nothing delivered for 24 hours.
- `aws-trail-events-excluded`: management events off, read or write only, KMS or RDS Data API excluded.
- `aws-trail-expiry`: a lifecycle rule deletes trail files before `--want-days`.
- `aws-trail-bucket-unprotected`: neither versioning nor object lock.
- `aws-flowlog-failed`, `aws-flowlog-retention`: flow logs failing, or kept too briefly in CloudWatch Logs.

Google Cloud:

- `gcp-retention`: the log bucket behind `_Default` keeps less than `--want-days` (30 days unless changed).
- `gcp-default-sink`: `_Default` disabled, filtered or with exclusions.
- `gcp-data-access-off`, `gcp-data-access-exempt`: Data Access logs off or with exempt members, for Secret Manager, Cloud KMS and Cloud Storage.
- `gcp-sink-broken`: destination missing, sink disabled, or an error in the `sink_error` log.
- `gcp-archive-expiry`: the sink's storage bucket or log bucket deletes entries too early.

`_Required` keeps admin activity for 400 days and cannot be changed. That is the good news, and
the output says so.

A trail bucket that does not exist is also a takeover risk. A deleted name in the global S3
namespace can be created by any other account, which can then allow CloudTrail to write to it.
Names in an account-regional namespace (they end in `-<account>-<region>-an`) can only be created
by that account. The output says which case you have.

## Quick start

Download `log-to-nowhere.py`. Python 3.9 or newer, no packages.

```
python3 log-to-nowhere.py --demo
python3 log-to-nowhere.py                               # both clouds, your signed-in aws and gcloud
python3 log-to-nowhere.py --cloud aws --profile audit
python3 log-to-nowhere.py --cloud gcp --project my-project --want-days 400
python3 log-to-nowhere.py --json --fail-on high         # CI
```

One run covers one AWS account and one Google Cloud project. Every enabled AWS region is read,
and a multi-region trail is counted once although each region lists it. `--region` (repeatable)
narrows this and the output says the others were not read.

Exit codes: 0 finished, 1 a finding at or above `--fail-on`, 2 nothing could be checked or bad
arguments, 3 (only with `--fail-on`) no such finding, but something could not be checked. Printed
`aws` commands carry the `--profile` the run used, and `--region` where the command is regional.

Tests: `python3 test_log-to-nowhere.py`.

## Sample output (from `--demo`, shortened)

```
S3 trail archive: kept forever (no expiry rule), only for eu-west-1.
Other logs (_Default): kept 30 days.

HIGH aws-trail-bucket-missing
  trail orphaned (us-east-1)
  the trail writes to bucket demo-deleted-logs, which does not exist
  Why: Nothing is archived. This is a global bucket name: another AWS account
       can create it, and with a bucket policy that allows CloudTrail it would
       receive your logs.
```

## Minimum permissions

It only reads, and refuses to run any command outside a short list in the source.

AWS: `ec2:DescribeRegions`, `ec2:DescribeFlowLogs`, `logs:DescribeLogGroups`,
`cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`,
`cloudtrail:ListEventDataStores`, `cloudtrail:GetEventDataStore`, `s3:ListBucket`,
`s3:GetLifecycleConfiguration`, `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration`.

Google Cloud: `roles/logging.viewer`, permission to read the IAM policy of the project and, for
inherited audit settings, of its folders and organization (`roles/iam.securityReviewer`), and
`storage.buckets.get` and `pubsub.topics.get` on sink destinations. These role choices were not
tested against a live account.

Anything it cannot read is listed under "Not checked" and is never counted as a pass.

## What it does not cover, and false positives

- Organization and folder log sinks are not read. They may keep a copy of logs this tool says are
  kept for 30 days, or take them before the project does.
- Organization trails seen from a member account usually give 403 on the bucket: not checked.
- CloudTrail data events, application logs, CloudWatch log groups other than flow log groups,
  load balancer and S3 access logs, Azure.
- It reads settings, not log files. A delivery time within 24 hours does not prove every event arrived.
- A quiet single-region trail can have no delivery for 24 hours and still be healthy.
- Data Access findings appear even if you do not use that service. IAM and other services are not checked.
- An exclusion may be deliberate noise reduction. Ones without `severity` in them are rated low.
- Lifecycle rules filtered by object size are reported as not checked. S3 and BigQuery retention
  of flow logs or sink data is not read; BigQuery sink destinations are not checked for existence.
- Cloud Logging reports a sink error about once a day, and this reads the last 7 days.
- All response shapes in the tests come from the vendor documentation, not from a live account.
  The exact error text the CLIs print for 403 and 404 was not captured from a live call.

## How it compares

[Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite),
the Steampipe compliance mods ([AWS](https://github.com/turbot/steampipe-mod-aws-compliance),
[GCP](https://github.com/turbot/steampipe-mod-gcp-compliance)) and
[Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html)
cover far more, across organizations, with compliance mappings. Use them for that. They already
check that a multi-region trail exists and records management events, KMS encryption, log file
validation, public access to the trail bucket, and (Prowler) CloudWatch log group retention, VPC
flow logs being enabled, a log sink existing, and Cloud Storage Data Access logs.

In the check lists and in Prowler's CloudTrail service code, read in December 2026, I found no
check that the trail bucket exists, reads the S3 delivery error, applies lifecycle expiry to the
trail's prefix, reads the Cloud Logging bucket retention or `_Default` exclusions, or reads the
`sink_error` log. Those are what this adds. Not every check in every tool was read line by line.

Two low findings overlap: Prowler checks versioning and object lock on every S3 bucket and
retention on every log group. They are repeated here only for buckets and groups that hold logs.

## Sources

| Check | Source |
| --- | --- |
| no trail, event history | [Event history is 90 days](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [CloudTrail Lake closed to new customers](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-service-availability-change.html) |
| bucket missing | [HeadBucket](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html), [bucket namespaces](https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html) |
| not delivering | [GetTrailStatus](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html), [delivery about every 5 minutes](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html). The 24 hour limit is this tool's choice. |
| events excluded | [management events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html), [GetEventSelectors](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html) |
| expiry, unprotected | [lifecycle configuration](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLifecycleConfiguration.html) |
| flow logs | [FlowLog](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_FlowLog.html) |
| retention | [log bucket retention](https://docs.cloud.google.com/logging/docs/buckets), [_Required 400 days](https://docs.cloud.google.com/logging/docs/store-log-entries) |
| default sink | [routing overview](https://docs.cloud.google.com/logging/docs/routing/overview), [LogSink](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/sinks) |
| Data Access | [configure Data Access logs](https://docs.cloud.google.com/logging/docs/audit/configure-data-access), [Secret Manager](https://docs.cloud.google.com/secret-manager/docs/audit-logging), [KMS](https://docs.cloud.google.com/kms/docs/audit-logging), [Storage](https://docs.cloud.google.com/storage/docs/audit-logging), [BigQuery](https://docs.cloud.google.com/bigquery/docs/audit-data-access) |
| sink broken | [troubleshoot sinks](https://docs.cloud.google.com/logging/docs/export/troubleshoot) |

Not confirmed: that the `_Default` sink filter is returned exactly as `NOT LOG_ID(...)` clauses
joined with `AND` (any other form is reported as a changed filter).
