"""Tests for log-to-nowhere. No network, no cloud login: fake answers only.

Response shapes follow the AWS API reference and the Google Cloud Logging, IAM
and Storage JSON references listed in the README.
"""

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "log-to-nowhere.py")
spec = importlib.util.spec_from_file_location("log_to_nowhere", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
REGION = "us-east-1"
ARN = "arn:aws:cloudtrail:us-east-1:123456789012:trail/main"
DENIED = "ERR An error occurred (AccessDeniedException): not authorized"
SINK_LOG = ('gcloud logging read logName:"logging.googleapis.com%2Fsink_error" '
            "--project=demo-project --freshness=7d --limit=200")
BUCKETS = "projects/demo-project/locations/global/buckets/"


def transport_for(answers):
    def transport(argv):
        if "--output" in argv:
            argv = argv[: argv.index("--output")]
        key = " ".join(a for a in argv if a != "--format=json")
        answer = answers.get(key, "ERR no fixture for " + key)
        if isinstance(answer, str) and answer.startswith("ERR "):
            return 254, "", answer[4:]
        if isinstance(answer, str) and answer.startswith("RAW "):
            return 0, answer[4:], ""
        return 0, json.dumps(answer), ""
    return transport


def aws_fixture():
    """A healthy account: one multi-region trail, everything recorded and kept."""
    return {
        "aws ec2 describe-regions": {"Regions": [{"RegionName": REGION}]},
        "aws cloudtrail describe-trails --region us-east-1": {"trailList": [{
            "Name": "main", "TrailARN": ARN, "HomeRegion": REGION, "S3BucketName": "demo-logs",
            "IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True}]},
        "aws cloudtrail list-event-data-stores --region us-east-1": {"EventDataStores": []},
        "aws cloudtrail get-trail-status --name %s --region us-east-1" % ARN:
            {"IsLogging": True, "LatestDeliveryTime": "2026-06-15T11:50:00.123000+00:00"},
        "aws cloudtrail get-event-selectors --trail-name %s --region us-east-1" % ARN:
            {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True,
                                 "ExcludeManagementEventSources": []}]},
        "aws s3api head-bucket --bucket demo-logs": {"BucketRegion": REGION},
        "aws s3api get-bucket-versioning --bucket demo-logs": {"Status": "Enabled"},
        "aws s3api get-object-lock-configuration --bucket demo-logs":
            "ERR An error occurred (ObjectLockConfigurationNotFoundError)",
        "aws s3api get-bucket-lifecycle-configuration --bucket demo-logs":
            "ERR An error occurred (NoSuchLifecycleConfiguration)",
        "aws ec2 describe-flow-logs --region us-east-1": {"FlowLogs": []},
    }


def gcp_fixture():
    """A healthy project: long retention, Data Access on, one working archive."""
    return {
        "gcloud logging sinks list --project=demo-project": [
            {"name": "_Required", "destination": "logging.googleapis.com/" + BUCKETS + "_Required"},
            {"name": "_Default", "destination": "logging.googleapis.com/" + BUCKETS + "_Default",
             "filter": 'NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT '
                       'LOG_ID("externalaudit.googleapis.com/activity") AND NOT '
                       'LOG_ID("cloudaudit.googleapis.com/system_event")'},
            {"name": "archive", "destination": "storage.googleapis.com/demo-archive"}],
        "gcloud logging buckets list --project=demo-project": [
            {"name": BUCKETS + "_Default", "retentionDays": 400}],
        "gcloud storage buckets describe gs://demo-archive --raw": {},
        "gcloud projects get-ancestors-iam-policy demo-project": [
            {"type": "organization", "id": "1", "policy": {"auditConfigs": [
                {"service": "allServices",
                 "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]}}],
        SINK_LOG: [],
    }


def scan_aws(answers, want=365):
    scan = tool.Scan(transport_for(answers), want, NOW)
    tool.scan_aws(scan, None)
    return scan


def scan_gcp(answers, want=365):
    scan = tool.Scan(transport_for(answers), want, NOW)
    tool.scan_gcp(scan, "demo-project")
    return scan


def checks(scan):
    return sorted(f["check"] for f in scan.findings)


def source(scan, label):
    return dict(scan.sources)[label]


STATUS = "aws cloudtrail get-trail-status --name %s --region us-east-1" % ARN
SELECTORS = "aws cloudtrail get-event-selectors --trail-name %s --region us-east-1" % ARN
TRAILS = "aws cloudtrail describe-trails --region us-east-1"
LIFE = "aws s3api get-bucket-lifecycle-configuration --bucket demo-logs"
FLOWS = "aws ec2 describe-flow-logs --region us-east-1"
SINKS = "gcloud logging sinks list --project=demo-project"
ANCESTORS = "gcloud projects get-ancestors-iam-policy demo-project"


def lifecycle(days, prefix="", **more):
    rule = {"ID": "r", "Status": "Enabled", "Filter": {"Prefix": prefix}, "Expiration": {"Days": days}}
    rule.update(more)
    return {"Rules": [rule]}


class Healthy(unittest.TestCase):
    def test_aws(self):
        scan = scan_aws(aws_fixture())
        self.assertEqual((scan.findings, scan.not_checked), ([], []))
        self.assertEqual(source(scan, "S3 trail archive"), "kept forever (no expiry rule)")

    def test_gcp(self):
        scan = scan_gcp(gcp_fixture())
        self.assertEqual(scan.findings, [])
        self.assertEqual([n["what"] for n in scan.not_checked], ["organization and folder log sinks"])


class NoTrail(unittest.TestCase):
    def test_flagged(self):
        answers = aws_fixture()
        answers[TRAILS] = {"trailList": []}
        scan = scan_aws(answers)
        self.assertEqual(checks(scan), ["aws-no-trail"])
        self.assertEqual(source(scan, "S3 trail archive"), "nowhere, there is no trail")

    def test_event_data_store_that_keeps_long_enough_is_not_flagged(self):
        answers = aws_fixture()
        answers[TRAILS] = {"trailList": []}
        answers["aws cloudtrail list-event-data-stores --region us-east-1"] = {
            "EventDataStores": [{"EventDataStoreArn": "arn:eds"}]}
        answers["aws cloudtrail get-event-data-store --event-data-store arn:eds --region us-east-1"] = {
            "Status": "ENABLED", "RetentionPeriod": 2557, "AdvancedEventSelectors": [
                {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}
        self.assertEqual(checks(scan_aws(answers)), [])

    def test_uncovered_region(self):
        answers = aws_fixture()
        answers[TRAILS]["trailList"][0]["IsMultiRegionTrail"] = False
        answers["aws ec2 describe-regions"] = {"Regions": [{"RegionName": REGION}, {"RegionName": "eu-west-1"}]}
        answers["aws cloudtrail describe-trails --region eu-west-1"] = {"trailList": []}
        answers["aws cloudtrail list-event-data-stores --region eu-west-1"] = {"EventDataStores": []}
        answers["aws ec2 describe-flow-logs --region eu-west-1"] = {"FlowLogs": []}
        scan = scan_aws(answers)
        self.assertEqual(checks(scan), ["aws-no-trail"])
        self.assertIn("eu-west-1", scan.findings[0]["what"])

    def test_shadow_trail_counted_once(self):
        answers = aws_fixture()
        answers["aws ec2 describe-regions"] = {"Regions": [{"RegionName": REGION}, {"RegionName": "eu-west-1"}]}
        answers["aws cloudtrail describe-trails --region eu-west-1"] = answers[TRAILS]
        answers["aws cloudtrail list-event-data-stores --region eu-west-1"] = {"EventDataStores": []}
        answers["aws ec2 describe-flow-logs --region eu-west-1"] = {"FlowLogs": []}
        answers[STATUS] = {"IsLogging": False}
        self.assertEqual(checks(scan_aws(answers)), ["aws-trail-not-delivering"])


class BucketMissing(unittest.TestCase):
    HEAD = "aws s3api head-bucket --bucket demo-logs"

    def test_404_flagged_with_takeover_risk(self):
        answers = aws_fixture()
        answers[self.HEAD] = "ERR An error occurred (404) when calling the HeadBucket operation: Not Found"
        scan = scan_aws(answers)
        self.assertEqual(checks(scan), ["aws-trail-bucket-missing"])
        self.assertIn("another AWS account can create it", scan.findings[0]["why"])

    def test_account_regional_name_cannot_be_taken(self):
        answers = aws_fixture()
        name = "logs-123456789012-us-east-1-an"
        answers[TRAILS]["trailList"][0]["S3BucketName"] = name
        answers["aws s3api head-bucket --bucket " + name] = "ERR An error occurred (404): Not Found"
        self.assertIn("only account 123456789012", scan_aws(answers).findings[0]["why"])

    def test_403_is_not_checked(self):
        answers = aws_fixture()
        answers[self.HEAD] = "ERR An error occurred (403) when calling the HeadBucket operation: Forbidden"
        scan = scan_aws(answers)
        self.assertEqual(checks(scan), [])
        self.assertIn("cannot tell", scan.not_checked[0]["reason"])
        self.assertEqual(source(scan, "S3 trail archive"), "unknown, see what was not checked")


class NotDelivering(unittest.TestCase):
    def run_status(self, status):
        answers = aws_fixture()
        answers[STATUS] = status
        return scan_aws(answers)

    def test_stopped_error_stale_and_never(self):
        recent = "2026-06-15T11:00:00+00:00"
        for status in ({"IsLogging": False},
                       {"IsLogging": True, "LatestDeliveryTime": recent, "LatestDeliveryError": "AccessDenied"},
                       {"IsLogging": True, "LatestDeliveryTime": "2026-06-10T00:00:00Z"},
                       {"IsLogging": True, "StartLoggingTime": 1700000000.0},
                       {"IsLogging": True, "LatestDeliveryTime": recent,
                        "LatestCloudWatchLogsDeliveryError": "boom"}):
            with self.subTest(status=status):
                self.assertEqual(checks(self.run_status(status)), ["aws-trail-not-delivering"])

    def test_delivery_23_hours_ago_is_fine(self):
        scan = self.run_status({"IsLogging": True, "LatestDeliveryTime": "2026-06-14T13:00:00+00:00"})
        self.assertEqual(checks(scan), [])

    def test_permission_error_is_not_checked(self):
        scan = self.run_status(DENIED)
        self.assertEqual(checks(scan), [])
        self.assertIn("AccessDenied", scan.not_checked[0]["reason"])


class EventsExcluded(unittest.TestCase):
    def whats(self, selectors):
        answers = aws_fixture()
        answers[SELECTORS] = selectors
        scan = scan_aws(answers)
        return [f["what"] for f in scan.findings], scan

    def advanced(self, *extra):
        return {"AdvancedEventSelectors": [{"FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]}] + list(extra)}]}

    def test_basic(self):
        whats, _ = self.whats({"EventSelectors": [
            {"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True,
             "ExcludeManagementEventSources": ["kms.amazonaws.com", "rdsdata.amazonaws.com"]}]})
        self.assertEqual(sorted(whats), ["excludes AWS KMS events", "excludes RDS Data API events",
                                         "records read events only, no changes"])
        whats, _ = self.whats({"EventSelectors": [{"IncludeManagementEvents": False}]})
        self.assertEqual(whats, ["records no management events"])

    def test_advanced(self):
        self.assertEqual(self.whats(self.advanced({"Field": "readOnly", "Equals": ["false"]}))[0],
                         ["records write events only, no reads"])
        self.assertEqual(self.whats(self.advanced({"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}))[0],
                         ["excludes AWS KMS events"])
        self.assertIn("filtered part", self.whats(self.advanced({"Field": "eventName", "Equals": ["X"]}))[0][0])

    def test_advanced_everything_is_fine_although_basic_list_is_empty(self):
        selectors = self.advanced()
        selectors["EventSelectors"] = []
        self.assertEqual(self.whats(selectors)[0], [])

    def test_neither_shape_is_not_checked(self):
        whats, scan = self.whats({"TrailARN": ARN})
        self.assertEqual(whats, [])
        self.assertIn("neither", scan.not_checked[0]["reason"])

    def test_data_only_trail_beside_a_full_trail_is_fine(self):
        answers = aws_fixture()
        other = ARN.replace("main", "data")
        answers[TRAILS]["trailList"].append(dict(answers[TRAILS]["trailList"][0], Name="data", TrailARN=other))
        answers[STATUS.replace(ARN, other)] = answers[STATUS]
        answers[SELECTORS.replace(ARN, other)] = {"EventSelectors": [{"IncludeManagementEvents": False}]}
        self.assertEqual(checks(scan_aws(answers)), [])


class Expiry(unittest.TestCase):
    def run_life(self, life, versioning=None):
        answers = aws_fixture()
        answers[LIFE] = life
        answers["aws s3api get-bucket-versioning --bucket demo-logs"] = versioning or {}
        answers["aws s3api get-object-lock-configuration --bucket demo-logs"] = {
            "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
        return scan_aws(answers)

    def test_short_expiry_flagged(self):
        scan = self.run_life(lifecycle(30, "AWSLogs/"))
        self.assertEqual(checks(scan), ["aws-trail-expiry"])
        self.assertEqual(source(scan, "S3 trail archive"), "kept 30 days")

    def test_near_misses(self):
        for life in (lifecycle(365), lifecycle(30, "other-app/"), lifecycle(30, Status="Disabled"),
                     lifecycle(30, "AWSLogs/123456789012/CloudTrail-Digest/")):
            with self.subTest(life=life):
                self.assertEqual(checks(self.run_life(life)), [])

    def test_key_prefix(self):
        answers = aws_fixture()
        answers[TRAILS]["trailList"][0]["S3KeyPrefix"] = "team"
        answers[LIFE] = lifecycle(30, "team/")
        self.assertEqual(checks(scan_aws(answers)), ["aws-trail-expiry"])

    def test_versioned_bucket(self):
        enabled = {"Status": "Enabled"}
        hidden = self.run_life(lifecycle(30), enabled)
        self.assertEqual([f["severity"] for f in hidden.findings], ["low"])
        gone = self.run_life(lifecycle(30, NoncurrentVersionExpiration={"NoncurrentDays": 1}), enabled)
        self.assertIn("after 31 days", gone.findings[0]["what"])
        kept = self.run_life(lifecycle(30, NoncurrentVersionExpiration={"NoncurrentDays": 400}), enabled)
        self.assertEqual(checks(kept), [])

    def test_unprotected_bucket(self):
        answers = aws_fixture()
        answers["aws s3api get-bucket-versioning --bucket demo-logs"] = {}
        self.assertEqual(checks(scan_aws(answers)), ["aws-trail-bucket-unprotected"])
        answers["aws s3api get-object-lock-configuration --bucket demo-logs"] = {
            "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
        self.assertEqual(checks(scan_aws(answers)), [])


class FlowLogs(unittest.TestCase):
    GROUPS = "aws logs describe-log-groups --log-group-name-prefix flows --region us-east-1"

    def run_flow(self, status="SUCCESS", retention=400):
        answers = aws_fixture()
        answers[FLOWS] = {"FlowLogs": [{"FlowLogId": "fl-1", "ResourceId": "vpc-1", "DeliverLogsStatus": status,
                                        "LogDestinationType": "cloud-watch-logs", "LogGroupName": "flows"}]}
        answers[self.GROUPS] = {"logGroups": [{"logGroupName": "flows-other", "retentionInDays": 1},
                                              dict({"logGroupName": "flows"},
                                                   **({"retentionInDays": retention} if retention else {}))]}
        return scan_aws(answers)

    def test_failed(self):
        self.assertEqual(checks(self.run_flow(status="FAILED")), ["aws-flowlog-failed"])
        self.assertEqual(checks(self.run_flow()), [])

    def test_retention(self):
        self.assertEqual(checks(self.run_flow(retention=7)), ["aws-flowlog-retention"])
        self.assertEqual(checks(self.run_flow(retention=None)), [])  # never expires


class GcpDefault(unittest.TestCase):
    def test_retention(self):
        answers = gcp_fixture()
        answers["gcloud logging buckets list --project=demo-project"][0]["retentionDays"] = 30
        scan = scan_gcp(answers)
        self.assertEqual(checks(scan), ["gcp-retention"])
        self.assertEqual(source(scan, "Other logs (_Default)"), "kept 30 days")
        self.assertEqual(checks(scan_gcp(answers, want=30)), [])

    def test_disabled(self):
        answers = gcp_fixture()
        answers[SINKS][1]["disabled"] = True
        scan = scan_gcp(answers)
        self.assertEqual(checks(scan), ["gcp-default-sink"])
        self.assertIn("nowhere", source(scan, "Other logs (_Default)"))
        self.assertIn("may not store", source(scan, "Data access (Secret Manager, KMS, Storage)"))

    def test_exclusion_and_filter(self):
        answers = gcp_fixture()
        answers[SINKS][1]["exclusions"] = [{"name": "x", "filter": "severity<=INFO"},
                                           {"name": "off", "filter": "severity<=INFO", "disabled": True}]
        answers[SINKS][1]["filter"] += ' AND resource.type="gce_instance"'
        scan = scan_gcp(answers)
        self.assertEqual(sorted(f["severity"] for f in scan.findings), ["low", "medium"])


class GcpDataAccess(unittest.TestCase):
    def test_off(self):
        answers = gcp_fixture()
        answers[ANCESTORS] = [{"type": "project", "id": "demo-project", "policy": {"auditConfigs": [
            {"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}]}}]
        scan = scan_gcp(answers)
        self.assertEqual(checks(scan), ["gcp-data-access-off"] * 3)

    def test_exempt(self):
        answers = gcp_fixture()
        config = answers[ANCESTORS][0]["policy"]["auditConfigs"][0]
        config["auditLogConfigs"][0]["exemptedMembers"] = ["user:someone@example.com"]
        self.assertEqual(checks(scan_gcp(answers)), ["gcp-data-access-exempt"] * 3)

    def test_unreadable_inheritance_is_hedged(self):
        answers = gcp_fixture()
        answers[ANCESTORS] = "ERR PERMISSION_DENIED"
        answers["gcloud projects get-iam-policy demo-project"] = {"bindings": []}
        scan = scan_gcp(answers)
        self.assertEqual({f["severity"] for f in scan.findings}, {"low"})
        self.assertIn("inherited", scan.not_checked[0]["what"])

    def test_no_policy_at_all_is_not_checked(self):
        answers = gcp_fixture()
        answers[ANCESTORS] = "ERR PERMISSION_DENIED"
        answers["gcloud projects get-iam-policy demo-project"] = "ERR PERMISSION_DENIED"
        self.assertEqual(checks(scan_gcp(answers)), [])


class GcpSinks(unittest.TestCase):
    DESCRIBE = "gcloud storage buckets describe gs://demo-archive --raw"

    def run_bucket(self, answer):
        answers = gcp_fixture()
        answers[self.DESCRIBE] = answer
        return scan_gcp(answers)

    def test_missing_destination(self):
        scan = self.run_bucket("ERR ERROR: gs://demo-archive not found: 404.")
        self.assertEqual(checks(scan), ["gcp-sink-broken"])

    def test_forbidden_destination_is_not_checked(self):
        scan = self.run_bucket("ERR ERROR: HTTPError 403: does not have storage.buckets.get access")
        self.assertEqual(checks(scan), [])
        self.assertIn("403", scan.not_checked[0]["reason"])

    def test_disabled_sink(self):
        answers = gcp_fixture()
        answers[SINKS][2]["disabled"] = True
        self.assertEqual(checks(scan_gcp(answers)), ["gcp-sink-broken"])

    def test_sink_error_log(self):
        answers = gcp_fixture()
        entry = {"resource": {"labels": {"name": "archive"}}, "labels": {"error_code": "bucket_not_found"}}
        answers[SINK_LOG] = [entry, entry]
        self.assertEqual(checks(scan_gcp(answers)), ["gcp-sink-broken"])

    def test_truncated_error_log_is_not_checked(self):
        answers = gcp_fixture()
        answers[SINK_LOG] = [{"labels": {"error_code": "x"}}] * 200
        self.assertTrue(any("truncated" in n["reason"] for n in scan_gcp(answers).not_checked))

    def test_archive_expiry(self):
        def rule(age, **condition):
            return {"lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": dict(condition, age=age)}]}}
        self.assertEqual(checks(self.run_bucket(rule(30))), ["gcp-archive-expiry"])
        self.assertEqual(checks(self.run_bucket(rule(365))), [])
        self.assertEqual(checks(self.run_bucket(rule(30, isLive=False))), [])

    def test_log_bucket_destination(self):
        answers = gcp_fixture()
        answers[SINKS][2]["destination"] = "logging.googleapis.com/" + BUCKETS + "keep"
        answers["gcloud logging buckets list --project=demo-project"].append(
            {"name": BUCKETS + "keep", "retentionDays": 10})
        self.assertEqual(checks(scan_gcp(answers)), ["gcp-archive-expiry"])


class Truncation(unittest.TestCase):
    def test_truncated_trail_list_is_not_a_no_trail_finding_or_a_pass(self):
        answers = aws_fixture()
        answers[TRAILS] = {"trailList": [], "NextToken": "more"}
        scan = scan_aws(answers)
        self.assertEqual(checks(scan), [])
        self.assertIn("truncated", scan.not_checked[0]["reason"])
        self.assertEqual(source(scan, "S3 trail archive"), "unknown, see what was not checked")

    def test_truncated_flow_logs(self):
        answers = aws_fixture()
        answers[FLOWS] = {"FlowLogs": [], "NextToken": "more"}
        self.assertEqual(source(scan_aws(answers), "VPC flow logs"), "unknown, see what was not checked")


class Safety(unittest.TestCase):
    def test_write_commands_refused_before_running(self):
        def never(argv):
            raise AssertionError("ran " + " ".join(argv))
        for cli, args in (("aws", ["cloudtrail", "stop-logging", "--name", "x"]),
                          ("aws", ["s3api", "delete-bucket", "--bucket", "x"]),
                          ("gcloud", ["logging", "sinks", "delete", "x"]),
                          ("gcloud", ["services", "enable", "x"]),
                          ("rm", ["-rf", "x"])):
            with self.assertRaises(PermissionError):
                tool.run_cli(cli, args, never)

    def test_control_characters_stripped(self):
        answers = aws_fixture()
        answers[TRAILS]["trailList"][0]["Name"] = "a\x1b[31m\u202eb\nc"
        answers[STATUS] = {"IsLogging": False}
        finding = scan_aws(answers).findings[0]
        self.assertEqual(finding["where"], "trail a[31mbc (us-east-1)")

    def test_bad_json_is_not_checked(self):
        answers = aws_fixture()
        answers[FLOWS] = "RAW {not json"
        self.assertIn("not valid JSON", scan_aws(answers).not_checked[0]["reason"])


def run_main(argv, answers):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = tool.main(argv, transport=transport_for(answers), now=NOW)
    return code, out.getvalue()


class Output(unittest.TestCase):
    def test_exit_codes(self):
        bad = aws_fixture()
        bad[STATUS] = {"IsLogging": False}
        self.assertEqual(run_main(["--cloud", "aws"], bad)[0], 0)
        self.assertEqual(run_main(["--cloud", "aws", "--fail-on", "high"], bad)[0], 1)
        self.assertEqual(run_main(["--cloud", "aws", "--fail-on", "low"], aws_fixture())[0], 0)
        regions_only = {"aws ec2 describe-regions": aws_fixture()["aws ec2 describe-regions"]}
        self.assertEqual(run_main(["--cloud", "aws"], regions_only)[0], 2)
        code, text = run_main(["--cloud", "aws"], {})
        self.assertEqual(code, 2)
        self.assertIn("Not checked:", text)

    def test_demo_shows_every_check_and_fits_80_columns(self):
        out = subprocess.run([sys.executable, SCRIPT, "--demo"], capture_output=True, text=True,
                             env={"PATH": "/nonexistent"}, check=True).stdout
        self.assertIn("DEMO DATA", out)
        for check in ("aws-no-trail", "aws-trail-bucket-missing", "aws-trail-not-delivering",
                      "aws-trail-events-excluded", "aws-trail-expiry", "aws-trail-bucket-unprotected",
                      "aws-flowlog-failed", "aws-flowlog-retention", "gcp-default-sink", "gcp-retention",
                      "gcp-data-access-off", "gcp-data-access-exempt", "gcp-sink-broken", "gcp-archive-expiry"):
            self.assertIn(check, out)
        for healthy in ("healthy-audit", "sink healthy-export", "Cloud Storage"):
            self.assertNotIn(healthy, out.split("\n\n", 2)[2])
        self.assertEqual([line for line in out.splitlines() if len(line) > 80], [])
        self.assertNotIn("\x1b", out)


class Hardening(unittest.TestCase):
    def test_printed_aws_commands_carry_profile_and_region(self):
        answers = aws_fixture()
        answers[STATUS] = {"IsLogging": False}
        scan = tool.Scan(lambda argv: transport_for(answers)(argv[:argv.index("--profile")]), 365, NOW, "audit")
        tool.scan_aws(scan, [REGION])
        command = next(f["command"] for f in scan.findings if f["check"] == "aws-trail-not-delivering")
        self.assertTrue(command.endswith("--region us-east-1 --profile audit"), command)
        answers[TRAILS] = {"trailList": []}
        scan = tool.Scan(lambda argv: transport_for(answers)(argv[:argv.index("--profile")]), 365, NOW, "audit")
        tool.scan_aws(scan, [REGION])
        self.assertIn("--region us-east-1 --profile audit", scan.findings[0]["command"])

    def test_rule_id_never_becomes_a_command_or_breaks_the_report(self):
        for rule_id in ("aws team's cleanup", "aws s3 rm s3://prod --recursive", "x: aws s3 rb s3://prod"):
            for versioning in ({"Status": "Enabled"}, {}):
                answers = aws_fixture()
                answers[LIFE] = lifecycle(30, ID=rule_id)
                answers["aws s3api get-bucket-versioning --bucket demo-logs"] = versioning
                code, text = run_main(["--cloud", "aws"], answers)
                self.assertEqual(code, 0, rule_id)
                self.assertIn("aws-trail-expiry", text)
                commands = [ln.strip() for ln in text.splitlines() if ln.startswith("         ")]
                self.assertEqual([c for c in commands if "prod" in c or "team" in c], [], rule_id)

    def test_cloud_text_cannot_start_a_fix_line(self):
        answers = aws_fixture()
        answers[TRAILS]["trailList"][0]["Name"] = "t" + " " * 8 + "A" * 75 + " Fix: run-this"
        answers[STATUS] = {"IsLogging": False}
        _, text = run_main(["--cloud", "aws"], answers)
        self.assertEqual([ln for ln in text.splitlines() if ln.startswith("  Fix: run-this")], [])
        self.assertNotIn("t  ", text)

    def test_exit_3_only_with_fail_on_and_a_failed_read(self):
        self.assertEqual(run_main(["--cloud", "aws", "--fail-on", "high"], aws_fixture())[0], 0)
        answers = aws_fixture()
        answers[FLOWS] = DENIED
        self.assertEqual(run_main(["--cloud", "aws"], answers)[0], 0)
        self.assertEqual(run_main(["--cloud", "aws", "--fail-on", "low"], answers)[0], 3)
        self.assertEqual(run_main(["--cloud", "aws", "--region", REGION, "--fail-on", "low"], aws_fixture())[0], 0)

    def test_404_in_a_bucket_name_is_not_a_missing_bucket(self):
        answers = gcp_fixture()
        answers[SINKS][2]["destination"] = "storage.googleapis.com/logs-404-x"
        describe = "gcloud storage buckets describe gs://logs-404-x --raw"
        answers[describe] = "ERR ERROR: HTTPError 403: no storage.buckets.get access to logs-404-x (project 404)"
        self.assertEqual(checks(scan_gcp(answers)), [])
        answers[describe] = "ERR ERROR: gs://logs-404-x not found: 404."
        self.assertEqual(checks(scan_gcp(answers)), ["gcp-sink-broken"])


class WithStubCommands(unittest.TestCase):
    """The real subprocess path, against fake aws and gcloud scripts on PATH."""

    STUB = """#!%s
import json, os, sys
argv = [os.path.basename(sys.argv[0])] + sys.argv[1:]
if "--output" in argv:
    argv = argv[:argv.index("--output")]
answer = json.load(open(os.environ["FIXTURE"])).get(" ".join(a for a in argv if a != "--format=json"), "ERR AccessDenied")
if isinstance(answer, str) and answer.startswith("ERR "):
    sys.exit(answer[4:])
print(json.dumps(answer))
"""

    def run_tool(self, answers, *args, install=True):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("aws", "gcloud") if install else ():
                path = os.path.join(folder, name)
                with open(path, "w") as handle:
                    handle.write(self.STUB % sys.executable)
                os.chmod(path, stat.S_IRWXU)
            fixture = os.path.join(folder, "fixture.json")
            with open(fixture, "w") as handle:
                json.dump(answers, handle)
            return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True,
                                  env={"PATH": folder, "FIXTURE": fixture})

    def test_json_alone_on_stdout_and_exit_1(self):
        answers = dict(aws_fixture(), **gcp_fixture())
        answers[STATUS] = {"IsLogging": False}
        done = self.run_tool(answers, "--json", "--project", "demo-project", "--fail-on", "high")
        report = json.loads(done.stdout)
        self.assertEqual((done.returncode, done.stderr), (1, ""))
        self.assertEqual(sorted(report), ["demo", "findings", "not_checked", "tool", "version"])
        self.assertEqual(sorted(report["findings"][0]),
                         ["check", "command", "fix", "severity", "what", "where", "why"])

    def test_permission_errors_everywhere_exit_2(self):
        done = self.run_tool({}, "--project", "demo-project")
        self.assertEqual(done.returncode, 2)
        self.assertIn("AccessDenied", done.stdout)
        self.assertNotIn("kept 400 days", done.stdout)

    def test_missing_clis_exit_2(self):
        done = self.run_tool({}, install=False)
        self.assertEqual(done.returncode, 2)
        self.assertIn("not installed", done.stdout)


if __name__ == "__main__":
    unittest.main()
