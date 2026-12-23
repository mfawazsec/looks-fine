#!/usr/bin/env python3
"""log-to-nowhere: if something happened 60 days ago, would we have the log?

Read-only checks over AWS CloudTrail, VPC flow logs and Google Cloud Logging for
logging that looks switched on while records go nowhere, are dropped or are
deleted early. Python 3.9+, standard library only. Uses your own `aws` and
`gcloud` CLIs.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone

TOOL = "log-to-nowhere"
VERSION = "0.1.0"
SEVERITIES = ("high", "medium", "low")
STALE_AFTER = timedelta(hours=24)
SINK_ERROR_LIMIT = 200

# Every external command this tool may run. All of them only read.
ALLOWED = {
    "aws": {
        ("ec2", "describe-regions"),
        ("ec2", "describe-flow-logs"),
        ("cloudtrail", "describe-trails"),
        ("cloudtrail", "get-trail-status"),
        ("cloudtrail", "get-event-selectors"),
        ("cloudtrail", "list-event-data-stores"),
        ("cloudtrail", "get-event-data-store"),
        ("s3api", "head-bucket"),
        ("s3api", "get-bucket-lifecycle-configuration"),
        ("s3api", "get-bucket-versioning"),
        ("s3api", "get-object-lock-configuration"),
        ("logs", "describe-log-groups"),
    },
    "gcloud": {
        ("config", "get-value"),
        ("logging", "sinks", "list"),
        ("logging", "buckets", "list"),
        ("logging", "buckets", "describe"),
        ("logging", "read"),
        ("projects", "get-iam-policy"),
        ("projects", "get-ancestors-iam-policy"),
        ("storage", "buckets", "describe"),
        ("pubsub", "topics", "describe"),
    },
}

# Services where "who read this" matters and Data Access logs are off by default.
DATA_ACCESS = (
    ("secretmanager.googleapis.com", "Secret Manager", ("DATA_READ",)),
    ("cloudkms.googleapis.com", "Cloud KMS", ("DATA_READ",)),
    ("storage.googleapis.com", "Cloud Storage", ("DATA_READ", "DATA_WRITE")),
)

# The exclusions Google puts on the _Default sink (those entries go to _Required).
DEFAULT_SINK_CLAUSE = re.compile(
    r"NOT\s+LOG_ID\(\s*\"(?:cloudaudit|externalaudit)\.googleapis\.com/"
    r"(?:activity|system_event|access_transparency)\"\s*\)"
)

UNSAFE_CHARS = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)


def clean(value):
    """Strip terminal escapes, control and bidi characters from anything printed, collapse runs of spaces."""
    # padding could push cloud text onto a line of its own
    return re.sub(r"\s{2,}", " ", UNSAFE_CHARS.sub("", str(value)))


def cmd(*parts):
    """A command printed for the user to run. The tool never runs it."""
    return " ".join(shlex.quote(clean(p)) for p in parts)


def subprocess_transport(argv):
    env = dict(os.environ)
    env["AWS_PAGER"] = ""
    env["AWS_CLI_AUTO_PROMPT"] = "off"
    # Without this gcloud can offer to enable a disabled API, which is a write.
    env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, errors="replace", timeout=90,
            env=env, stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return 127, "", "%s is not installed or not on PATH" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after 90 seconds"
    except OSError as error:
        return 126, "", str(error)
    return done.returncode, done.stdout, done.stderr


def run_cli(cli, args, transport, extra=()):
    """The only door to the outside. Returns (data, error_text, stderr)."""
    allowed = ALLOWED.get(cli, set())
    if not any(tuple(args[: len(prefix)]) == prefix for prefix in allowed):
        raise PermissionError("refusing command not on the read allowlist: %s %s" % (cli, " ".join(args[:3])))
    fmt = ["--output", "json"] if cli == "aws" else ["--format=json"]
    code, out, err = transport([cli] + list(args) + fmt + list(extra))
    if code != 0:
        lines = [line.strip() for line in err.splitlines() if line.strip()]
        return None, clean(" ".join(lines))[:300] or "exit code %d" % code, err
    if not out.strip():
        return {}, None, err  # e.g. get-bucket-versioning on a never versioned bucket
    try:
        return json.loads(out), None, err
    except ValueError:
        return None, "output was not valid JSON", err


class Scan:
    def __init__(self, transport, want_days, now, profile=None):
        self.transport = transport
        self.want = want_days
        self.now = now
        self.profile = profile
        self.findings = []
        self.not_checked = []
        self.sources = []  # (label, plain answer)
        self.reads = 0
        self.cache = {}
        self.regions = None  # --region values, repeated in printed commands
        self.failed = False  # something could not be checked, as opposed to a known limit

    def add(self, check, severity, where, what, why, fix, command=""):
        """fix is prose. command is built by cmd() and is never cut out of the prose."""
        self.findings.append({
            "check": check, "severity": severity, "where": clean(where),
            "what": clean(what), "why": clean(why), "fix": clean(fix), "command": command,
        })

    def aws(self, *parts):
        """A printed aws command, with the profile this run used."""
        return cmd("aws", *parts, *(["--profile", self.profile] if self.profile else []))

    def skip(self, what, reason, failed=True):
        self.failed = self.failed or failed
        entry = {"what": clean(what), "reason": clean(reason)}
        if entry not in self.not_checked:
            self.not_checked.append(entry)

    def call(self, cli, args):
        """Cached run_cli. Returns (data, error). A paged answer is flagged, not trusted."""
        key = (cli,) + tuple(args)
        if key not in self.cache:
            extra = ["--profile", self.profile] if cli == "aws" and self.profile else []
            data, error, stderr = run_cli(cli, args, self.transport, extra)
            partial = None
            if error is None:
                # Listing regions or reading the default project checks nothing by itself.
                if key[1:3] not in (("ec2", "describe-regions"), ("config", "get-value")):
                    self.reads += 1
                if isinstance(data, dict) and any(data.get(k) for k in ("NextToken", "nextToken", "Marker", "nextPageToken")):
                    partial = "the list was truncated (more pages exist)"
                elif cli == "gcloud" and re.search(r"unreachable|did not succeed", stderr, re.I):
                    partial = "gcloud reported that some locations did not answer"
                if partial:
                    self.skip("%s %s" % (cli, " ".join(args)), partial)
            self.cache[key] = (data, error, partial)
        return self.cache[key][0], self.cache[key][1]

    def listing(self, cli, args, field, what):
        """A list call. Returns (items, complete). Failures go to not_checked."""
        data, error = self.call(cli, args)
        if error is not None:
            self.skip(what, error)
            return [], False
        items = data if field is None else (data.get(field, []) if isinstance(data, dict) else None)
        if not isinstance(items, list):
            self.skip(what, "unexpected response shape")
            return [], False
        return items, self.cache[(cli,) + tuple(args)][2] is None


# ---------------------------------------------------------------- AWS

def parse_time(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    if not value:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(value).replace("Z", "+00:00"))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def read_selectors(data):
    """What management events a trail records. None if the answer has neither shape."""
    basic = data.get("EventSelectors") or []
    advanced = data.get("AdvancedEventSelectors") or []
    seen = []  # one (read, write, excluded, narrowed) per management selector
    for selector in basic:
        if selector.get("IncludeManagementEvents"):
            kind = selector.get("ReadWriteType", "All")
            seen.append((kind in ("All", "ReadOnly"), kind in ("All", "WriteOnly"),
                         set(selector.get("ExcludeManagementEventSources") or []), []))
    for selector in advanced:
        fields = {f.get("Field"): f for f in selector.get("FieldSelectors") or []}
        if "Management" not in (fields.get("eventCategory", {}).get("Equals") or []):
            continue
        read_only = fields.get("readOnly", {}).get("Equals")
        source = fields.get("eventSource", {})
        narrowed = sorted(f for f in fields if f not in ("eventCategory", "readOnly", "eventSource"))
        if set(source) - {"Field", "NotEquals"}:
            narrowed.append("eventSource")
        seen.append((read_only != ["false"], read_only != ["true"],
                     set(source.get("NotEquals") or []), narrowed))
    if not basic and not advanced:
        return None
    excluded = set.intersection(*[s[2] for s in seen]) if seen else set()
    narrowed = sorted({n for s in seen for n in s[3]}) if seen and all(s[3] for s in seen) else []
    return {"read": any(s[0] for s in seen), "write": any(s[1] for s in seen),
            "excluded": excluded, "narrowed": narrowed}


def rule_prefix(rule):
    flt = rule.get("Filter") or {}
    both = flt.get("And") or {}
    return flt.get("Prefix") or both.get("Prefix") or rule.get("Prefix") or ""


def lifecycle_expiry(rules, base, now):
    """(days current objects live, days noncurrent versions live, rule names, unsure rule names)."""
    current, noncurrent, names, unsure = None, None, [], []
    for rule in rules:
        if rule.get("Status") != "Enabled":
            continue
        prefix = rule_prefix(rule)
        if not (base.startswith(prefix) or prefix.startswith(base)):
            continue
        if "CloudTrail-Digest" in prefix or "CloudTrail-Insight" in prefix:
            continue
        flt = rule.get("Filter") or {}
        both = flt.get("And") or {}
        if flt.get("Tag") or both.get("Tags"):
            continue  # CloudTrail does not tag the objects it writes
        expiry = rule.get("Expiration") or {}
        days = expiry.get("Days")
        date = parse_time(expiry.get("Date"))
        if date and date <= now:
            days = 0
        old = (rule.get("NoncurrentVersionExpiration") or {}).get("NoncurrentDays")
        if any(k in flt or k in both for k in ("ObjectSizeGreaterThan", "ObjectSizeLessThan")):
            if days is not None or old is not None:
                unsure.append(rule.get("ID", "(no id)"))
            continue
        if days is not None:
            current = days if current is None else min(current, days)
            names.append("%s (%s, %s days)" % (rule.get("ID", "(no id)"), prefix or "whole bucket", days))
        if old is not None:
            noncurrent = old if noncurrent is None else min(noncurrent, old)
    return current, noncurrent, names, unsure


def check_bucket(scan, trail, where):
    """Returns (state, kept). state: ok, missing, unknown. kept: days, 'forever' or None (unknown)."""
    bucket = trail.get("S3BucketName")
    if not bucket:
        scan.skip(where, "the trail lists no S3 bucket")
        return "unknown", None
    _, error = scan.call("aws", ["s3api", "head-bucket", "--bucket", bucket])
    if error is not None:
        if "(404)" in error or "NoSuchBucket" in error:
            report_missing_bucket(scan, trail, where, bucket)
            return "missing", None
        if "(403)" in error:
            scan.skip("bucket %s" % bucket, "403 from head-bucket: it may or may not exist, cannot tell")
        else:
            scan.skip("bucket %s" % bucket, error)
        return "unknown", None

    versioning, v_error = scan.call("aws", ["s3api", "get-bucket-versioning", "--bucket", bucket])
    versioned = None if v_error else versioning.get("Status") == "Enabled"
    if v_error:
        scan.skip("versioning on %s" % bucket, v_error)

    lock, l_error = scan.call("aws", ["s3api", "get-object-lock-configuration", "--bucket", bucket])
    locked, lock_days = None, 0
    if l_error is None:
        config = lock.get("ObjectLockConfiguration") or {}
        locked = config.get("ObjectLockEnabled") == "Enabled"
        default = (config.get("Rule") or {}).get("DefaultRetention") or {}
        lock_days = default.get("Days") or 365 * (default.get("Years") or 0)
    elif "ObjectLockConfigurationNotFound" in l_error:
        locked = False
    else:
        scan.skip("object lock on %s" % bucket, l_error)

    if versioned is False and locked is False:
        scan.add("aws-trail-bucket-unprotected", "low", where,
                 "bucket %s has neither versioning nor object lock" % bucket,
                 "A log file that is overwritten or deleted is gone for good.",
                 "Run", scan.aws("s3api", "put-bucket-versioning", "--bucket", bucket,
                                 "--versioning-configuration", "Status=Enabled"))

    life, error = scan.call("aws", ["s3api", "get-bucket-lifecycle-configuration", "--bucket", bucket])
    if error is not None and "NoSuchLifecycleConfiguration" not in error:
        scan.skip("lifecycle rules on %s" % bucket, error)
        return "ok", None
    rules = [] if error else life.get("Rules", [])
    prefix = trail.get("S3KeyPrefix")
    base = (prefix.strip("/") + "/" if prefix else "") + "AWSLogs/"
    current, noncurrent, names, unsure = lifecycle_expiry(rules, base, scan.now)
    if unsure:
        scan.skip("lifecycle rules on %s" % bucket,
                  "rules filtered by object size, effect on trail files unknown: " + ", ".join(unsure))
    if current is None:
        return "ok", None if unsure else "forever"

    if versioned and noncurrent is None:
        if current < scan.want:
            scan.add("aws-trail-expiry", "low", where,
                     "lifecycle hides trail files after %s days; old versions stay in %s" % (current, bucket),
                     "The logs still exist but only as noncurrent versions, which normal listing and Athena queries do not show.",
                     "Raise the expiry above %d days in the rule: %s" % (scan.want, "; ".join(names)))
        return "ok", "forever"
    kept = current + (noncurrent or 0 if versioned else 0)
    kept = max(kept, lock_days)
    if kept < scan.want:
        unread = " (versioning could not be read)" if versioned is None else ""
        scan.add("aws-trail-expiry", "high" if kept < 90 else "medium", where,
                 "lifecycle deletes trail files after %s days, wanted %d%s" % (kept, scan.want, unread),
                 "Anything older than %s days cannot be investigated from this bucket." % kept,
                 "Edit the rule in %s: %s. Review with" % (bucket, "; ".join(names)),
                 scan.aws("s3api", "get-bucket-lifecycle-configuration", "--bucket", bucket))
    return "ok", kept


def report_missing_bucket(scan, trail, where, bucket):
    owner = re.search(r"-(\d{12})-[a-z]{2}(?:-[a-z]+)+-\d-an$", bucket)
    if owner:
        why = ("Nothing is archived. The name is in the account-regional namespace, so only account %s can create it again." % owner.group(1))
    else:
        why = ("Nothing is archived. This is a global bucket name: another AWS account can create it, "
               "and with a bucket policy that allows CloudTrail it would receive your logs.")
    scan.add("aws-trail-bucket-missing", "high", where,
             "the trail writes to bucket %s, which does not exist" % bucket, why,
             "Recreate the bucket with the CloudTrail bucket policy, or point the trail at one you own",
             scan.aws("cloudtrail", "update-trail", "--name", trail["TrailARN"],
                      "--s3-bucket-name", "YOUR-BUCKET", "--region", trail.get("HomeRegion", "")))


def check_delivery(scan, trail, where):
    """True if the trail is delivering, False if not, None if unreadable."""
    arn, region = trail["TrailARN"], trail.get("HomeRegion", "")
    status, error = scan.call("aws", ["cloudtrail", "get-trail-status", "--name", arn, "--region", region])
    if error is not None:
        scan.skip("status of %s" % where, error)
        return None
    if "IsLogging" not in status:
        scan.skip("status of %s" % where, "response has no IsLogging field")
        return None
    if not status["IsLogging"]:
        scan.add("aws-trail-not-delivering", "high", where, "logging is stopped",
                 "The trail exists, so the console looks set up, but it records nothing.",
                 "Run", scan.aws("cloudtrail", "start-logging", "--name", arn, "--region", region))
        return False
    problem = None
    last = parse_time(status.get("LatestDeliveryTime"))
    started = parse_time(status.get("StartLoggingTime"))
    if status.get("LatestDeliveryError"):
        problem = "S3 delivery is failing: %s" % status["LatestDeliveryError"]
    elif last and scan.now - last > STALE_AFTER:
        problem = "no log file delivered to S3 since %s" % last.strftime("%Y-%m-%d %H:%M UTC")
    elif not last and started and scan.now - started > STALE_AFTER:
        problem = "logging since %s but no log file was ever delivered" % started.strftime("%Y-%m-%d")
    elif not last and not started:
        scan.skip("delivery of %s" % where, "no delivery time or start time in the status")
        return None
    if status.get("LatestCloudWatchLogsDeliveryError"):
        scan.add("aws-trail-not-delivering", "medium", where,
                 "CloudWatch Logs delivery is failing: %s" % status["LatestCloudWatchLogsDeliveryError"],
                 "Alarms and searches built on that log group see nothing.",
                 "Check the trail's CloudWatch Logs role and log group.")
    if problem:
        scan.add("aws-trail-not-delivering", "high", where, problem,
                 "CloudTrail says it is logging, but the archive is not receiving the records.",
                 "Fix the bucket policy (and KMS key policy) for CloudTrail, then check",
                 scan.aws("cloudtrail", "get-trail-status", "--name", arn, "--region", region))
        return False
    return True


def selector_gaps(info, trail):
    gaps = []
    if not info["read"] and not info["write"]:
        gaps.append(("high", "records no management events"))
    elif not info["write"]:
        gaps.append(("high", "records read events only, no changes"))
    elif not info["read"]:
        gaps.append(("medium", "records write events only, no reads"))
    for source, label in (("kms.amazonaws.com", "AWS KMS"), ("rdsdata.amazonaws.com", "RDS Data API")):
        if source in info["excluded"]:
            gaps.append(("medium", "excludes %s events" % label))
    other = sorted(info["excluded"] - {"kms.amazonaws.com", "rdsdata.amazonaws.com"})
    if other:
        gaps.append(("medium", "excludes events from " + ", ".join(other)))
    if info["narrowed"]:
        gaps.append(("medium", "records only a filtered part of management events (by %s)" % ", ".join(info["narrowed"])))
    if trail.get("IsMultiRegionTrail") and trail.get("IncludeGlobalServiceEvents") is False:
        gaps.append(("medium", "leaves out global service events such as IAM"))
    return gaps


def aws_regions(scan, chosen):
    if chosen:
        scan.skip("AWS regions other than %s" % ", ".join(chosen), "not asked for (--region)", failed=False)
        scan.regions = chosen
        return chosen
    items, _ = scan.listing("aws", ["ec2", "describe-regions"], "Regions", "the list of AWS regions")
    return sorted(r["RegionName"] for r in items if r.get("RegionName"))


def check_event_data_stores(scan, regions):
    """Longest retention of an enabled store that records management events, else None."""
    best, complete = None, True
    for region in regions:
        items, ok = scan.listing("aws", ["cloudtrail", "list-event-data-stores", "--region", region],
                                 "EventDataStores", "CloudTrail Lake event data stores in %s" % region)
        complete = complete and ok
        for item in items:
            arn = item.get("EventDataStoreArn", "")
            store, error = scan.call("aws", ["cloudtrail", "get-event-data-store",
                                             "--event-data-store", arn, "--region", region])
            if error is not None:
                scan.skip("event data store %s" % arn, error)
                complete = False
                continue
            info = read_selectors(store)
            if store.get("Status") == "ENABLED" and info and info["write"]:
                best = max(best or 0, store.get("RetentionPeriod") or 0)
    return best, complete


def check_trails(scan, regions):
    trails, complete = {}, bool(regions)
    for region in regions:
        items, ok = scan.listing("aws", ["cloudtrail", "describe-trails", "--region", region],
                                 "trailList", "CloudTrail trails in %s" % region)
        complete = complete and ok
        for trail in items:
            # A multi-region trail shows up again in every region as a shadow copy.
            if trail.get("TrailARN"):
                trails.setdefault(trail["TrailARN"], trail)
    lake_days, lake_complete = check_event_data_stores(scan, regions)

    scan.sources.append(("Admin activity (console event history)",
                         "kept 90 days, management events only"))
    archive, unknown_archive, full_trail, pending = [], False, False, []
    for arn, trail in sorted(trails.items()):
        where = "trail %s (%s)" % (trail.get("Name", arn), trail.get("HomeRegion", "?"))
        delivering = check_delivery(scan, trail, where)
        state, kept = check_bucket(scan, trail, where)
        if delivering and state != "missing":
            if kept is None:
                unknown_archive = True
            else:
                archive.append((kept, trail))
        elif delivering is None and state != "missing":
            unknown_archive = True
        data, error = scan.call("aws", ["cloudtrail", "get-event-selectors", "--trail-name", arn,
                                        "--region", trail.get("HomeRegion", "")])
        if error is not None:
            scan.skip("event selectors of %s" % where, error)
            continue
        info = read_selectors(data)
        if info is None:
            scan.skip("event selectors of %s" % where, "neither basic nor advanced selectors in the response")
            continue
        gaps = selector_gaps(info, trail)
        if not gaps and trail.get("IsMultiRegionTrail") and delivering and state == "ok":
            full_trail = True
        pending.append((where, arn, trail, gaps))
    # A narrow trail (say data events only) is fine when another one records everything.
    if not full_trail:
        for where, arn, trail, gaps in pending:
            for severity, what in gaps:
                scan.add("aws-trail-events-excluded", severity, where, what,
                         "Those actions are not in this archive, and no other healthy multi-region trail covers them.",
                         "Review the selectors, then record all read and write management events",
                         scan.aws("cloudtrail", "get-event-selectors", "--trail-name", arn,
                                  "--region", trail.get("HomeRegion", "")))

    lake_note = "" if lake_complete else " (CloudTrail Lake could not be fully read)"
    create = "Into a bucket you own, run aws cloudtrail start-logging after"
    create_command = scan.aws("cloudtrail", "create-trail", "--name", "audit", "--s3-bucket-name", "YOUR-BUCKET",
                              "--is-multi-region-trail",
                              *(["--region", scan.regions[0]] if scan.regions else []))
    covered_by_lake = lake_days is not None and lake_days >= scan.want
    if complete and not trails and not covered_by_lake:
        extra = ""
        if lake_days is not None:
            extra = " A CloudTrail Lake store keeps only %d days." % lake_days
        scan.add("aws-no-trail", "high", "AWS account", "no CloudTrail trail in any region read" + lake_note,
                 "Only the 90-day event history exists. Older activity is gone." + extra, create, create_command)
    elif complete and trails and not any(t.get("IsMultiRegionTrail") for t in trails.values()):
        gap = [r for r in regions if r not in {t.get("HomeRegion") for t in trails.values()}]
        if gap and not covered_by_lake:
            scan.add("aws-no-trail", "medium", "AWS account",
                     "no trail covers these regions: " + ", ".join(gap),
                     "Activity there is only in the 90-day event history.", create, create_command)

    if archive:
        # Say which regions when no working trail covers all of them.
        everywhere = [kept for kept, t in archive if t.get("IsMultiRegionTrail")]
        kept = everywhere or [kept for kept, _ in archive]
        answer = "kept forever (no expiry rule)" if "forever" in kept else "kept %d days" % max(kept)
        if not everywhere:
            answer += ", only for " + ", ".join(sorted({t.get("HomeRegion", "?") for _, t in archive}))
    elif unknown_archive or not complete:
        answer = "unknown, see what was not checked"
    elif trails:
        answer = "nowhere, no trail is delivering"
    else:
        answer = "nowhere, there is no trail"
    scan.sources.append(("S3 trail archive", answer))
    if lake_days is not None:
        scan.sources.append(("CloudTrail Lake", "kept %d days" % lake_days))


def check_flow_logs(scan, regions):
    total = failed = 0
    complete = bool(regions)
    for region in regions:
        items, ok = scan.listing("aws", ["ec2", "describe-flow-logs", "--region", region],
                                 "FlowLogs", "VPC flow logs in %s" % region)
        complete = complete and ok
        for flow in items:
            total += 1
            where = "flow log %s on %s (%s)" % (flow.get("FlowLogId", "?"), flow.get("ResourceId", "?"), region)
            if flow.get("DeliverLogsStatus") == "FAILED":
                failed += 1
                scan.add("aws-flowlog-failed", "medium", where,
                         "delivery status is FAILED: %s" % flow.get("DeliverLogsErrorMessage", "no message"),
                         "The flow log shows as Active while records are being lost.",
                         "Fix the role or destination policy, then check",
                         scan.aws("ec2", "describe-flow-logs", "--flow-log-ids", flow.get("FlowLogId", ""),
                                  "--region", region))
            if flow.get("LogDestinationType") in (None, "cloud-watch-logs") and flow.get("LogGroupName"):
                name = flow["LogGroupName"]
                groups, ok = scan.listing("aws", ["logs", "describe-log-groups", "--log-group-name-prefix", name,
                                                  "--region", region], "logGroups", "log group %s" % name)
                match = [g for g in groups if g.get("logGroupName") == name]
                if not match:
                    if ok:
                        scan.skip("retention of %s" % where, "log group %s was not found" % name)
                    continue
                days = match[0].get("retentionInDays")
                if days and days < scan.want:
                    scan.add("aws-flowlog-retention", "low", where,
                             "log group %s deletes records after %d days, wanted %d" % (name, days, scan.want),
                             "Network history older than that is gone.",
                             "Run", scan.aws("logs", "put-retention-policy", "--log-group-name", name,
                                             "--retention-in-days", retention_choice(scan.want), "--region", region))
    if total:
        answer = "%d configured, %d failing to deliver" % (total, failed)
    elif complete:
        answer = "none configured in the regions read"
    else:
        answer = "unknown, see what was not checked"
    scan.sources.append(("VPC flow logs", answer))


def retention_choice(want):
    """CloudWatch Logs only accepts fixed retention values."""
    values = (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653)
    return next((v for v in values if v >= want), values[-1])


def scan_aws(scan, chosen_regions):
    regions = aws_regions(scan, chosen_regions)
    if not regions:
        scan.sources.append(("AWS", "unknown, see what was not checked"))
        return
    reads = scan.reads
    before = len(scan.sources)
    check_trails(scan, regions)
    check_flow_logs(scan, regions)
    if scan.reads == reads:
        del scan.sources[before:]
        scan.sources.append(("AWS", "unknown, see what was not checked"))


# ---------------------------------------------------------------- Google Cloud

SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._%:\-]*$")


def bucket_parts(name):
    match = re.search(r"projects/([^/]+)/locations/([^/]+)/buckets/([^/]+)$", name or "")
    if match and all(SAFE_NAME.match(part) for part in match.groups()):
        return match.groups()
    return None


def drops(filter_text):
    """Severity and wording for a filter that keeps entries out of _Default."""
    if re.search(r"severity", filter_text, re.I):
        return "medium", ("Entries are dropped by severity. A rule dropping INFO and below also drops "
                          "successful load balancer requests.")
    return "low", "Matching entries are never stored in this bucket."


def check_default_route(scan, project, sinks, buckets):
    """The _Default sink, its filter and the retention of the bucket it fills."""
    label = "Other logs (_Default)"
    sink = next((s for s in sinks if s.get("name") == "_Default"), None)
    if sink is None:
        scan.skip("the _Default sink of %s" % project, "it was not in the sink list")
        scan.sources.append((label, "unknown, see what was not checked"))
        return
    where = "project %s, sink _Default" % project
    if sink.get("disabled"):
        scan.add("gcp-default-sink", "high", where, "the _Default sink is disabled",
                 "Application, request and Data Access logs are not stored in the project unless another sink takes them.",
                 "Run", cmd("gcloud", "logging", "sinks", "update", "_Default", "--no-disabled", "--project", project))
        scan.sources.append((label, "nowhere in this project (_Default sink disabled)"))
        return
    text = sink.get("filter", "")
    if re.sub(r"\bAND\b|[()\s]", "", DEFAULT_SINK_CLAUSE.sub("", text)):
        severity, why = drops(text)
        scan.add("gcp-default-sink", severity, where, "the sink filter was changed: %s" % text, why,
                 "Review it", cmd("gcloud", "logging", "sinks", "describe", "_Default", "--project", project))
    for exclusion in sink.get("exclusions") or []:
        if exclusion.get("disabled"):
            continue
        severity, why = drops(exclusion.get("filter", ""))
        scan.add("gcp-default-sink", severity, where,
                 "exclusion %s drops: %s" % (exclusion.get("name", "?"), exclusion.get("filter", "")), why,
                 "If those entries matter, remove it",
                 cmd("gcloud", "logging", "sinks", "update", "_Default",
                     "--remove-exclusions", exclusion.get("name", ""), "--project", project))

    destination = sink.get("destination", "")
    parts = bucket_parts(destination)
    if not parts:
        scan.sources.append((label, "sent to %s" % destination))
        return
    days = log_bucket_days(scan, parts, buckets)
    if days is None:
        scan.sources.append((label, "unknown, see what was not checked"))
        return
    scan.sources.append((label, "kept %d days" % days))
    if days < scan.want:
        owner, location, name = parts
        scan.add("gcp-retention", "high" if days < 30 else "medium",
                 "project %s, log bucket %s" % (owner, name),
                 "keeps logs for %d days, wanted %d" % (days, scan.want),
                 "Anything older than %d days cannot be investigated from this bucket." % days,
                 "Run (extra storage is billed)",
                 cmd("gcloud", "logging", "buckets", "update", name,
                     "--location=" + location, "--retention-days=%d" % min(scan.want, 3650), "--project", owner))


def log_bucket_days(scan, parts, buckets):
    project, location, name = parts
    full = "projects/%s/locations/%s/buckets/%s" % (project, location, name)
    found = next((b for b in buckets if b.get("name") == full), None)
    if found is None:
        found, error = scan.call("gcloud", ["logging", "buckets", "describe", name,
                                            "--location=" + location, "--project=" + project])
        if error is not None:
            scan.skip("log bucket %s" % full, error)
            return None
    if not found.get("retentionDays"):
        scan.skip("log bucket %s" % full, "no retentionDays in the response")
        return None
    return found["retentionDays"]


def gcs_expiry(bucket):
    """Days until the bucket deletes live objects, or None."""
    ages = []
    for rule in (bucket.get("lifecycle") or {}).get("rule") or []:
        condition = rule.get("condition") or {}
        if (rule.get("action") or {}).get("type") != "Delete" or "age" not in condition:
            continue
        if condition.get("isLive") is False or "numNewerVersions" in condition or "daysSinceNoncurrentTime" in condition:
            continue
        ages.append(condition["age"])
    return min(ages) if ages else None


def missing_destination(scan, project, sink, where, what, extra=""):
    scan.add("gcp-sink-broken", "high", where, "the destination %s does not exist" % what,
             "Every entry this sink matches is thrown away." + extra,
             "Recreate the destination or update the sink",
             cmd("gcloud", "logging", "sinks", "describe", sink.get("name", ""), "--project", project))


def check_sink(scan, project, sink, buckets):
    """A user sink. Returns a phrase for the archive line."""
    name = sink.get("name", "?")
    destination = sink.get("destination", "")
    where = "project %s, sink %s" % (project, name)
    if sink.get("disabled"):
        scan.add("gcp-sink-broken", "medium", where, "the sink is disabled",
                 "It is listed like a working export but copies nothing.",
                 "Run", cmd("gcloud", "logging", "sinks", "update", name, "--no-disabled", "--project", project))
        return "%s: nowhere (disabled)" % name
    if destination.startswith("storage.googleapis.com/"):
        bucket_name = destination.split("/", 1)[1]
        if not SAFE_NAME.match(bucket_name):
            scan.skip(where, "unexpected destination name")
            return "%s: unknown" % name
        bucket, error = scan.call("gcloud", ["storage", "buckets", "describe", "gs://" + bucket_name, "--raw"])
        if error is not None:
            # the error code only: a bucket name such as logs-404 is not a "not found"
            if re.search(r"not found: 404\b|HTTPError 404\b|\(404\)", error):
                missing_destination(scan, project, sink, where, "bucket " + bucket_name,
                                    " Bucket names are global, so someone else could create this one.")
                return "%s: nowhere" % name
            scan.skip("bucket %s of %s" % (bucket_name, where), error)
            return "%s: unknown" % name
        days = gcs_expiry(bucket)
        if days is None:
            return "%s: bucket %s, no delete rule" % (name, bucket_name)
        if (bucket.get("versioning") or {}).get("enabled"):
            days_text = "live copies for %d days, older versions may remain" % days
        else:
            days_text = "%d days" % days
        if days < scan.want:
            scan.add("gcp-archive-expiry", "high" if days < 90 else "medium", where,
                     "bucket %s deletes objects after %d days, wanted %d" % (bucket_name, days, scan.want),
                     "The long-term copy is shorter than you think.",
                     "Edit the lifecycle rule. Review",
                     cmd("gcloud", "storage", "buckets", "describe",
                         "gs://" + bucket_name, "--format=default(lifecycle_config)"))
        return "%s: bucket %s, %s" % (name, bucket_name, days_text)
    if destination.startswith("pubsub.googleapis.com/"):
        match = re.search(r"projects/([^/]+)/topics/([^/]+)$", destination)
        if match and all(SAFE_NAME.match(p) for p in match.groups()):
            _, error = scan.call("gcloud", ["pubsub", "topics", "describe", match.group(2),
                                            "--project=" + match.group(1)])
            if error is None:
                return "%s: Pub/Sub topic %s (retention is up to the subscriber)" % (name, match.group(2))
            if "NOT_FOUND" in error:
                missing_destination(scan, project, sink, where, "topic " + match.group(2))
                return "%s: nowhere" % name
            scan.skip("topic of %s" % where, error)
            return "%s: unknown" % name
    parts = bucket_parts(destination)
    if parts:
        days = log_bucket_days(scan, parts, buckets)
        if days is None:
            return "%s: unknown" % name
        if days < scan.want:
            scan.add("gcp-archive-expiry", "high" if days < 90 else "medium", where,
                     "destination log bucket %s keeps %d days, wanted %d" % (parts[2], days, scan.want),
                     "The copy expires before you may need it.",
                     "Run", cmd("gcloud", "logging", "buckets", "update", parts[2], "--location=" + parts[1],
                                "--retention-days=%d" % min(scan.want, 3650), "--project", parts[0]))
        return "%s: log bucket %s, %d days" % (name, parts[2], days)
    scan.skip("destination of %s" % where, "existence and retention of this destination type are not checked: %s" % destination,
              failed=False)
    return "%s: %s (not checked)" % (name, destination)


def check_sink_errors(scan, project, default_stored):
    """Cloud Logging writes its own routing failures to the sink_error log."""
    entries, ok = scan.listing("gcloud", ["logging", "read", 'logName:"logging.googleapis.com%2Fsink_error"',
                                          "--project=" + project, "--freshness=7d",
                                          "--limit=%d" % SINK_ERROR_LIMIT], None,
                               "sink errors in %s" % project)
    if ok and len(entries) >= SINK_ERROR_LIMIT:
        scan.skip("sink errors in %s" % project, "truncated at %d entries, more may exist" % SINK_ERROR_LIMIT)
    if ok and not default_stored:
        scan.skip("sink errors in %s" % project, "_Default is disabled or unread, so none found proves nothing")
    seen = set()
    for entry in entries:
        name = ((entry.get("resource") or {}).get("labels") or {}).get("name", "?")
        code = (entry.get("labels") or {}).get("error_code", "unknown error")
        if (name, code) in seen:
            continue
        seen.add((name, code))
        scan.add("gcp-sink-broken", "high", "project %s, sink %s" % (project, name),
                 "Cloud Logging reported %s in the last 7 days" % code,
                 "Entries that fail to route are skipped and cannot be recovered from this sink.",
                 "Read the detail",
                 cmd("gcloud", "logging", "read", 'logName:sink_error AND resource.labels.name="%s"' % name,
                     "--project", project, "--freshness=7d"))


def check_data_access(scan, project, default_stored):
    label = "Data access (Secret Manager, KMS, Storage)"
    data, error = scan.call("gcloud", ["projects", "get-ancestors-iam-policy", project])
    inherited = error is None and isinstance(data, list)
    if inherited:
        policies = [item.get("policy") or {} for item in data]
    else:
        scan.skip("audit log settings inherited from folders and organization", error or "unexpected response shape")
        policy, error = scan.call("gcloud", ["projects", "get-iam-policy", project])
        if error is not None:
            scan.skip("Data Access audit log settings of %s" % project, error)
            scan.sources.append((label, "unknown, see what was not checked"))
            return
        policies = [policy]
    configs = [c for p in policies for c in p.get("auditConfigs") or []]
    missing = []
    for service, title, wanted in DATA_ACCESS:
        entries = [e for c in configs if c.get("service") in (service, "allServices")
                   for e in c.get("auditLogConfigs") or []]
        enabled = {e.get("logType") for e in entries}
        off = [t for t in wanted if t not in enabled]
        where = "project %s, %s" % (project, title)
        if off:
            missing.append(title)
            what = "%s Data Access logs are off (%s)" % (title, ", ".join(off))
            if not inherited:
                what += " on the project itself; inherited settings unread"
            scan.add("gcp-data-access-off", "medium" if inherited else "low", where, what,
                     "There is no record of who read the data." if "DATA_READ" in off else "Writes to data are not recorded.",
                     "Add %s for %s under IAM and admin, Audit Logs (extra log volume is billed)." % (", ".join(off), service))
        exempt = sorted({m for e in entries if e.get("logType") in wanted for m in e.get("exemptedMembers") or []})
        if exempt:
            scan.add("gcp-data-access-exempt", "low", where,
                     "exempt from Data Access logging: " + ", ".join(exempt),
                     "What these identities read leaves no record.",
                     "Remove exemptions you cannot justify under IAM and admin, Audit Logs.")
    if not missing:
        answer = "enabled"
    elif inherited:
        answer = "not recorded for " + ", ".join(missing)
    else:
        answer = "not enabled on the project for %s (inherited unread)" % ", ".join(missing)
    if not default_stored:
        answer += "; _Default is disabled or unread, so this project may not store them"
    scan.sources.append((label, answer + "; BigQuery is always recorded"))


def scan_gcp(scan, project):
    if not project:
        data, error = scan.call("gcloud", ["config", "get-value", "project"])
        project = data if isinstance(data, str) else None
        if not project:
            scan.skip("Google Cloud", error or "no project: pass --project")
            scan.sources.append(("Google Cloud", "unknown, see what was not checked"))
            return
    if not SAFE_NAME.match(project):
        scan.skip("Google Cloud", "the project id has unexpected characters")
        return
    reads = scan.reads
    sinks, sinks_ok = scan.listing("gcloud", ["logging", "sinks", "list", "--project=" + project],
                                   None, "log sinks of %s" % project)
    buckets, _ = scan.listing("gcloud", ["logging", "buckets", "list", "--project=" + project],
                                       None, "log buckets of %s" % project)
    first = len(scan.sources)
    default = next((s for s in sinks if s.get("name") == "_Default"), None)
    if sinks or sinks_ok:
        check_default_route(scan, project, sinks, buckets)
    else:
        scan.sources.append(("Other logs (_Default)", "unknown, see what was not checked"))
    default_stored = bool(default) and not default.get("disabled")
    check_data_access(scan, project, default_stored)
    archive = [check_sink(scan, project, s, buckets) for s in sinks
               if s.get("name") not in ("_Default", "_Required")]
    check_sink_errors(scan, project, default_stored)
    if archive:
        answer = "; ".join(archive)
    elif sinks_ok:
        answer = "no extra sink in this project"
    else:
        answer = "unknown, see what was not checked"
    scan.sources.append(("Log archive (sinks)", answer))
    scan.skip("organization and folder log sinks", "not read by this tool; they may keep copies or take logs first",
              failed=False)
    if scan.reads == reads:
        del scan.sources[first:]
        scan.sources.insert(first, ("Google Cloud", "unknown, see what was not checked"))
        return
    scan.sources.insert(first, ("Google Cloud admin activity", "kept 400 days (_Required bucket, fixed by Google)"))


# ---------------------------------------------------------------- demo data

DEMO_NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)


def demo_transport(argv):
    """Fake CLI: answers from DEMO, keyed by the command without its format flags."""
    if "--output" in argv:
        argv = argv[: argv.index("--output")]
    key = " ".join(a for a in argv if a != "--format=json")
    answer = demo_data().get(key)
    if answer is None:
        return 1, "", "no demo answer for: " + key
    if isinstance(answer, str) and answer.startswith("ERR "):
        return 254, "", answer[4:]
    return 0, json.dumps(answer), ""


def demo_data():
    def arn(region, name):
        return "arn:aws:cloudtrail:%s:123456789012:trail/%s" % (region, name)

    def trail(region, name, bucket):
        return {"Name": name, "TrailARN": arn(region, name), "HomeRegion": region, "S3BucketName": bucket,
                "IsMultiRegionTrail": False, "IncludeGlobalServiceEvents": True}

    ok_status = {"IsLogging": True, "LatestDeliveryTime": "2026-06-15T11:55:00+00:00"}
    all_events = {"AdvancedEventSelectors": [{"Name": "all", "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]}]}]}
    basic = {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True,
                                 "ExcludeManagementEventSources": ["kms.amazonaws.com"]}]}
    data = {}
    regions = ["ap-south-1", "eu-west-1", "us-east-1"]
    data["aws ec2 describe-regions"] = {"Regions": [{"RegionName": r} for r in regions]}
    trails = {
        "eu-west-1": [trail("eu-west-1", "healthy-audit", "demo-audit-logs"),
                      trail("eu-west-1", "short-lived", "demo-short-logs")],
        "us-east-1": [trail("us-east-1", "orphaned", "demo-deleted-logs"),
                      trail("us-east-1", "stopped", "demo-audit-logs")],
    }
    for region in regions:
        data["aws cloudtrail describe-trails --region " + region] = {"trailList": trails.get(region, [])}
        data["aws cloudtrail list-event-data-stores --region " + region] = {"EventDataStores": []}
        data["aws ec2 describe-flow-logs --region " + region] = {"FlowLogs": []}
    for region, items in trails.items():
        for item in items:
            key = item["TrailARN"]
            data["aws cloudtrail get-trail-status --name %s --region %s" % (key, region)] = (
                {"IsLogging": False} if item["Name"] == "stopped" else ok_status)
            data["aws cloudtrail get-event-selectors --trail-name %s --region %s" % (key, region)] = (
                basic if item["Name"] == "short-lived" else all_events)
    data["aws s3api head-bucket --bucket demo-audit-logs"] = {}
    data["aws s3api head-bucket --bucket demo-short-logs"] = {}
    data["aws s3api head-bucket --bucket demo-deleted-logs"] = (
        "ERR An error occurred (404) when calling the HeadBucket operation: Not Found")
    data["aws s3api get-bucket-versioning --bucket demo-audit-logs"] = {"Status": "Enabled"}
    data["aws s3api get-bucket-versioning --bucket demo-short-logs"] = {}
    for bucket in ("demo-audit-logs", "demo-short-logs"):
        data["aws s3api get-object-lock-configuration --bucket " + bucket] = (
            "ERR An error occurred (ObjectLockConfigurationNotFoundError)")
    data["aws s3api get-bucket-lifecycle-configuration --bucket demo-audit-logs"] = (
        "ERR An error occurred (NoSuchLifecycleConfiguration)")
    data["aws s3api get-bucket-lifecycle-configuration --bucket demo-short-logs"] = {"Rules": [
        {"ID": "cleanup", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 30}}]}
    data["aws ec2 describe-flow-logs --region eu-west-1"] = {"FlowLogs": [
        {"FlowLogId": "fl-0demo1", "ResourceId": "vpc-0demo1", "DeliverLogsStatus": "FAILED",
         "DeliverLogsErrorMessage": "Access error", "LogDestinationType": "s3"},
        {"FlowLogId": "fl-0demo2", "ResourceId": "vpc-0demo2", "DeliverLogsStatus": "SUCCESS",
         "LogDestinationType": "cloud-watch-logs", "LogGroupName": "demo-flows"}]}
    data["aws logs describe-log-groups --log-group-name-prefix demo-flows --region eu-west-1"] = {
        "logGroups": [{"logGroupName": "demo-flows", "retentionInDays": 7}]}

    p = "demo-project"
    log_bucket = "projects/demo-project/locations/global/buckets/"
    data["gcloud config get-value project"] = p
    data["gcloud logging sinks list --project=" + p] = [
        {"name": "_Required", "destination": "logging.googleapis.com/" + log_bucket + "_Required"},
        {"name": "_Default", "destination": "logging.googleapis.com/" + log_bucket + "_Default",
         "exclusions": [{"name": "drop-info", "filter": "severity<=INFO"}]},
        {"name": "archive", "destination": "storage.googleapis.com/demo-archive"},
        {"name": "healthy-export", "destination": "storage.googleapis.com/demo-keep"},
        {"name": "to-gone", "destination": "pubsub.googleapis.com/projects/demo-project/topics/gone"},
    ]
    data["gcloud logging buckets list --project=" + p] = [
        {"name": log_bucket + "_Default", "retentionDays": 30},
        {"name": log_bucket + "_Required", "retentionDays": 400, "locked": True}]
    data["gcloud storage buckets describe gs://demo-archive --raw"] = {
        "lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": {"age": 45}}]}}
    data["gcloud storage buckets describe gs://demo-keep --raw"] = {}
    data["gcloud pubsub topics describe gone --project=demo-project"] = (
        "ERR ERROR: (gcloud.pubsub.topics.describe) NOT_FOUND: Resource not found")
    data["gcloud projects get-ancestors-iam-policy " + p] = [{"type": "project", "id": p, "policy": {"auditConfigs": [
        {"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]},
        {"service": "cloudkms.googleapis.com", "auditLogConfigs": [
            {"logType": "DATA_READ", "exemptedMembers": ["user:someone@example.com"]}]}]}}]
    data["gcloud logging read logName:\"logging.googleapis.com%%2Fsink_error\" --project=%s --freshness=7d --limit=%d"
         % (p, SINK_ERROR_LIMIT)] = [{"resource": {"type": "logging_sink", "labels": {"name": "archive"}},
                                      "labels": {"error_code": "bucket_permission_denied"}}]
    return data


# ---------------------------------------------------------------- output

def paint(text, code, colour):
    return "\033[%sm%s\033[0m" % (code, text) if colour else text


def wrap(text, indent, first=None):
    return textwrap.fill(text, 80, initial_indent=indent if first is None else first,
                         subsequent_indent=" " * len(indent), break_on_hyphens=False)


def shell_lines(command):
    """Break a long command with backslashes so it can still be pasted."""
    lines = [""]
    for word in map(shlex.quote, shlex.split(command)):
        if lines[-1] and len(lines[-1]) + len(word) > 70:
            lines.append("")
        lines[-1] += (" " if lines[-1] else "") + word
    return " \\\n".join("         " + line for line in lines)


def fix_text(fix, command):
    if command:
        return wrap("Fix: " + fix + ":", "       ", "  ") + "\n" + shell_lines(command)
    return wrap("Fix: " + fix, "       ", "  ")


def render(scan, demo, colour):
    out = []
    if demo:
        out.append("DEMO DATA: fake accounts, nothing was read from any cloud.\n")
    # lines holding cloud text wrap deeper than "  Fix:", so a wrapped name cannot pose as one
    out += [wrap("%s: %s." % (clean(label), clean(answer)), "    ", "") for label, answer in scan.sources]
    codes = {"high": "1;31", "medium": "33", "low": "36"}
    ordered = sorted(scan.findings, key=lambda f: (SEVERITIES.index(f["severity"]), f["check"], f["where"]))
    for f in ordered:
        out.append("\n%s %s" % (paint(f["severity"].upper(), codes[f["severity"]], colour), f["check"]))
        out.append(wrap(f["where"], "    ", "  "))
        out.append(wrap(f["what"], "    ", "  "))
        out.append(wrap("Why: " + f["why"], "       ", "  "))
        out.append(fix_text(f["fix"], f["command"]))
    if scan.not_checked:
        out.append("\nNot checked:")
        out += [wrap("%s: %s" % (n["what"], n["reason"]), "    ", "  - ") for n in scan.not_checked]
    counts = tuple(sum(f["severity"] == s for f in scan.findings) for s in SEVERITIES)
    out.append("\n%d findings (%d high, %d medium, %d low), %d not checked."
               % ((len(scan.findings),) + counts + (len(scan.not_checked),)))
    return "\n".join(out)


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def main(argv=None, transport=subprocess_transport, now=None):
    parser = argparse.ArgumentParser(prog=TOOL, description="If something happened 60 days ago, would you have the log?")
    parser.add_argument("--cloud", choices=("aws", "gcp", "all"), default="all")
    parser.add_argument("--want-days", type=positive, default=365, help="how long logs should be kept (default 365)")
    parser.add_argument("--project", help="Google Cloud project id (default: gcloud's current project)")
    parser.add_argument("--profile", help="AWS CLI profile")
    parser.add_argument("--region", action="append", help="AWS region, repeatable (default: all enabled)")
    parser.add_argument("--demo", action="store_true", help="run over built-in fake data")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 1 on a finding at or above this, 3 if none but something could not be checked")
    args = parser.parse_args(argv)

    if args.demo:
        transport, now, args.project, args.profile, args.region = demo_transport, DEMO_NOW, None, None, None
    scan = Scan(transport, args.want_days, now or datetime.now(timezone.utc), args.profile)
    try:
        if args.cloud in ("aws", "all"):
            scan_aws(scan, args.region)
        if args.cloud in ("gcp", "all"):
            scan_gcp(scan, args.project)
    except Exception as error:  # a surprise must not read as a clean run
        print("%s: could not finish: %s: %s" % (TOOL, type(error).__name__, clean(error)), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"tool": TOOL, "version": VERSION, "demo": args.demo,
                          "findings": scan.findings, "not_checked": scan.not_checked}, indent=2))
    else:
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render(scan, args.demo, colour))
    if scan.reads == 0:
        return 2
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f["severity"]) <= limit for f in scan.findings):
            return 1
        if scan.failed:
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
