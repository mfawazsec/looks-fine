# log-to-nowhere

If something happened 60 days ago, would you still have the log?

This goes through your AWS and Google Cloud logging setup and answers that per source. It finds trails that stopped delivering, buckets that no longer exist, sinks that are switched off, and retention that's shorter than you think.

    python3 log-to-nowhere.py --demo
    python3 log-to-nowhere.py --want-days 90

It uses the `aws` and `gcloud` you're already signed in to and only reads. Permissions and limits are in [DETAILS.md](DETAILS.md).
