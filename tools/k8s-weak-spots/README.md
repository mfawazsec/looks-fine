# k8s-weak-spots

Your pods are all Running. This tells you which ones won't survive the next node upgrade.

It looks for things like a single replica behind a Service, three replicas that all sit on one node, a disruption budget that blocks every drain, and memory use that's close to the limit.

    python3 k8s-weak-spots.py --demo
    python3 k8s-weak-spots.py -n my-namespace

It uses your current `kubectl` context and only reads. You can also save the JSON and check it offline, see [DETAILS.md](DETAILS.md).
