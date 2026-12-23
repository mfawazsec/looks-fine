# mask-check

Point it at the function that hides passwords in your logs. It feeds in fake secrets in a lot of shapes and lengths, and shows you the ones that come out the other side.

It also times the function on longer and longer lines, because plenty of masking regexes slow down so badly that one long line can hang the service.

    python3 mask-check.py --demo
    python3 mask-check.py --function mypackage.logs:redact
    python3 mask-check.py --regex '(?i)(password=)\S+' --replace '\1***'

It does run your function, so only use it on code you trust. More in [DETAILS.md](DETAILS.md).
