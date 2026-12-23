# one-time-login

An AI tool starts an action. Only the human's own browser session can finish it.

## The problem

Whatever a tool returns lands in the chat. A login link in a chat works for anyone who reads the
chat. Here the tool returns an address that is useless without your signed-in browser.

## The flow

    AI --login("Acme")--> server: make a code, keep SHA-256(code), user, account, 120 s
    AI <----address------ server
    |
    v  you open it
    browser (signed in) --GET  /open-----> page only, the code is not touched
    browser             --POST /redeem---> pop the code, then check user, account, expiry
    browser <---------redirect------------ real login link, made only now

## Run it

Download `one-time-login.py`. Python 3.9 or newer, nothing to install.

    python3 one-time-login.py --demo    # attacks a local server, exit 1 if a result differs
    python3 one-time-login.py serve     # click through it yourself

Real output of `--demo` (the port changes each run):

    Demo data, real HTTP on http://127.0.0.1:53130. Users alex and sam, account Acme.

    ok   good path: alex opens alex's address
         expected: 303 login link sent to browser
         actual:   303 login link sent to browser
    ok   the link works in the browser
         expected: alex logged in to Acme
         actual:   alex logged in to Acme
    ok   reused code
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   stolen code, another user's session
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   right user after that wrong attempt (burned)
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   stolen code, no session
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   expired code (clock moved 121 s forward)
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   right user, different account
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   two simultaneous redemptions
         expected: one 303, one 403
         actual:   one 303, one 403
    ok   guessed code
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   link preview bot does a plain GET
         expected: 200 nobody logged in
         actual:   200 nobody logged in
    ok   alex can still use it after the preview
         expected: 303 login link sent to browser
         actual:   303 login link sent to browser
    ok   cross-site POST with alex's cookie (Origin check)
         expected: 403 refused, no link
         actual:   403 refused, no link
    ok   real login link in what the AI received
         expected: absent
         actual:   absent
    ok   real login link in the server log
         expected: absent
         actual:   absent

    All results matched. The AI got 9 addresses and no login link.

## Put it in your own app

`Codes` is the reusable part. `user` always comes from your server, never from the AI.

    codes = Codes()                              # keep one per process
    code = codes.mint(user, account)             # in the tool: put it in an address
    if codes.redeem(code, session_user, account):   # in your POST handler
        ...create the real login link and redirect to it

Your POST handler must also check the `Origin` header, pass `None` when there is no valid session
(the code still burns), check again that the user may open that account, never log the query
string, and use HTTPS with a `Secure`, `HttpOnly`, `SameSite` cookie. Do not send
`Referrer-Policy: no-referrer` on the page: the browser then posts `Origin: null`. The demo's
sign-in and login link are stand-ins.

As an MCP tool: `mcp-example.py` (needs `pip install mcp`, tried with 2.4.1 over stdio). It sets
`_meta["anthropic/requiresUserInteraction"]`, which makes Claude Code ask you on every call.

## Approvals, payments and downloads

Use the second binding for the action instead of an account, for example `approve:invoice-4821`.
Change one thing: remove the auto-submit. Show the amount, file or change from your own data, and
make the person click. A login can continue by itself; a payment must not.

## Limits

- One process. Codes live in memory and vanish on restart. Several servers need a shared store with
  an atomic get-and-delete.
- Codes in URLs reach browser history and access logs. This is why they are single use, short
  lived and tied to a session.
- A stolen browser session is not covered. Neither is an AI that can drive your signed-in browser
  or read its cookies.
- The demo sign-in lets any program on your machine be `alex`.
- Anyone who holds a code can burn it, so you have to ask for a new one.
- No rate limit on requests. The cap of 1000 live codes is shared by all users.

## Tests

    python3 test_one-time-login.py

22 tests. Removing the user, account, expiry, burn-on-failure, lock, hash or origin check makes at
least one of them fail.

## Sources

- [Claude Code: require approval for a specific tool](https://code.claude.com/docs/en/mcp)
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
- [MDN: SameSite cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [MDN: "site" ignores the port](https://developer.mozilla.org/en-US/docs/Glossary/Site), so the Origin check is needed too
- [MDN: when Origin is null](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)
