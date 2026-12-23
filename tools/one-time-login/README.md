# one-time-login

A way to let an AI start a login that only you can finish.

Whatever a tool returns ends up in the chat, so a real login link shouldn't be in there. Here the tool returns an address with a random code in it. The code does nothing unless it's opened in your own signed-in browser, within two minutes, once. Only then does the server make the real login link, and it goes straight to the browser.

    python3 one-time-login.py --demo

This starts a small server on your machine and attacks it. It tries a stolen code, a used one, an expired one, two requests racing for the same one, and a few more. You see what was expected and what happened.

    python3 one-time-login.py serve

This one leaves it running so you can click through it.

The part to copy is the `Codes` class, about 40 lines. `mcp-example.py` shows it as an MCP tool. The sign-in page is a fake one, so bring your own.

It works for approvals, payments and downloads too, but there you should make the person click a button. How to do that, and what this doesn't protect you from, is in [DETAILS.md](DETAILS.md).
