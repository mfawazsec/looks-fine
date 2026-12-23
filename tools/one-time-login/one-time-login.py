#!/usr/bin/env python3
"""One-time login: an AI starts an action, only the human's browser can finish it.

A tool returns an address holding a random single-use code. The browser that is
already signed in opens it and POSTs the code. Only then does the server make
the real login link, and it goes to that browser, never back to the AI.

    python3 one-time-login.py --demo    attack a local server, print results
    python3 one-time-login.py serve     leave it running to click through

Python 3.9 or newer, standard library only. Listens on 127.0.0.1 only.
The sign-in and the accounts are fake: replace them with your own.
"""
import argparse
import hashlib
import html
import secrets
import sys
import threading
import time
from http.client import HTTPConnection
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

TTL = 120  # seconds
MAX_BODY = 4096


class Codes:
    """Single-use codes bound to one user and one account, held in memory."""

    def __init__(self, ttl=TTL, cap=1000, clock=time.monotonic):
        self.ttl, self.cap, self.clock = ttl, cap, clock
        self._codes = {}  # sha256(code) -> (user, account, expiry)
        self._lock = threading.Lock()

    @staticmethod
    def _digest(code):
        return hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()

    def mint(self, user, account):
        """Return a new code. The code itself is not kept."""
        if not user or not account:
            raise ValueError("user and account are required")
        code = secrets.token_urlsafe(32)  # 256 random bits
        with self._lock:
            now = self.clock()
            for key in [k for k, v in self._codes.items() if v[2] <= now]:
                del self._codes[key]
            if len(self._codes) >= self.cap:
                raise RuntimeError("too many live codes, try again in two minutes")
            self._codes[self._digest(code)] = (user, account, now + self.ttl)
        return code

    def redeem(self, code, user, account):
        """True once, for the right user and account, before expiry.

        The code is removed before anything is checked, so a wrong attempt
        burns it too. Pass user=None for a request with no valid session.
        """
        with self._lock:
            entry = self._codes.pop(self._digest(code), None)
        if entry is None:
            return False
        owner, bound_account, expiry = entry
        return user == owner and account == bound_account and self.clock() < expiry


PAGE = """<!doctype html><meta charset="utf-8"><title>One-time login</title>
<body style="font-family:sans-serif;max-width:32em;margin:3em auto">%s"""


class App(ThreadingHTTPServer):
    """Demo web app: fake sign-in, the redeem page, and a fake login link."""

    daemon_threads = True

    def __init__(self, port=0, clock=time.monotonic, quiet=False):
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = "http://127.0.0.1:%d" % self.server_port
        self.codes = Codes(clock=clock)
        self.sessions = {}  # session cookie -> user
        self.links = {}  # login link token -> (user, account)
        self.log = []
        self.quiet = quiet

    def login_address(self, user, account):
        """What the AI's tool returns. `user` comes from your server, never the AI."""
        code = self.codes.mint(user, account)
        return "%s/open?%s" % (self.origin, urlencode({"account": account, "code": code}))

    def create_login_link(self, user, account):
        """Stand-in for your identity provider's one-time login link.

        Your version must also check that `user` may open `account`.
        """
        token = secrets.token_urlsafe(32)
        self.links[token] = (user, account)
        return "%s/session?%s" % (self.origin, urlencode({"token": token}))


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def session_user(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        item = cookie.get("session")
        return self.server.sessions.get(item.value) if item else None

    def reply(self, status, body="", headers=()):
        data = (PAGE % body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        # Not "no-referrer": browsers then send "Origin: null" on form posts.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/signin" and query.get("as") in ("alex", "sam"):
            # Fake sign-in. Anyone on this machine can use it: demo only.
            token = secrets.token_urlsafe(32)
            self.server.sessions[token] = query["as"]
            cookie = "session=%s; HttpOnly; SameSite=Lax; Path=/" % token
            self.reply(200, "<p>Signed in as %s." % query["as"], [("Set-Cookie", cookie)])
        elif url.path == "/open":
            # A GET never touches the code, so link previews cannot burn it.
            user = self.session_user()
            if user is None:
                self.reply(200, "<p>Sign in first, then open this address again.")
                return
            self.reply(200, """<p>Signed in as %s.<form method="post" action="/redeem">
<input type="hidden" name="account" value="%s">
<input type="hidden" name="code" value="%s">
<button>Continue</button></form><script>document.forms[0].submit()</script>"""
                       % tuple(html.escape(x) for x in
                               (user, query.get("account", ""), query.get("code", ""))))
        elif url.path == "/session":
            entry = self.server.links.pop(query.get("token", ""), None)
            if entry is None:
                self.reply(403, "<p>This link is not valid.")
            else:
                self.reply(200, "<p>%s is now logged in to %s."
                           % tuple(html.escape(x) for x in entry))
        else:
            self.reply(404, "<p>Not found.")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if self.path != "/redeem" or not 0 <= length <= MAX_BODY:
            self.reply(400, "<p>Bad request.")
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        code = form.get("code", [""])[0]
        account = form.get("account", [""])[0]
        # A cross-site request counts as "no session". It still burns the code.
        same_origin = self.headers.get("Origin") == self.server.origin
        user = self.session_user() if same_origin else None
        if not self.server.codes.redeem(code, user, account):
            self.reply(403, "<p>Refused. Ask for a new login.")
            return
        link = self.server.create_login_link(user, account)
        self.reply(303, "", [("Location", link)])

    def log_request(self, code="-", size="-"):
        # No query string: it holds the code, and on /session the login token.
        path = "".join(c for c in urlsplit(self.path).path if c.isprintable())
        line = "%s %s %s" % (self.command, path, int(code))
        self.server.log.append(line)
        if not self.server.quiet:
            print(line, file=sys.stderr)

    def log_message(self, format, *args):
        pass  # the default error lines can quote the full request line


def start(app):
    threading.Thread(target=app.serve_forever, daemon=True).start()
    return app


def request(app, method, url, cookie=None, origin=None, form=None):
    """One HTTP request, no redirects followed. Returns (status, headers, text)."""
    conn = HTTPConnection("127.0.0.1", app.server_port, timeout=10)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    if origin:
        headers["Origin"] = origin
    body = None
    if form is not None:
        body = urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    parts = urlsplit(url)
    target = parts.path + ("?" + parts.query if parts.query else "")
    try:
        conn.request(method, target, body, headers)
        response = conn.getresponse()
        return response.status, response.headers, response.read().decode()
    finally:
        conn.close()


def sign_in(app, user):
    headers = request(app, "GET", "/signin?as=" + user)[1]
    return headers["Set-Cookie"].split(";")[0]


def post_code(app, address, cookie, origin=None, account=None, code=None):
    """What the /open page does when the browser submits its form."""
    query = parse_qs(urlsplit(address).query)
    form = {"account": account or query["account"][0], "code": code or query["code"][0]}
    return request(app, "POST", "/redeem", cookie, origin or app.origin, form)


def demo():
    offset = [0.0]
    app = start(App(clock=lambda: time.monotonic() + offset[0], quiet=True))
    failed = []
    told_the_ai = []  # everything the tool ever returned

    def tool_login(account):
        told_the_ai.append(app.login_address("alex", account))
        return told_the_ai[-1]

    def show(name, expected, actual):
        if expected != actual:
            failed.append(name)
        print("%-4s %s\n     expected: %s\n     actual:   %s"
              % ("ok" if expected == actual else "FAIL", name, expected, actual))

    def outcome(response):
        status, headers, _ = response
        return "%d %s" % (status, "login link sent to browser"
                          if headers["Location"] else "refused, no link")

    good = "303 login link sent to browser"
    no = "403 refused, no link"
    try:
        alex, sam = sign_in(app, "alex"), sign_in(app, "sam")
        print("Demo data, real HTTP on %s. Users alex and sam, account Acme.\n" % app.origin)

        address = tool_login("Acme")
        response = post_code(app, address, alex)
        show("good path: alex opens alex's address", good, outcome(response))
        link = response[1]["Location"] or ""
        landed = request(app, "GET", link, alex)[2] if link else ""
        show("the link works in the browser", "alex logged in to Acme",
             "alex logged in to Acme" if "alex is now logged in to Acme" in landed
             else "not logged in")

        show("reused code", no, outcome(post_code(app, address, alex)))

        address = tool_login("Acme")
        show("stolen code, another user's session", no, outcome(post_code(app, address, sam)))
        show("right user after that wrong attempt (burned)", no,
             outcome(post_code(app, address, alex)))

        show("stolen code, no session", no,
             outcome(post_code(app, tool_login("Acme"), None)))

        address = tool_login("Acme")
        offset[0] += TTL + 1
        show("expired code (clock moved 121 s forward)", no,
             outcome(post_code(app, address, alex)))

        show("right user, different account", no,
             outcome(post_code(app, tool_login("Acme"), alex, account="Globex")))

        address = tool_login("Acme")
        barrier, results = threading.Barrier(2), []

        def racer():
            barrier.wait()
            results.append(post_code(app, address, alex)[0])

        racers = [threading.Thread(target=racer) for _ in range(2)]
        for thread in racers:
            thread.start()
        for thread in racers:
            thread.join()
        show("two simultaneous redemptions", "one 303, one 403",
             "one 303, one 403" if sorted(results) == [303, 403] else str(results))

        show("guessed code", no, outcome(post_code(
            app, tool_login("Acme"), alex, code=secrets.token_urlsafe(32))))

        address = tool_login("Acme")
        status, headers, _ = request(app, "GET", address)
        show("link preview bot does a plain GET", "200 nobody logged in",
             "%d %s" % (status, "login link sent" if headers["Location"] else "nobody logged in"))
        show("alex can still use it after the preview", good,
             outcome(post_code(app, address, alex)))

        # In a browser, SameSite=Lax already keeps the cookie off a cross-site
        # POST. This sends it anyway, to show the Origin check alone refuses.
        show("cross-site POST with alex's cookie (Origin check)", no,
             outcome(post_code(app, tool_login("Acme"), alex, origin="https://evil.example")))

        token = parse_qs(urlsplit(link).query).get("token", [""])[0]
        for name, text in (("what the AI received", "\n".join(told_the_ai)),
                           ("the server log", "\n".join(app.log))):
            show("real login link in " + name, "absent",
                 "absent" if token and token not in text else "PRESENT")
    finally:
        app.shutdown()
        app.server_close()
    print("\n%s" % ("Failed: " + ", ".join(failed) if failed
                    else "All results matched. The AI got %d addresses and no login link."
                    % len(told_the_ai)))
    return 1 if failed else 0


def serve(port):
    app = start(App(port))
    print("1. Sign in (fake):  %s/signin?as=alex" % app.origin)
    print("2. Open this within %d s, as the AI tool would return it:" % TTL)
    print("   %s" % app.login_address("alex", "Acme"))
    print("Enter for a new address, Ctrl+C to stop.", flush=True)
    try:
        for _ in sys.stdin:
            print("   %s" % app.login_address("alex", "Acme"), flush=True)
        threading.Event().wait()  # no terminal: just keep serving
    except KeyboardInterrupt:
        pass
    finally:
        app.shutdown()
        app.server_close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", choices=["serve"])
    parser.add_argument("--demo", action="store_true", help="attack a local server")
    parser.add_argument("--port", type=int, default=0, help="for serve; 0 picks one")
    args = parser.parse_args(argv)
    if args.demo:
        return demo()
    if args.command == "serve":
        return serve(args.port)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
