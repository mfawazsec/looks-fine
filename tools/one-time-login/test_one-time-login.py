import contextlib
import hashlib
import importlib.util
import io
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

spec = importlib.util.spec_from_file_location(
    "one_time_login", Path(__file__).with_name("one-time-login.py"))
otl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(otl)


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def together(count, target):
    threads = [threading.Thread(target=target) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


class CodesTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.codes = otl.Codes(clock=self.clock)
        self.code = self.codes.mint("alex", "Acme")

    def test_right_user_and_account_once(self):
        self.assertTrue(self.codes.redeem(self.code, "alex", "Acme"))
        self.assertFalse(self.codes.redeem(self.code, "alex", "Acme"))

    def test_user_check(self):
        self.assertFalse(self.codes.redeem(self.code, "sam", "Acme"))

    def test_no_session(self):
        self.assertFalse(self.codes.redeem(self.code, None, "Acme"))

    def test_account_check(self):
        self.assertFalse(self.codes.redeem(self.code, "alex", "Globex"))

    def test_expiry_check(self):
        self.clock.now += otl.TTL
        self.assertFalse(self.codes.redeem(self.code, "alex", "Acme"))

    def test_just_before_expiry(self):
        self.clock.now += otl.TTL - 0.001
        self.assertTrue(self.codes.redeem(self.code, "alex", "Acme"))

    def test_burn_on_failure(self):
        self.codes.redeem(self.code, "sam", "Acme")
        self.assertFalse(self.codes.redeem(self.code, "alex", "Acme"))

    def test_only_the_hash_is_stored(self):
        self.assertNotIn(self.code, repr(self.codes._codes))
        self.assertIn(hashlib.sha256(self.code.encode()).hexdigest(), self.codes._codes)

    def test_code_is_256_bits(self):
        self.assertEqual(len(self.code), 43)  # 32 bytes in base64url

    def test_needs_user_and_account(self):
        for user, account in ((None, "Acme"), ("", "Acme"), ("alex", "")):
            with self.assertRaises(ValueError):
                self.codes.mint(user, account)

    def test_cap_and_expired_codes_freeing_room(self):
        codes = otl.Codes(cap=2, clock=self.clock)
        codes.mint("alex", "Acme")
        codes.mint("alex", "Acme")
        with self.assertRaises(RuntimeError):
            codes.mint("alex", "Acme")
        self.clock.now += otl.TTL
        codes.mint("alex", "Acme")
        self.assertEqual(len(codes._codes), 1)

    def test_lock_holds_the_cap(self):
        codes = otl.Codes(cap=1, clock=self.clock)
        digest = codes._digest

        def slow_digest(code):
            time.sleep(0.02)  # widens the gap between the cap check and the insert
            return digest(code)

        codes._digest = slow_digest

        def mint():
            with contextlib.suppress(RuntimeError):
                codes.mint("alex", "Acme")

        together(8, mint)
        self.assertEqual(len(codes._codes), 1)

    def test_redeem_waits_for_the_lock(self):
        # mint walks the dict under this lock; redeem must not change it then.
        thread = threading.Thread(target=self.codes.redeem, args=(self.code, "alex", "Acme"))
        with self.codes._lock:
            thread.start()
            thread.join(0.2)
            self.assertTrue(thread.is_alive())
        thread.join()

    def test_one_winner_when_redeemed_at_once(self):
        class SlowReads(dict):
            def get(self, *args):
                value = super().get(*args)
                time.sleep(0.02)  # a check-then-delete would let everyone through
                return value

        self.codes._codes = SlowReads(self.codes._codes)
        wins = []
        together(8, lambda: wins.append(self.codes.redeem(self.code, "alex", "Acme")))
        self.assertEqual(wins.count(True), 1)


class HttpTest(unittest.TestCase):
    def setUp(self):
        self.app = otl.start(otl.App(quiet=True))
        self.addCleanup(self.app.server_close)
        self.addCleanup(self.app.shutdown)
        self.alex = otl.sign_in(self.app, "alex")
        self.address = self.app.login_address("alex", "Acme")

    def test_good_path_and_nothing_secret_logged(self):
        status, headers, body = otl.post_code(self.app, self.address, self.alex)
        self.assertEqual(status, 303)
        link = headers["Location"]
        landed = otl.request(self.app, "GET", link)
        self.assertIn("logged in to Acme", landed[2])
        self.assertEqual(otl.request(self.app, "GET", link)[0], 403)  # link is single use
        log = "\n".join(self.app.log)
        for secret in (parse_qs(urlsplit(link).query)["token"][0],
                       parse_qs(urlsplit(self.address).query)["code"][0]):
            self.assertNotIn(secret, log)
            self.assertNotIn(secret, body)
        self.assertNotIn("/session", self.address)

    def test_origin_check(self):
        for origin in ("https://evil.example", "null", "http://127.0.0.1:1"):
            address = self.app.login_address("alex", "Acme")
            status = otl.post_code(self.app, address, self.alex, origin=origin)[0]
            self.assertEqual(status, 403, origin)
            self.assertEqual(otl.post_code(self.app, address, self.alex)[0], 403)

    def test_missing_origin(self):
        query = parse_qs(urlsplit(self.address).query)
        form = {k: v[0] for k, v in query.items()}
        status = otl.request(self.app, "POST", "/redeem", self.alex, None, form)[0]
        self.assertEqual(status, 403)

    def test_get_does_not_burn_or_log_in(self):
        for cookie in (None, self.alex):
            status, headers, body = otl.request(self.app, "GET", self.address, cookie)
            self.assertEqual((status, headers["Location"]), (200, None))
            self.assertEqual("<form" in body, cookie is not None)
        self.assertEqual(self.app.links, {})
        self.assertEqual(otl.post_code(self.app, self.address, self.alex)[0], 303)

    def test_headers(self):
        headers = otl.request(self.app, "GET", self.address, self.alex)[1]
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        cookie = otl.request(self.app, "GET", "/signin?as=sam")[1]["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_page_escapes_the_address(self):
        body = otl.request(self.app, "GET", '/open?account="><b>x&code=1', self.alex)[2]
        self.assertNotIn("<b>x", body)

    def test_oversized_and_bad_requests(self):
        form = {"code": "x" * (otl.MAX_BODY + 1)}
        self.assertEqual(otl.request(self.app, "POST", "/redeem", form=form)[0], 400)
        for length in ("-1", "abc"):
            conn = HTTPConnection("127.0.0.1", self.app.server_port, timeout=10)
            conn.putrequest("POST", "/redeem")
            conn.putheader("Content-Length", length)
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 400, length)
            conn.close()


class CommandTest(unittest.TestCase):
    def test_demo_matches(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(otl.main(["--demo"]), 0)
        self.assertNotIn("FAIL", out.getvalue())
        self.assertNotIn("token=", out.getvalue())


if __name__ == "__main__":
    unittest.main()
