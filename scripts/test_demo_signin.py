"""Tests for demo_signin.py: a reviewer's only way into the hosted demo."""

import contextlib
import http.server
import io
import threading
import unittest
from unittest import mock

import demo_signin
from demo_signin import SignInError, post_form, sign_in

TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"
SCOPE = "api://demo/mcp.tools"

DEVICE = {
    "device_code": "device-123",
    "message": "Open the page and enter ABC",
    "interval": 5,
    "expires_in": 900,
}


class FakeEntra:
    """Answers each POST with the next prepared body and records the request."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []
        self.waits = []
        self.shown = []
        self.now = 0

    def post(self, url, form):
        self.requests.append((url, form))
        return self.answers.pop(0)

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds

    def run(self):
        return sign_in(
            TENANT,
            CLIENT,
            SCOPE,
            post=self.post,
            sleep=self.sleep,
            clock=lambda: self.now,
            show=self.shown.append,
        )


class SignInTests(unittest.TestCase):
    def test_returns_the_access_token_once_the_reviewer_has_signed_in(self):
        entra = FakeEntra(
            DEVICE, {"error": "authorization_pending"}, {"access_token": "token-abc"}
        )

        self.assertEqual(entra.run(), "token-abc")
        self.assertEqual(entra.shown, [DEVICE["message"]])
        self.assertEqual(entra.waits, [5, 5])

    def test_asks_the_tenant_for_the_api_scope_and_the_callers_name(self):
        entra = FakeEntra(DEVICE, {"access_token": "token-abc"})

        entra.run()

        base = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0"
        self.assertEqual(
            entra.requests,
            [
                (
                    f"{base}/devicecode",
                    {"client_id": CLIENT, "scope": f"{SCOPE} openid profile"},
                ),
                (
                    f"{base}/token",
                    {
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                        "client_id": CLIENT,
                        "device_code": "device-123",
                    },
                ),
            ],
        )

    def test_slows_down_when_told_to(self):
        entra = FakeEntra(DEVICE, {"error": "slow_down"}, {"access_token": "t"})

        entra.run()

        self.assertEqual(entra.waits, [5, 10])

    def test_stops_when_the_sign_in_is_declined(self):
        entra = FakeEntra(DEVICE, {"error": "authorization_declined"})

        with self.assertRaisesRegex(SignInError, "authorization_declined"):
            entra.run()

    def test_reports_why_no_code_was_issued(self):
        entra = FakeEntra(
            {"error": "invalid_client", "error_description": "Unknown app"}
        )

        with self.assertRaisesRegex(SignInError, "invalid_client: Unknown app"):
            entra.run()

    def test_gives_up_when_the_code_expires(self):
        entra = FakeEntra(
            {**DEVICE, "expires_in": 10},
            {"error": "authorization_pending"},
            {"error": "authorization_pending"},
        )

        with self.assertRaisesRegex(SignInError, "expired"):
            entra.run()

    def test_waits_the_standard_interval_when_none_is_named(self):
        device = {k: v for k, v in DEVICE.items() if k != "interval"}
        entra = FakeEntra(device, {"access_token": "t"})

        entra.run()

        self.assertEqual(entra.waits, [5])

    def test_says_which_field_is_missing(self):
        for field in ("message", "expires_in"):
            with self.subTest(field):
                device = {k: v for k, v in DEVICE.items() if k != field}

                with self.assertRaisesRegex(SignInError, field):
                    FakeEntra(device).run()


class PostFormTests(unittest.TestCase):
    """post_form against a real listener, because urllib raises on a 400."""

    def serve(self, status, body):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                received.append(self.rfile.read(length).decode())
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}/token", received

    def test_posts_the_form_and_returns_the_answer(self):
        url, received = self.serve(200, b'{"access_token": "t"}')

        self.assertEqual(post_form(url, {"scope": "a b"}), {"access_token": "t"})
        self.assertEqual(received, ["scope=a+b"])

    def test_returns_the_reason_in_a_refusal(self):
        url, _ = self.serve(400, b'{"error": "authorization_pending"}')

        self.assertEqual(post_form(url, {}), {"error": "authorization_pending"})

    def test_reports_an_answer_that_is_not_json(self):
        url, _ = self.serve(502, b"<html>Bad gateway</html>")

        with self.assertRaisesRegex(SignInError, "did not answer with JSON"):
            post_form(url, {})

    def test_reports_json_that_is_not_an_object(self):
        url, _ = self.serve(200, b"[]")

        with self.assertRaisesRegex(SignInError, "not an object"):
            post_form(url, {})

    def test_reports_a_server_it_cannot_reach(self):
        refused = mock.patch("urllib.request.urlopen", side_effect=OSError("refused"))

        with refused, self.assertRaisesRegex(SignInError, "could not reach"):
            post_form("http://127.0.0.1/token", {})


class MainTests(unittest.TestCase):
    ARGV = ("demo_signin.py", "--tenant", TENANT, "--client", CLIENT, "--scope", SCOPE)

    def run_main(self, **sign_in_behaviour):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("sys.argv", list(self.ARGV)),
            mock.patch.object(demo_signin, "sign_in", **sign_in_behaviour) as called,
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = demo_signin.main()
        called.assert_called_once_with(TENANT, CLIENT, SCOPE)
        return code, out.getvalue(), err.getvalue()

    def test_prints_only_the_token(self):
        self.assertEqual(
            self.run_main(return_value="token-abc"), (0, "token-abc\n", "")
        )

    def test_reports_a_failure_and_prints_no_token(self):
        code, out, err = self.run_main(side_effect=SignInError("declined"))

        self.assertEqual((code, out), (1, ""))
        self.assertIn("sign-in failed: declined", err)


if __name__ == "__main__":
    unittest.main()
