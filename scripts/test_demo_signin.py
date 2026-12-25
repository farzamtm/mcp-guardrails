"""Tests for demo_signin.py: a reviewer's only way into the hosted demo."""

import unittest

from demo_signin import SignInError, sign_in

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


if __name__ == "__main__":
    unittest.main()
