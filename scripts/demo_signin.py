"""Sign in to the hosted demo and print an access token.

A reviewer invited as an Entra ID guest runs this, opens the page it names,
enters the code, and gets a token to put in their MCP client. It uses the device
code flow so that no MCP client has to know how to talk to Entra ID, and only
the standard library so that there is nothing to install.

    python3 demo_signin.py --tenant <id> --client <id> --scope api://<id>/mcp.tools

Instructions go to stderr and only the token to stdout, so it can be captured.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

AUTHORITY = "https://login.microsoftonline.com"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
# What the device flow says to use when the server names no interval.
DEFAULT_INTERVAL_SECONDS = 5
SLOW_DOWN_SECONDS = 5
TIMEOUT_SECONDS = 30

Post = Callable[[str, dict[str, str]], dict]


class SignInError(Exception):
    """Entra ID did not issue a token."""


def post_form(url: str, form: dict[str, str]) -> dict:
    """POSTs a form and returns the JSON answer, error answers included."""
    data = urllib.parse.urlencode(form).encode()
    try:
        try:
            with urllib.request.urlopen(url, data, TIMEOUT_SECONDS) as response:
                body = response.read()
        except urllib.error.HTTPError as refused:
            # OAuth says why in the body of a 400, "not signed in yet" included.
            body = refused.read()
    except OSError as broken:
        raise SignInError(f"could not reach {url}: {broken}") from broken

    try:
        answer = json.loads(body)
    except ValueError as broken:
        raise SignInError(f"{url} did not answer with JSON: {broken}") from broken
    if not isinstance(answer, dict):
        raise SignInError(f"{url} answered with JSON that is not an object")
    return answer


def reason(answer: dict) -> str:
    return f"{answer.get('error')}: {answer.get('error_description', '')}".rstrip(": ")


def sign_in(
    tenant: str,
    client: str,
    scope: str,
    *,
    post: Post = post_form,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    show: Callable[[str], None] = lambda text: print(text, file=sys.stderr),
) -> str:
    """Runs the device code flow and returns the access token."""
    base = f"{AUTHORITY}/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0"
    # profile is what puts the caller's name in the token, for the audit log.
    device = post(
        f"{base}/devicecode",
        {"client_id": client, "scope": f"{scope} openid profile"},
    )
    if "device_code" not in device:
        raise SignInError(reason(device))
    for field in ("message", "expires_in"):
        if field not in device:
            raise SignInError(f"the answer with the code has no '{field}'")

    show(device["message"])
    interval = device.get("interval", DEFAULT_INTERVAL_SECONDS)
    deadline = clock() + device["expires_in"]
    form = {
        "grant_type": DEVICE_GRANT,
        "client_id": client,
        "device_code": device["device_code"],
    }

    while clock() < deadline:
        sleep(interval)
        answer = post(f"{base}/token", form)
        if "access_token" in answer:
            return answer["access_token"]

        if answer.get("error") == "slow_down":
            interval += SLOW_DOWN_SECONDS
        elif answer.get("error") != "authorization_pending":
            raise SignInError(reason(answer))

    raise SignInError("the code expired before the sign-in was finished")


def main() -> int:
    parser = argparse.ArgumentParser(description="Get a token for the hosted demo.")
    parser.add_argument("--tenant", required=True, help="directory (tenant) ID")
    parser.add_argument("--client", required=True, help="sign-in app's client ID")
    parser.add_argument("--scope", required=True, help="api://<api app>/mcp.tools")
    args = parser.parse_args()

    try:
        print(sign_in(args.tenant, args.client, args.scope))
    except SignInError as failed:
        print(f"sign-in failed: {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
