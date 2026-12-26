# Sign-in for the hosted demo

The demo uses the proxy's [OAuth support](../docs/oauth.md) with Microsoft
Entra ID. Reviewers are invited as guests. These steps have not yet been run
against a real directory.

## Two app registrations

**API** (what tokens are for), single tenant:

1. Expose an API: set the application ID URI to `api://<api client id>` and add
   the scope `mcp.tools`.
2. In the manifest, set `requestedAccessTokenVersion` to `2`.

**Sign-in client** (what reviewers sign in with), single tenant:

1. Authentication: set **Allow public client flows** to **Yes**. No secret.
2. API permissions: add `mcp.tools` from the API registration and grant admin
   consent, so a guest is not asked to.

**Only invited reviewers.** Single tenant is not invite-only: any member or
guest of the directory could get a token. Under Enterprise applications, open
**both** apps, set **Assignment required?** to **Yes** in Properties, and add
each reviewer under Users and groups.

## Policy block

The `access.oauth` block of [`policy.yaml`](policy.yaml). The deployment fills in
the tenant ID, the API's client ID (v2.0 tokens carry the GUID as `aud`) and the
app's host name.

## Inviting and signing in

Invite the reviewer's email address as a guest in the directory, assign them to
both enterprise applications, then send them
[`scripts/demo_signin.py`](../scripts/demo_signin.py) and the three IDs:

```bash
export DEMO_TOKEN="$(python3 demo_signin.py \
  --tenant <tenant id> --client <sign-in client id> \
  --scope api://<api client id>/mcp.tools)"
```

Their MCP client then sends `Authorization: Bearer $DEMO_TOKEN` to
`https://<app host name>/mcp`. The token expires after about an hour.

## To check on the first real run

- The directory may block the device code flow with a Conditional Access policy.
- A directory member who is not assigned gets no token.
- The access token carries `preferred_username` for a guest. If it does not, the
  proxy refuses the token. In that case add the optional claim `email` to the
  access token of the API registration (Token configuration) and use it as
  `principal_claim`. `oid` also works, but the audit log then shows an ID
  instead of a name.
