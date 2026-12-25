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

## Policy block

```yaml
access:
  oauth:
    issuer: https://login.microsoftonline.com/<tenant id>/v2.0
    audience: <api client id>            # the GUID: v2.0 tokens carry it as 'aud'
    required_scopes: [mcp.tools]
    principal_claim: preferred_username  # names the reviewer in the audit log
    resource: https://<app host name>/mcp
```

## Inviting and signing in

Invite the reviewer's email address as a guest in the directory, then send them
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
- The access token carries `preferred_username` for a guest. If it does not, the
  proxy refuses the token; use `oid` as `principal_claim` instead.
