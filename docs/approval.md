# Approval

Some calls should not be decided in advance. `require_approval` holds the call
and asks the person at the MCP client:

```yaml
rules:
  - name: approve-destructive
    match:
      annotations:
        destructiveHint: true
    decision: require_approval
    approval:
      timeout_s: 300        # how long to wait; default 300
      on_timeout: deny      # what silence means; default deny
      prompt: >-
        This tool can delete data that is not backed up. Approve?
```

The client shows the prompt, the human answers, and the call either goes
downstream or comes back refused. Under the prompt — the rule's own or the
generated one — the client also shows the arguments, because "allow
`fs__write_file`?" is not a question anyone can answer without the path:

```text
Allow the agent to call 'fs__write_file'? Guardrails rule 'approve-writes' requires your approval.

Arguments (as sent by the agent; secrets redacted, long values cut):
{"path": "/srv/app/.env", "content": "DEBUG=1\nAWS_KEY=[REDACTED:aws-access-key]\n"}
```

When the [argument detectors](argument-scanning.md) flagged the call, a sentence
saying what they found and in which argument is appended to the prompt, so the
warning reaches the human however the rule worded its question. Under
`scanners.arguments.action: approve` a call no rule sent to a human is asked
about too, under the rule `arguments.<detector>`.

The arguments are summarised exactly as for a [webhook](#asking-a-webhook-instead) —
secrets redacted, then each value cut at 256 characters — and written as one
line of JSON, so line breaks or a fake "approved by guardrails" inside an
argument stay escaped inside a quoted string rather than passing for the
proxy's own text. Invisible formatting characters (bidi overrides, zero-width
spaces) are shown as `\uXXXX` escapes. The line stops at 2,048 characters and
says how many arguments it left out. Nothing is forwarded while the question is
open, and an approved call is charged to the budget exactly like a normal one —
approval runs *before* the budget precisely so a call waiting on a human never
spends anything.

**Silence is not consent.** The default `on_timeout: deny` exists because the
usual reason nobody answered is that nobody was looking, which is exactly when a
destructive call should not run. `on_timeout: allow` is available and is logged
distinctly — see below.

**A client that cannot ask is a denial, not a bypass.** Approval uses MCP
elicitation, and not every client implements it. When yours does not, a
`require_approval` rule refuses the call and says so, rather than quietly
behaving like `allow`. If that is not what you want, the honest fix is to change
the rule, not to let the gate fail open.

The audit log keeps the distinction the verdict alone destroys:

```bash
# Calls a person actually looked at and approved
jq 'select(.approval == "approved")' ~/.mcp-guardrails/audit.jsonl

# Calls that went through only because nobody answered in time
jq 'select(.approval == "timed_out" and .decision == "allow")' ~/.mcp-guardrails/audit.jsonl
```

`approval` is one of `approved`, `declined`, `timed_out`, `unavailable` or
`failed`.

**Over Streamable HTTP, in-band approval is always `unavailable`.** Elicitation is a
request from the server back to the client, and stateless HTTP has no channel to
send it on — the SDK disables it outright. So under `--transport http` every
`require_approval` call is refused immediately, with a message that says why;
it never hangs until the deadline and it never falls through to `allow`. For
rules that need a human, use `mode: webhook` (below), which does not go through
the client, or stdio, until the Tasks/MRTR channel lands. `mode: local_ui` will
be a second option once the local dashboard ships.

## Asking a webhook instead

When nobody is sitting at the client — an autonomous agent, a CI job — send the
question to an HTTP endpoint you run, which can page someone, post to a chat
room, or consult a ticketing system:

```yaml
approvers:
  webhook:
    url: https://approvals.example.com/hooks/guardrails
    secret_env: GUARDRAILS_WEBHOOK_SECRET   # the variable's NAME, never the secret

rules:
  - name: approve-deletes
    match:
      tool: "*__delete_*"
    decision: require_approval
    approval:
      mode: webhook
      timeout_s: 600
```

The endpoint is configured once, under `approvers:`, and each rule chooses
`mode: in_band` (the default) or `mode: webhook`. A webhook rule without an
`approvers.webhook` section is a load-time error.

**The protocol is one POST, answered synchronously.** The proxy sends:

```text
POST /hooks/guardrails
Content-Type: application/json; charset=utf-8
X-Guardrails-Signature: sha256=<hex HMAC-SHA256 of the raw body>
X-Guardrails-Request-Id: 8e0f3c2b9a7d4c51b6a2f0e1d3c4b5a6
```

```json
{
  "version": 2,
  "request_id": "8e0f3c2b9a7d4c51b6a2f0e1d3c4b5a6",
  "call_hash": "sha256:238528ed4d6a7b2b12f87ab85dfe6e1326fa62b14d722c1be29c9b4eda9b0aa6",
  "tool": "fs__delete_file",
  "server": "fs",
  "rule": "approve-deletes",
  "question": "Allow the agent to call 'fs__delete_file'? Guardrails rule 'approve-deletes' requires your approval.",
  "arguments": { "path": "/srv/reports/q3.csv" },
  "sent_at": "2026-10-01T12:00:00+00:00",
  "deadline": "2026-10-01T12:10:00+00:00"
}
```

(sent on one line; `server` and `arguments` are omitted when there are none) and
holds the request open until the endpoint replies `200 OK` with:

```json
{
  "request_id": "8e0f3c2b9a7d4c51b6a2f0e1d3c4b5a6",
  "call_hash": "sha256:238528ed4d6a7b2b12f87ab85dfe6e1326fa62b14d722c1be29c9b4eda9b0aa6",
  "decision": "approve"
}
```

`request_id` and `call_hash` are copied from the request; `"decision": "deny"`
refuses the call. That is the whole contract. A receiver
that has to wait for a person keeps the connection open until they answer, or
until `deadline`, after which the proxy has stopped listening anyway. Polling a
status URL was considered and rejected: it adds a second, remotely supplied URL
that would need its own scheme, host and signature checks, to buy something a
receiver can do internally.

Argument values are sent as strings and cut at 256 characters — an approver
needs to see *which* path, not the 40 KB being written to it. Secrets the
[redaction detectors](secret-redaction.md) recognise are replaced with markers
first, whatever `scanners.secrets` says; emails and card numbers are not, since
"which customer" is often the question. Everything else is exactly what the
model sent, so run the endpoint somewhere you would be comfortable storing it.

**Verify the signature before you parse the body.** Compute
`HMAC-SHA256(secret, raw body bytes)`, hex-encode it, and compare it with the
header value after `sha256=` in constant time; use `sent_at` to reject replays
older than you are willing to accept. The proxy reads the secret from the
variable named by `secret_env` when it starts serving, and refuses to start if
it is unset or empty rather than send requests anyone could forge. Generate one
with `openssl rand -hex 32`.

**Everything except a clean answer is a denial.** A status other than `200`, a
redirect (never followed — it would send the signed body somewhere the policy
did not name), a body that does not parse, a `request_id` or `call_hash` that is
missing or does not match the question, any decision other than exactly `approve` or `deny`, a refused
connection or a TLS failure: each is logged as `approval: "failed"` and the call
is refused. Only the rule's own `timeout_s` produces `timed_out`, so
`on_timeout` means the same for a webhook as for a person at the client —
including that `on_timeout: allow` lets a call through when an endpoint *hangs*,
whereas one that is down refuses the connection and fails closed.

### Which call was approved

`call_hash` is a SHA-256 over the server, the tool and the arguments **as they
will be forwarded** to the server, so after redaction under
`scanners.secrets.arguments: redact`. It is in the signed request, the answer
has to repeat it, and the [audit record](audit-log.md) of the call carries the
same value. An approval therefore names one exact call, and you can show which.

**For a receiver:** verify the signature over the raw body as described above,
which covers `call_hash`; show the person the request; send back that request's
own `request_id` and `call_hash`. Store the hash with the decision if you keep
a record. You do **not** need to recompute it, and usually cannot: `arguments`
in the request are redacted, cut at 256 characters and turned into strings.

The answer is not signed. The proxy trusts it because it arrives on the
connection the proxy itself opened, which is why that connection must be HTTPS.
The echo ties an answer to a call; it does not prove who answered.

**Upgrading a receiver written for payload `version` 1:** add `call_hash` to
the answer, copied from the request. Until you do, every answer, approve or
deny, is logged as `approval: "failed"` and the call is refused. Nothing else in
the request changed, and there is no setting to accept answers without it.

#### Recomputing it

Something that holds the full arguments, such as the downstream server or an
auditor, can recompute the hash. It is the SHA-256 of the UTF-8 bytes of one
JSON object with the members `arguments`, `server` and `tool` (the name the
client uses), written as `sha256:` and lowercase hex:

- `server` and `arguments` are left out when the call has none; `{}` is kept.
- No whitespace. Keys are sorted by their UTF-16 code units.
- Strings escape only `"`, `\` and U+0000 to U+001F (`\b \t \n \f \r`, otherwise
  `\u00xx`), as in RFC 8785. Everything else is literal.
- Numbers are copied exactly as the client wrote them: `1`, `1.0` and `1e0` are
  three different calls, because a server can tell them apart.
- A call with two keys in one object that are equal or differ only in case, or
  with a string that is not valid Unicode, has no hash. Parsers disagree about
  what a repeated key says, so a `require_approval` rule refuses such a call
  without asking. Text that is not valid Unicode cannot be checked at all, so
  such a call is refused under every policy: the MCP SDK rejects it with a
  protocol error before the proxy sees it, and anything that gets past that is
  refused as `invalid_unicode`.

For example, this call:

```json
{"server": "fs", "tool": "fs__write_file",
 "arguments": {"path": "/srv/reports/q3.csv", "content": "Zürich\tQ3\n",
               "mode": 420, "ratio": 1.50, "overwrite": true}}
```

is hashed as this one line:

```text
{"arguments":{"content":"Zürich\tQ3\n","mode":420,"overwrite":true,"path":"/srv/reports/q3.csv","ratio":1.50},"server":"fs","tool":"fs__write_file"}
```

giving `sha256:27cbb5e43fe21550089f29fc4a049ec3e630de24bd89fd4dcf7c4d7573f1d8c0`.

In Python, where the default parser would rewrite `1.50` and silently drop a
repeated key:

```python
import hashlib
import json


class Number(str):
    """A JSON number, kept exactly as it was written."""


def unique_keys(pairs):
    if len({name.casefold() for name, _ in pairs}) != len(pairs):
        raise ValueError("a repeated key: this call has no hash")
    return dict(pairs)


def canonical(value):
    if isinstance(value, Number):
        return str(value)
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        members = (canonical(n) + ":" + canonical(value[n]) for n in names)
        return "{" + ",".join(members) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(canonical, value)) + "]"
    return json.dumps(value, ensure_ascii=False)


def call_hash(text):
    """`text` is JSON with server, tool and arguments, such as an audit line."""
    call = json.loads(
        text, parse_int=Number, parse_float=Number, object_pairs_hook=unique_keys
    )
    hashed = {k: call[k] for k in ("arguments", "server", "tool") if k in call}
    return "sha256:" + hashlib.sha256(canonical(hashed).encode()).hexdigest()
```

**A hash is not a way to hide a value.** Under `scanners.secrets.arguments:
redact_audit`, the default, it covers secrets that the server receives but the
request and the audit log show only as markers, and with
`scanners.secrets.pii: true`, personal data that the audit log shows only as
markers. Someone holding either could test guesses against it, so a short or
guessable value (a PIN, an email address) can be recovered from the hash. Use
`scanners.secrets.arguments: redact` or `block` if that matters.

**In band**, the dialog does not show the hash. MCP already ties the answer to
the one question it was asked, and the client answering is the client that sent
the arguments, so echoing a hash would prove nothing more. The audit record
carries `call_hash` all the same.

**HTTPS is required.** For a receiver on the same machine during development,
`allow_insecure_localhost: true` permits plain `http://` to a loopback address
(`localhost`, `127.0.0.1`, `::1`) and nothing else. Credentials in the URL are
rejected; the signature is the authentication.

See [`examples/webhook-approval.yaml`](../examples/webhook-approval.yaml), and
`scripts/smoke.py` for a 40-line receiver that verifies the signature and
answers with the hash.

## Asking the local UI instead

> **Not usable yet.** The proxy side of this mode is in place, but the local
> dashboard that answers it - `mcp-guardrails ui` - has not shipped. Until it
> does, nothing writes the rendezvous file described below, so every
> `mode: local_ui` call is refused, the same way it would be with the UI
> stopped. It is documented now so the contract is reviewable before the
> dashboard is built on it.

A webhook needs an endpoint you build and host. For an autonomous agent or a
stateless-HTTP deployment on your own machine, `mcp-guardrails ui` will give you
an approval inbox with nothing to stand up:

```yaml
rules:
  - name: approve-deletes
    match:
      tool: "*__delete_*"
    decision: require_approval
    approval:
      mode: local_ui
```

There is no `approvers:` section to write — unlike a webhook, the UI is not a
URL you configure, it is a process found at runtime. When `mcp-guardrails ui`
is running, it writes its loopback address and a fresh per-run secret to
`~/.mcp-guardrails/ui.json` (override with `GUARDRAILS_UI_FILE`). Every proxy
that needs to ask reads that file afresh, so the UI can be started after the
proxy, or stopped and restarted while it keeps running.

**The wire protocol is the webhook's**, pointed at the UI instead of a
configured endpoint: the same signed POST, the same `{"request_id",
"call_hash", "decision"}` reply, the same redaction, correlation check and fail-closed
rules. A missing or unparsable rendezvous file — or one naming anything other
than plain `http://` to a literal loopback address — means no UI, and the call
is refused with a message telling the model to have the user run
`mcp-guardrails ui` and try again. It is never a fallback to asking the
client: a rule routed to the local UI because the client cannot ask, or the
transport is stateless HTTP, so there is nothing to fall back to.

The audit log's `approval_channel` field records which channel answered —
`in_band`, `webhook` or `local_ui` — alongside `approval`, because "approved"
means something different depending on who was asked.

See [`examples/local-ui-approval.yaml`](../examples/local-ui-approval.yaml).

**Not implemented yet:** Slack approval is planned. Until it exists, `slack` is
not a recognised `mode`, so `mode: slack` fails at load time like any other
unknown value rather than being silently ignored: accepting configuration the
proxy does not honour would show the operator a safeguard that does nothing.
The Tasks/MRTR path — returning an `input_required` task instead of holding the
request open — lands behind the same `IApprovalChannel` seam.
