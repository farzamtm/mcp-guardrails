# The local dashboard

`mcp-guardrails ui` serves a live view of what your proxies are doing, in a
browser, on your own machine:

- **Audit log** - the newest calls, newest first, with the decision, the rule,
  who was asked and who answered, and what the scanners found. Filter by tool,
  server, rule or finding, or show only what was refused or flagged.
- **Findings** - how often each detector fired among the records shown:
  injection heuristics on results and on tool definitions, argument detectors,
  secrets in arguments and results, and changed pins.
- **Budget** - today's daily calls and cost against the caps in your policy.
- **Approvals** - an inbox for `approval.mode: local_ui` rules. A question
  appears while the proxy waits for it; Approve or Deny answers it. Silence is
  still no: when the proxy's deadline passes, the question disappears and the
  call is refused.

```bash
mcp-guardrails ui
# Dashboard: http://127.0.0.1:53817/#token=9f2c...
```

Open the whole address, including the part after `#`. It is a different
process from the proxy and from your MCP client: start it yourself, leave it
open, and any proxy on the machine that has a `mode: local_ui` rule finds it.
See [approval](approval.md#asking-the-local-ui-instead) for the policy side and
the [example](../examples/local-ui-approval.yaml).

| Flag | Default | |
| --- | --- | --- |
| `--port N` | `0` | A port to listen on; `0` lets the system choose one. Always on `127.0.0.1`. |
| `--policy FILE` | `GUARDRAILS_POLICY`, else `~/.mcp-guardrails/policy.yaml` | Read once at startup, for the daily caps shown beside the usage. |

It reads the same files the proxy writes, found the same way:
`GUARDRAILS_AUDIT` (`~/.mcp-guardrails/audit.jsonl`) and `GUARDRAILS_BUDGET_DB`
(`~/.mcp-guardrails/budgets.db`). It opens the budget database read-only and
never writes the audit log. If the proxies run with
`GUARDRAILS_BUDGET_STORAGE=network`, start the dashboard with it too.

## What it shows, and what it deliberately does not

Each row is a projection of the audit record: time, event, tool, server,
principal, decision, rule, the policy's reason, the approval and its channel,
the findings by name, the action taken, duration. **Never** the call's
arguments, the free-text `error`, or a server's launch command (`identity`).
The log redacts secrets before it writes them, but a page open on a screen and
polled by script is a wider audience than a file only you can read, so it gets
the shape of each call and the *names* of what was found - not what the call
carried. Fields are cut at 300 characters.

Only the end of the log is read - the last 2 MiB, at most 300 records - so
watching an old log costs what watching a new one does. A line this version
cannot parse is counted, not shown.

The approval inbox is the exception that proves the rule: to decide, you need to
see what you are approving, so it shows the call's arguments - the ones the
proxy already redacted and shortened for any approver, in-band or webhook (see
[approval](approval.md)).

Budget shows the **daily** counters only. Session and per-principal budgets are
counted in each proxy's memory, where another process cannot read them.

## Why it is safe to leave open

A page that can approve tool calls is a target, so it is held to more than
"listens on localhost":

- **Loopback only.** Bound to `127.0.0.1`; there is no flag to listen anywhere
  else.
- **A per-run token.** Every API call must carry it. It is printed in the
  address's *fragment*, which a browser never sends to a server, a log or a
  `Referer`; the page keeps it for the tab and removes it from the address bar.
  Another local user who finds the port, or a web page that guesses it, can load
  the page's static files - which hold nothing - and nothing else.
- **A `Host` check.** Requests must name `127.0.0.1` (or `[::1]`) and the port
  they arrived on, so a DNS-rebinding page, which can only send its own name, is
  refused before anything is read.
- **Signed both ways.** A proxy asks with the webhook protocol's HMAC signature,
  using a per-run secret that only the rendezvous file holds
  (`~/.mcp-guardrails/ui.json`; `GUARDRAILS_UI_FILE` overrides it). The dashboard
  signs its answer over the question it answers, and before the proxy sends
  anything it makes the dashboard sign a random challenge. A dashboard that was
  killed leaves its file behind, and whatever listens on that port next can
  neither read a question nor approve one. Comparisons are constant-time.
- **Owner-only file.** Created with mode 0600, or on Windows with an access list
  naming only you. Keep its directory yours alone: someone who can replace files
  there can point your proxies at a dashboard of their own.
- **Nothing invisible.** Control, bidirectional and zero-width characters are
  shown as `\uXXXX` escapes, and argument names and values are quoted as in the
  client's approval dialog, so a path cannot read as a different path.
- **No markup from data.** The page writes text with `textContent`, never HTML,
  and serves under a content security policy that allows only its own script and
  style files - no inline script - with `frame-ancestors 'none'`. A tool named
  `<img src=x onerror=...>` is shown as exactly that.
- **Bounded.** At most 64 questions wait at once, request bodies are capped at
  256 KiB, and a duplicate request id is refused rather than replacing a question
  you are looking at.

Everything is compiled into the one executable: no files beside it, no
framework, no new dependency, and no reflection, so it works in the Native AOT
binary.

## Limits

- It shows the end of the audit log, not a search over all of it; use `jq` for
  that ([audit log](audit-log.md)).
- Updates arrive by polling every two seconds, so a new approval can take that
  long to appear.
- One dashboard per rendezvous file: starting a second one replaces the first
  as the place proxies ask, and stopping the first does not remove the second's
  file. For two, give each its own `GUARDRAILS_UI_FILE` and point the proxies at
  the one they should use.
- The token and secret change on every start. A tab left open after a restart
  says its token is no longer valid; open the new address.
- Policy is not edited here: the page is a view and an inbox, not a second place
  where rules can change.
