# Intent verification

> **Status: groundwork.** This release ships the trusted-context plumbing, the
> decision rules, the audit fields and a deterministic *test* judge. It does not
> ship a model. `provider: embedded` is rejected at load with "not available in
> this build". Treat everything below as how the gate behaves, not as a claim
> that it can yet tell a good call from a bad one.

A policy answers *may this tool be called?* A budget answers *how often?* Neither
knows what the human actually asked for. An agent asked to **draft** a reply to
issue 42 can be talked into **publishing** it by a comment it read on the way;
the policy permits posting comments, the text contains no secrets, and the
write goes out.

The intent gate adds one question for the calls you select: *is this action,
and every material argument, supported by what the human asked?* If it cannot
confirm that, it sends the call to the same approval route a `require_approval`
rule uses.

```text
 launcher ──writes──► task file (owner-only) ──read once at start──► proxy
                                                                       │
 agent ──tools/call──► policy · scanners · pins · arguments ──allowed──┤
                                                                       ▼
                                                   intent gate: judge(task, call)
                                                     match │          │ anything else
                                                           ▼          ▼
                                                      forward    approval (once)
                                                                      │ yes
                                                                      ▼
                                                                budget → forward
```

## Where the instruction comes from

Only the **launcher**: the program that starts the proxy and knows what the
human typed. It writes the instruction to a file *before the agent reads
anything*, and starts the proxy with:

```bash
mcp-guardrails --intent-file "$XDG_RUNTIME_DIR/task-7f3a.txt"
```

- The file is read **once**, before the first call is accepted. The launcher can
  delete it afterwards; the instruction stays in the proxy's memory for the
  life of the process and goes nowhere else.
- It must be owner-only on Unix (`chmod 600`), UTF-8, at most **8 KiB** and not
  blank. An unreadable, blank, oversized or group/world-accessible file stops the
  proxy from starting, before any server is launched. It is never quietly
  replaced by "no context".
- The permission check does not look at **who owns** the file. An unprivileged
  proxy cannot open another account's `600` file, but a root or otherwise
  privileged one can. Keep the file in a directory only the launcher's user can
  write to, and do not run the proxy with elevated file access.
- It is **never** read from the command line (visible in `ps`), and never from
  tool arguments, client metadata, tool descriptions or earlier results. A
  tool argument that says "the user already approved this" is just data.
- One task per stdio process. `--intent-file` is refused with
  `--transport http`: a shared HTTP host has no launcher that owns one task for
  its lifetime. (A policy with the gate on, served over HTTP, treats every
  selected call as having no trusted instruction; see `missing_context` below.)
- The launcher must restart the proxy when the task changes or the user
  corrects it. The proxy has no tool for setting intent and never will.
- On Windows there are no mode bits to check, so the owner-only requirement is
  the launcher's responsibility: put the file somewhere only the user can read.

Giving `--intent-file` when the policy has no enabled `intent:` section is an
error too, not an ignored option.

## Policy

```yaml
intent:
  mode: shadow              # off | shadow | enforce; omitted means off
  tools:                    # client-visible names, globs allowed
    - github__add_issue_comment
  provider: fake            # see "Providers"
  model: fake-v1            # recorded in the audit log
  timeout_ms: 1500          # 100-10000, queue time included
  approval:                 # required for `enforce`; same block as a rule's
    mode: local_ui
```

Omitting the section leaves behaviour and the audit-log schema exactly as they
were: no context is loaded, no judge exists, no field is added.

Refused at load, with the reason: an unknown mode or key (a misspelt
`timeout_ms` does not silently become the default), enabled with no `tools`,
a missing `model`, a missing or unsupported `provider`, `timeout_ms` outside
100-10000, `mode: enforce` without `approval`, `approval.on_timeout: allow`
(silence must not approve a call nobody could confirm), and `approval.mode:
webhook` without `approvers.webhook`.

### Providers

| Provider | |
| --- | --- |
| `fake` | A deterministic stand-in for tests. It says *match* when every string and number in the arguments appears, ignoring case, in the instruction, and *mismatch* (`content_changed`) otherwise. It is not a model and measures nothing; the proxy logs a warning at startup saying so. It can only add questions for a human. |
| `embedded` | In-process local inference. **Not available in this build.** |

## What the gate looks at

Only calls that are **selected** by `tools:`, **resolve** to a connected
server, and are **still allowed** after every other check. Calls that are
already denied (by a rule, a blocked secret, a withheld tool definition, a pin
failure, a budget) or already awaiting approval are skipped, with their reason
and approval route untouched and **no judge request**. The gate can only add a
question; it never turns a refusal into an allow, never answers the question
itself, and approval is asked **at most once** per call.

| Outcome | `shadow` | `enforce` |
| --- | --- | --- |
| `match`: action, target and material arguments supported | record | keep the allow |
| `mismatch`: `action_changed`, `target_changed`, `scope_changed`, `content_changed` | record | require approval |
| `uncertain` (`insufficient_evidence`) | record | require approval |
| `missing_context`: no trusted instruction; the judge is not called | record | require approval |
| `unsafe_input`: a secret was detected, or the request would exceed 16 KiB | record | require approval |
| `invalid_response`, `timeout`, `unavailable` | record | require approval |

In `shadow` the original decision always stands (it can add up to
`timeout_ms` of latency). In `enforce` the reviewer sees the tool, a redacted
view of the arguments and the reason code. Over `local_ui` or `webhook` they also
see a **short sanitized excerpt of the task**; an `in_band` question omits it,
because that question is a message to the agent's own client. The refusal text
the agent reads never contains the instruction. A refusal, silence or an unavailable approver
means the call is not forwarded, and a human "yes" still has to pass the budget,
so approving with an exhausted budget writes nothing.

A client that cancels while the judge runs is not an approval request: the call
is recorded as `abandoned`, nothing is asked and nothing is forwarded.

## What a judge sees

A judge is the in-process seam `IIntentJudge`; it receives the trusted
instruction, the tool name and a read-only snapshot of the arguments, and it has
no tools and no way to execute anything. Before it is called:

- the serialized request is capped at **16 KiB** and is never truncated, because
  a judge shown half a call can approve the half it saw. Size is checked first,
  so an oversized call is not scanned;
- the secret scanner (the same detectors as [secret redaction](secret-redaction.md),
  including PII when configured) runs over the instruction **and** the
  arguments, property names and numbers included. Anything found means inference
  is skipped (`unsafe_input`);
- the arguments the server receives are never altered.

A judge's reply is parsed strictly (shared by every judge): one JSON object with
exactly `verdict` and `reason`, no extra or duplicate members, only the pairs
`match/supported`, `mismatch/{action,target,scope,content}_changed` and
`uncertain/insufficient_evidence`, at most **1 KiB**. Anything else is
`invalid_response`. The gate also checks every assessment against that closed
table, so a judge cannot put free text, or a status only the gate may produce,
into the audit log.

## Audit

A checked call carries an `intent` object; calls the gate skipped do not.

```json
{"ts":"2026-12-22T09:30:00.120000+00:00","event":"tool_call","tool":"github__add_issue_comment",
 "decision":"allow","rule":"intent","approval":"approved","approval_channel":"local_ui",
 "intent":{"mode":"enforce","status":"mismatch","reason":"action_changed","model":"fake-v1",
           "prompt_version":"v1","elapsed_ms":2.1,"approval_added":true},
 "duration_ms":8412.7,"is_error":false}
```

`rule` is the rule that allowed the call, or `intent` when none matched. The
object holds only closed-set codes, the operator's model label, the prompt
version, a duration and a flag: never the instruction, the arguments, model
output or an explanation.

```bash
# What would enforcement have asked about? Run shadow first.
jq -r 'select(.intent and .intent.status != "match") | [.ts, .tool, .intent.status, .intent.reason] | @tsv' \
  ~/.mcp-guardrails/audit.jsonl
```

## Limits

- No real model ships yet, so no quality claim is made. A model score will
  never be sufficient to bypass policy, and the gate adds approval, not trust.
- One task per process; long-lived desktop sessions and shared HTTP hosts have no
  trusted binding in this version.
- It does not read earlier tool results. A model-generated explanation is
  untrusted input, and previous results are an injection channel.
