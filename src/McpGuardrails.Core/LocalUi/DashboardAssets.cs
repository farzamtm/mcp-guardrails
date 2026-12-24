namespace McpGuardrails.Core.LocalUi;

/// <summary>The dashboard's page, script and style, served from memory.</summary>
/// <remarks>
/// Compiled into the binary as text rather than shipped beside it: the proxy is
/// one Native AOT executable, and a dashboard that needs a folder of files next
/// to it is one more way for `mcp-guardrails ui` to fail on a fresh machine. No
/// framework and no build step - the page is a screenful of script that draws
/// what /api/state returns, with text only ever set through textContent.
/// </remarks>
internal static class DashboardAssets
{
    public const string Index = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>mcp-guardrails</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<header>
  <h1>mcp-guardrails</h1>
  <span id="status" class="muted">Connecting…</span>
</header>
<main>
  <section>
    <h2>Approvals</h2>
    <div id="approvals"></div>
  </section>
  <section>
    <h2>Budget today</h2>
    <div id="budget"></div>
  </section>
  <section>
    <h2>Findings</h2>
    <div id="findings"></div>
  </section>
  <section class="wide">
    <h2>Audit log</h2>
    <div class="tools">
      <input id="filter" type="text" placeholder="Filter by tool, server, rule, finding…" autocomplete="off">
      <label><input id="refused" type="checkbox"> Only refused or flagged</label>
    </div>
    <div id="audit"></div>
  </section>
</main>
<script src="/app.js"></script>
</body>
</html>
""";

    public const string Style = """
:root { color-scheme: light dark; --fg: #1d2330; --muted: #6b7385; --line: #d7dbe4; --bg: #f7f8fa; --card: #fff; --ok: #1a7f4b; --bad: #b3261e; --warn: #9a6700; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6e9f0; --muted: #98a1b3; --line: #2c3342; --bg: #14171f; --card: #1b1f2a; --ok: #4cc38a; --bad: #ff8a80; --warn: #e3b341; } }
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.45 system-ui, sans-serif; color: var(--fg); background: var(--bg); }
header { display: flex; gap: 1rem; align-items: baseline; padding: .75rem 1.25rem; border-bottom: 1px solid var(--line); }
h1 { font-size: 1.1rem; margin: 0; }
h2 { font-size: 1rem; margin: 0 0 .5rem; }
h3 { font-size: .95rem; margin: 0 0 .25rem; word-break: break-all; }
main { display: grid; gap: 1rem; padding: 1rem 1.25rem; grid-template-columns: repeat(auto-fit, minmax(22rem, 1fr)); }
section { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: .9rem 1rem; min-width: 0; }
section.wide { grid-column: 1 / -1; }
.muted { color: var(--muted); margin: .2rem 0; }
.ok { color: var(--ok); } .bad { color: var(--bad); }
.card { border: 1px solid var(--line); border-radius: 6px; padding: .6rem .75rem; margin-bottom: .6rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .1rem .75rem; margin: .4rem 0; }
dt { color: var(--muted); } dd { margin: 0; white-space: pre-wrap; word-break: break-all; font-family: ui-monospace, monospace; }
.buttons { display: flex; gap: .5rem; margin-top: .5rem; }
button { font: inherit; padding: .3rem .9rem; border-radius: 6px; border: 1px solid var(--line); background: var(--card); color: var(--fg); cursor: pointer; }
button.approve { border-color: var(--ok); color: var(--ok); } button.deny { border-color: var(--bad); color: var(--bad); }
button:disabled { opacity: .5; cursor: default; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: .25rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top; word-break: break-word; }
th { color: var(--muted); font-weight: 600; }
tr.refused td { color: var(--bad); } tr.flagged td { color: var(--warn); }
.bar { height: .5rem; background: var(--line); border-radius: 4px; overflow: hidden; margin: .15rem 0 .5rem; }
.fill { height: 100%; background: var(--ok); } .fill.full { background: var(--bad); }
.tools { display: flex; gap: .75rem; align-items: center; margin-bottom: .5rem; }
input[type=text] { font: inherit; padding: .25rem .5rem; border: 1px solid var(--line); border-radius: 6px; background: var(--card); color: var(--fg); }
""";

    public const string Script = """
"use strict";

// Everything below that came from the audit log or from a proxy - tool names,
// reasons, arguments - is attacker-influenced. It only ever reaches the page
// through textContent, never as markup, so there is nothing to escape and
// nothing to forget to escape.

const POLL_MS = 2000;

// The token arrives in the URL fragment, which the browser never sends to a
// server. Keep it for this tab and take it out of the address bar and history.
let token = sessionStorage.getItem("guardrails-token") || "";

function takeToken() {
  const fromUrl = new URLSearchParams(location.hash.slice(1)).get("token");
  if (!fromUrl) return false;
  token = fromUrl;
  sessionStorage.setItem("guardrails-token", token);
  history.replaceState(null, "", location.pathname);
  return true;
}
takeToken();

const $ = (id) => document.getElementById(id);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function replace(parent, children) {
  parent.replaceChildren(...children);
}

async function api(path, options) {
  const response = await fetch(path, {
    ...options,
    headers: { "X-Guardrails-Token": token, "Content-Type": "application/json" },
  });
  if (response.status === 401) throw new Error("token");
  return response;
}

let state = null;
let approvalsKey = "";

function renderStatus(text, bad) {
  const node = $("status");
  node.textContent = text;
  node.className = bad ? "bad" : "ok";
}

function renderApprovals(list) {
  document.title = (list.length ? "(" + list.length + ") " : "") + "mcp-guardrails";
  // Redrawing only when the questions change keeps a button under the cursor
  // from being replaced between mouse-down and mouse-up.
  const key = list.map((q) => q.request_id).join("\n");
  if (key === approvalsKey) return;
  approvalsKey = key;

  const box = $("approvals");
  if (!list.length) {
    replace(box, [el("p", "Nothing is waiting for you.", "muted")]);
    return;
  }

  replace(
    box,
    list.map((q) => {
      const card = el("div", null, "card");
      card.append(el("h3", q.tool + (q.server ? "  (" + q.server + ")" : "")));
      card.append(el("p", q.question));
      card.append(el("p", "Rule: " + q.rule, "muted"));

      const args = el("dl");
      Object.entries(q.arguments || {}).forEach(([name, value]) => {
        args.append(el("dt", name), el("dd", value));
      });
      card.append(args);

      if (q.deadline) {
        card.append(el("p", "Answer by " + new Date(q.deadline).toLocaleTimeString(), "muted"));
      }

      const buttons = el("div", null, "buttons");
      [["approve", "Approve"], ["deny", "Deny"]].forEach(([decision, label]) => {
        const button = el("button", label, decision);
        button.addEventListener("click", () => decide(q.request_id, decision, card));
        buttons.append(button);
      });
      card.append(buttons);
      return card;
    })
  );
}

async function decide(requestId, decision, card) {
  const buttons = card.querySelectorAll("button");
  buttons.forEach((b) => (b.disabled = true));
  let sent = false;
  try {
    const response = await api("/api/decisions", {
      method: "POST",
      body: JSON.stringify({ request_id: requestId, decision }),
    });
    sent = response.ok;
  } catch {
    // Handled below, like a refusal.
  }
  // The card is not redrawn while the same question waits, so the buttons have
  // to be given back here. If it did land, the next poll removes the card.
  if (!sent) buttons.forEach((b) => (b.disabled = false));
  poll();
}

function renderBudget(b) {
  const box = $("budget");
  const rows = [el("p", b.period.replace("daily:", "UTC day "), "muted")];

  // Zeros from an unreadable database would look like room to spare.
  if (!b.available) {
    rows.push(el("p", "Usage is unavailable. " + (b.note || ""), "bad"));
    replace(box, rows);
    return;
  }

  const meter = (label, used, max) => {
    const row = el("div", null, "meter");
    row.append(el("span", label + ": " + used + (max === undefined ? "" : " of " + max)));
    if (max !== undefined && max > 0) {
      const bar = el("div", null, "bar");
      const fill = el("div", null, used >= max ? "fill full" : "fill");
      fill.style.width = Math.min(100, (used / max) * 100) + "%";
      bar.append(fill);
      row.append(bar);
    }
    return row;
  };

  rows.push(meter("Calls", b.calls || 0, b.max_calls));
  rows.push(meter("Cost", b.cost || 0, b.max_cost));
  if (b.note) rows.push(el("p", b.note, "muted"));
  rows.push(el("p", "Daily budgets only; session and per-principal budgets live in each proxy's memory.", "muted"));
  replace(box, rows);
}

function renderFindings(list) {
  const box = $("findings");
  if (!list.length) {
    replace(box, [el("p", "No findings in the records shown.", "muted")]);
    return;
  }
  const table = el("table");
  table.append(row("th", ["Kind", "Detector", "Count"]));
  list.forEach((f) => table.append(row("td", [f.kind, f.name, f.count])));
  replace(box, [table]);
}

function row(cell, values, className) {
  const tr = el("tr", null, className);
  values.forEach((v) => tr.append(el(cell, v)));
  return tr;
}

function renderAudit(audit) {
  const filter = $("filter").value.trim().toLowerCase();
  const refusedOnly = $("refused").checked;
  const rows = audit.rows.filter((r) => {
    if (refusedOnly && !(r.decision === "deny" || r.is_error || r.findings.length)) return false;
    if (!filter) return true;
    return [r.event, r.tool, r.server, r.decision, r.rule, r.principal, r.approval]
      .concat(r.findings.map((f) => f.name))
      .some((v) => v && String(v).toLowerCase().includes(filter));
  });

  const table = el("table");
  table.append(row("th", ["Time", "Event", "Tool", "Decision", "Approval", "Findings", "ms"]));
  rows.forEach((r) => {
    const tr = row("td", [
      new Date(r.ts).toLocaleTimeString(),
      r.event,
      r.tool || r.server || "",
      [r.decision, r.rule && "(" + r.rule + ")"].filter(Boolean).join(" "),
      r.approval ? r.approval + (r.approval_channel ? " via " + r.approval_channel : "") : "",
      r.findings.map((f) => f.kind + ":" + f.name).join(", ") + (r.action ? " [" + r.action + "]" : ""),
      Math.round(r.duration_ms),
    ], r.decision === "deny" || r.is_error ? "refused" : r.findings.length ? "flagged" : "");
    if (r.reason) tr.title = r.reason;
    table.append(tr);
  });

  const notes = [];
  if (audit.error) notes.push(el("p", audit.error, "bad"));
  if (audit.truncated) notes.push(el("p", "Older records are not shown.", "muted"));
  if (audit.skipped) notes.push(el("p", audit.skipped + " lines were not understood and are left out.", "muted"));
  if (!audit.rows.length && !audit.error) notes.push(el("p", "No tool calls have been recorded yet.", "muted"));
  replace($("audit"), [...notes, table]);
}

function render() {
  if (!state) return;
  renderApprovals(state.approvals);
  renderBudget(state.budget);
  renderFindings(state.findings);
  renderAudit(state.audit);
}

let timer = 0;
async function poll() {
  clearTimeout(timer);
  try {
    const response = await api("/api/state");
    state = await response.json();
    renderStatus("Live, updated " + new Date(state.generated_at).toLocaleTimeString(), false);
    render();
  } catch (error) {
    renderStatus(
      error.message === "token"
        ? "This tab has no valid token. Open the URL the terminal printed, including the part after #."
        : "Cannot reach the dashboard. Is mcp-guardrails ui still running?",
      true
    );
  }
  // Polls can overlap (a click, a new token); only one may be left scheduled.
  clearTimeout(timer);
  timer = setTimeout(poll, POLL_MS);
}

// Opening a new run's address in this tab changes only the fragment, which does
// not reload the script.
window.addEventListener("hashchange", () => {
  if (takeToken()) poll();
});
$("filter").addEventListener("input", render);
$("refused").addEventListener("change", render);
poll();
""";
}
