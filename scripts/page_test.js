// Runs the dashboard's page script against just enough of a browser to check how
// it behaves. Run by smoke.py, which passes the script as the dashboard serves it.
"use strict";

const assert = require("node:assert");
const fs = require("node:fs");
const vm = require("node:vm");

class Element {
  constructor(tag) {
    Object.assign(this, { tag, children: [], textContent: "", className: "", value: "" });
    Object.assign(this, { style: {}, listeners: {}, disabled: false, checked: false });
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.children = nodes;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  querySelectorAll(tag) {
    return this.children.flatMap((c) => [...(c.tag === tag ? [c] : []), ...c.querySelectorAll(tag)]);
  }
  get text() {
    return [this.textContent, ...this.children.map((c) => c.text)].join(" ");
  }
}

const state = {
  generated_at: "2026-10-04T10:00:00Z",
  audit: { rows: [] },
  findings: [],
  budget: {
    available: false,
    period: "daily:2026-10-04",
    calls: 0,
    cost: 0,
    max_calls: 10,
    note: "The budget database could not be read.",
  },
  approvals: [{ request_id: "q1", tool: "t", rule: "r", question: "ok?" }],
};

const elements = new Map();
const listeners = {};
const storage = new Map();
const tokens = [];
let decision = async () => ({ status: 204, ok: true });

const location = { hash: "#token=first", pathname: "/" };
const context = {
  URLSearchParams,
  location,
  history: { replaceState: () => (location.hash = "") },
  sessionStorage: {
    getItem: (key) => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, value),
  },
  document: {
    createElement: (tag) => new Element(tag),
    getElementById: (id) => {
      if (!elements.has(id)) elements.set(id, new Element("div"));
      return elements.get(id);
    },
  },
  window: { addEventListener: (type, listener) => (listeners[type] = listener) },
  setTimeout: () => 0,
  clearTimeout: () => {},
  fetch: async (path, options) => {
    tokens.push(options.headers["X-Guardrails-Token"]);
    if (path === "/api/decisions") return decision();
    return { status: 200, ok: true, json: async () => state };
  },
};

const settle = () => new Promise((resolve) => setImmediate(resolve));

async function main() {
  vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);
  await settle();

  const budget = elements.get("budget").text;
  assert.ok(budget.includes("unavailable"), "an unreadable budget says so");
  assert.ok(!budget.includes("Calls"), "an unreadable budget shows no counters");

  const buttons = elements.get("approvals").querySelectorAll("button");
  assert.strictEqual(buttons.length, 2);
  const failures = [
    async () => ({ status: 500, ok: false }),
    async () => {
      throw new Error("network");
    },
  ];
  for (const failure of failures) {
    decision = failure;
    buttons[0].listeners.click();
    assert.ok(buttons.every((b) => b.disabled), "no double answer while sending");
    await settle();
    assert.ok(buttons.every((b) => !b.disabled), "a failed answer can be retried");
  }

  location.hash = "#token=second";
  listeners.hashchange();
  await settle();
  assert.strictEqual(tokens.at(-1), "second", "a new address in the same tab is used");
  assert.strictEqual(location.hash, "");
  console.log("  ok    ui: page script (budget, retry, new token)");
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
