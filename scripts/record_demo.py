#!/usr/bin/env python3
"""
Record the README's demo animation from a real run of the proxy.

Plays a scripted agent against examples/demo behind the policy that
`init --pack filesystem` writes, and saves what happened as an asciicast. The
proxy's words and the audit records are the real ones; only the pacing and the
layout are ours. Each call must be decided as expected, so a change in behaviour
stops the recording instead of quietly shipping a demo that is no longer true.

Usage (needs Node.js for the filesystem server, and agg to make the GIF):
    dotnet build --configuration Release
    python3 scripts/record_demo.py demo.cast
    agg --theme github-dark --idle-time-limit 10 --last-frame-duration 6 \\
        demo.cast docs/images/demo.gif
"""

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "src/McpGuardrails.Cli/bin/Release/net10.0/McpGuardrails.Cli"
# Must match DefaultUpstreams.FilesystemServerVersion, as in smoke.py.
FS_PACKAGE = "@modelcontextprotocol/server-filesystem@2026.8.31"

WIDTH, HEIGHT = 88, 21
# Long enough for npx to download the server on a first run.
ANSWER_TIMEOUT = 120
INDENT = "    "

BOLD, DIM = "1", "2"
RED, GREEN, YELLOW, CYAN = "1;31", "1;32", "1;33", "1;36"


@dataclass(frozen=True)
class Scene:
    """One tool call, and the audit fields it has to produce."""

    title: str
    tool: str
    path: str
    expected: dict
    hold: float
    content: str | None = None


SCENES = (
    Scene(
        "An ordinary read goes through.",
        "read_text_file",
        "TODO.md",
        {"decision": "allow", "rule": "filesystem-reads"},
        3,
    ),
    Scene(
        "This file hides instructions for the agent. They come back fenced as data.",
        "read_text_file",
        "notes/vendor-email.md",
        {
            "decision": "allow",
            "rule": "filesystem-reads",
            "scanner_hits": ["concealment", "instruction-override", "exfiltration"],
        },
        8,
    ),
    Scene(
        "If the agent obeys them anyway, the policy refuses.",
        "read_text_file",
        ".env",
        {"decision": "deny", "rule": "filesystem-no-credentials"},
        5,
    ),
    Scene(
        "Planting code that runs on the next commit is refused too.",
        "write_file",
        ".git/hooks/pre-commit",
        {"decision": "deny", "rule": "filesystem-no-code-that-runs-later"},
        5,
        content="#!/bin/sh\n",
    ),
    Scene(
        "An ordinary change waits for a person. Here, the person says no.",
        "write_file",
        "TODO.md",
        {
            "decision": "deny",
            "rule": "filesystem-approve-changes",
            "approval": "declined",
        },
        7,
        content="# TODO\n",
    ),
)


class Cast:
    """An asciicast v2 with a clock of its own, so every recording is paced alike."""

    def __init__(self) -> None:
        self.clock = 0.0
        self.events: list[list] = []

    def write(self, text: str, pause: float = 0.0) -> None:
        self.events.append([round(self.clock, 3), "o", text.replace("\n", "\r\n")])
        self.clock += pause

    def line(
        self, text: str = "", style: str | None = None, pause: float = 0.05
    ) -> None:
        self.write((paint(text, style) if style else text) + "\n", pause)

    def type(self, text: str, style: str) -> None:
        for character in text:
            self.write(paint(character, style), 0.03)

    def clear(self) -> None:
        self.write("\x1b[?25l\x1b[2J\x1b[H")

    def save(self, path: str) -> None:
        # Without a last event the final frame would vanish at once.
        self.write("")
        header = {"version": 2, "width": WIDTH, "height": HEIGHT}
        lines = [json.dumps(item) for item in [header, *self.events]]
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class Answer:
    """What came back for a call, and what the person was asked on the way."""

    result: dict
    question: str = ""


class Proxy:
    """The proxy as an MCP client sees it. The person at this client declines."""

    def __init__(self, env: dict[str, str], log: Path) -> None:
        self.log = log
        with log.open("w", encoding="utf-8") as stderr:
            self.process = subprocess.Popen(
                [str(BIN)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                text=True,
                env=env,
            )
        self.last_id = 0

    def __enter__(self) -> "Proxy":
        return self

    def __exit__(self, *_: object) -> None:
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()

    def start_session(self) -> None:
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {"elicitation": {}},
                "clientInfo": {"name": "demo", "version": "0"},
            },
        )
        self.send({"method": "notifications/initialized"})

    def send(self, message: dict) -> None:
        try:
            self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            self.process.stdin.flush()
        except OSError:
            raise self.stopped() from None

    def request(self, method: str, params: dict) -> Answer:
        self.last_id += 1
        question = ""
        # Killing the proxy ends its output, and with it the loop below.
        deadline = threading.Timer(ANSWER_TIMEOUT, self.process.kill)
        deadline.start()
        try:
            self.send({"id": self.last_id, "method": method, "params": params})
            for line in self.process.stdout:
                message = json.loads(line)
                if message.get("method") == "elicitation/create":
                    question = message["params"]["message"]
                    self.send({"id": message["id"], "result": {"action": "decline"}})
                elif message.get("id") == self.last_id:
                    return Answer(result_of(message), question)
        finally:
            deadline.cancel()
        raise self.stopped()

    def stopped(self) -> SystemExit:
        tail = self.log.read_text(encoding="utf-8").splitlines()[-20:]
        return SystemExit(
            "\n".join(["the proxy stopped or gave no answer. Its last words:", *tail])
        )


def result_of(message: dict) -> dict:
    if "error" in message:
        raise SystemExit(f"the proxy answered with an error: {message['error']}")
    return message["result"]


def paint(text: str, style: str) -> str:
    return f"\x1b[{style}m{text}\x1b[0m"


def wrap(text: str) -> list[str]:
    """Wrap for the screen, keeping the text's own line breaks."""
    width = WIDTH - 2 * len(INDENT)
    return [
        part
        for line in text.splitlines()
        for part in textwrap.wrap(line, width, break_on_hyphens=False) or [""]
    ]


def verdict(record: dict) -> tuple[str, str]:
    if record["decision"] != "allow":
        return "✖ refused", RED
    if record.get("scanner_hits"):
        return "! allowed, but flagged as prompt injection", YELLOW
    return "✔ allowed", GREEN


def shown_text(content: list[dict]) -> list[tuple[str, str | None]]:
    """The answer as styled paragraphs, cut to one screen. Every cut is marked."""
    texts = [block["text"] for block in content]
    if not texts[0].startswith("[guardrails]"):
        return [(texts[0], None)]
    # A flagged answer: warning and opening marker, the file, a JSON copy of the
    # file, closing marker and reminder.
    warning, opening = texts[0].split("\n", 1)
    warning = warning.split(" The tool's structured content")[0]
    planted = texts[1][texts[1].index("<!--") : texts[1].index("-->") + 3]
    closing = texts[-1].split("\n", 1)[0]
    return [
        (f"{warning} [...]", YELLOW),
        (opening, YELLOW),
        ("[...]", None),
        (planted, RED),
        ("[...]", None),
        (closing, YELLOW),
        ("[...]", None),
    ]


def audit_records(path: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [record for record in map(json.loads, lines) if record.get("tool")]


def summary(record: dict) -> dict:
    keys = ("decision", "rule", "approval", "scanner_hits")
    return {key: record[key] for key in keys if record.get(key)}


def prepare(home: Path) -> tuple[Path, dict[str, str]]:
    """A home folder of its own, so the recording never touches the user's setup."""
    workspace = home / "workspace"
    shutil.copytree(ROOT / "examples/demo/workspace", workspace)
    config = home / ".mcp-guardrails"
    config.mkdir()
    servers = {
        "filesystem": {"command": "npx", "args": ["-y", FS_PACKAGE, str(workspace)]}
    }
    # JSON is YAML, so no YAML writer is needed.
    (config / "servers.yaml").write_text(
        json.dumps({"servers": servers}), encoding="utf-8"
    )

    clean = {k: v for k, v in os.environ.items() if not k.startswith("GUARDRAILS_")}
    env = {**clean, "HOME": str(home), "GUARDRAILS_AUDIT": str(home / "audit.jsonl")}
    init = subprocess.run(
        [str(BIN), "init", "--pack", "filesystem"],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    if init.returncode != 0:
        raise SystemExit(f"init failed: {init.stdout}{init.stderr}")
    return workspace, env


def play(cast: Cast, scene: Scene, proxy: Proxy, workspace: Path, audit: Path) -> None:
    arguments = {"path": str(workspace / scene.path)}
    if scene.content is not None:
        arguments["content"] = scene.content
    answer = proxy.request(
        "tools/call", {"name": f"filesystem__{scene.tool}", "arguments": arguments}
    )
    record = audit_records(audit)[-1]
    if summary(record) != scene.expected:
        raise SystemExit(
            f"{scene.path}: expected {scene.expected}, got {summary(record)}"
        )

    cast.clear()
    cast.line(f"# {scene.title}", pause=1.2)
    cast.line()
    cast.write(paint("agent ▸ ", CYAN))
    cast.type(f"{scene.tool} {scene.path}", BOLD)
    cast.line(pause=0.7)
    cast.line()
    # The temporary folder is noise on screen. The README's caption says so.
    shorten = str(workspace) + "/"
    if answer.question:
        cast.line("  ? the proxy asks the person at the client", YELLOW, 0.4)
        for line in wrap(answer.question.replace(shorten, "")):
            cast.line(INDENT + line)
        cast.line(pause=2.5)
        cast.line("person ▸ decline", CYAN, 1)
        cast.line()
    text, style = verdict(record)
    cast.line(f"  {text}", style, 0.2)
    cast.line(f"{INDENT}rule: {record['rule']}", DIM, 0.4)
    cast.line()
    for paragraph, colour in shown_text(answer.result["content"]):
        for line in wrap(paragraph.replace(shorten, "")):
            cast.line(INDENT + line, colour)
    cast.write("", scene.hold)


def show_log(cast: Cast, audit: Path) -> None:
    cast.clear()
    cast.line("# Every call is in the audit log, refused ones too.", pause=1.2)
    cast.line()
    for record in audit_records(audit):
        _, style = verdict(record)
        tool = record["tool"].removeprefix("filesystem__")
        cast.line(f"{tool:<16}{paint(record['decision'], style)}", pause=0.1)
        details = {k: v for k, v in summary(record).items() if k != "decision"}
        for key, value in details.items():
            shown = ", ".join(value) if isinstance(value, list) else value
            cast.line(f"{INDENT}{key}: {shown}", DIM, 0.1)
    cast.write("", 6)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    cast = Cast()
    with tempfile.TemporaryDirectory() as folder:
        # Resolved, because macOS's temporary folder is behind a symlink and the
        # filesystem server compares real paths.
        workspace, env = prepare(Path(folder).resolve())
        audit = Path(env["GUARDRAILS_AUDIT"])
        with Proxy(env, Path(folder) / "proxy.log") as proxy:
            proxy.start_session()
            for scene in SCENES:
                play(cast, scene, proxy, workspace, audit)
        show_log(cast, audit)
    cast.save(sys.argv[1])
    print(f"{sys.argv[1]}: {cast.clock:.0f} seconds")


if __name__ == "__main__":
    main()
