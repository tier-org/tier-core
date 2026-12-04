#!/usr/bin/env python3
"""Turn a validator registration issue into a registry file.

Usage: registration_issue.py <issue-body-file> <validators-dir>

Reads the body of an issue opened from .github/ISSUE_TEMPLATE/register-validator.yml,
takes the signed registration and the optional operator and contact fields,
and writes validators/<network>/<node_id>.toml (replacing an earlier file for
the same node). It does not check the signature or the addresses:
`tierctl validator-verify` does that on the result.

The issue body is untrusted. Only the network name and node id are used to
build a path, and both are checked against strict patterns first. The free-text
fields are limited to one line of printable characters and escaped as TOML
basic strings.

On success, prints `network=...`, `node_id=...` and `path=...` lines (also
appended to $GITHUB_OUTPUT when set). On failure, prints the reason to stderr
and exits with status 1.
"""

import os
import re
import sys

SECTION = re.compile(r"^### (.+?)\s*$")
NETWORK = re.compile(r'^network\s*=\s*"([a-z0-9][a-z0-9-]{0,31})"\s*(#.*)?$')
NODE_ID = re.compile(r'^node_id\s*=\s*"([0-9a-f]{64})"\s*(#.*)?$')
KEY_LINE = re.compile(r"^[a-z_]+\s*=")
MAX_FREE_TEXT = 128
NO_RESPONSE = "_No response_"


class Refused(Exception):
    pass


def sections(body: str) -> dict:
    """Split an issue-form body into {label: content}."""
    out = {}
    label = None
    lines = []
    for line in body.split("\n"):
        m = SECTION.match(line)
        if m:
            if label is not None:
                out[label] = "\n".join(lines).strip()
            label = m.group(1)
            lines = []
        elif label is not None:
            lines.append(line)
    if label is not None:
        out[label] = "\n".join(lines).strip()
    return out


def registration_lines(text: str) -> list:
    """The key and comment lines of the pasted registration.

    Code fences and anything else that is not a TOML key line, a comment or a
    blank line (for example the explanation tierctl prints after the
    registration, pasted along with it) are dropped.
    """
    out = []
    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("```"):
            continue
        if line == "" or line.startswith("#") or KEY_LINE.match(line):
            out.append(line)
    while out and out[0] == "":
        out.pop(0)
    while out and out[-1] == "":
        out.pop()
    return out


def free_text(value: str, label: str) -> str:
    """A validated optional field, rendered as a TOML basic string, or ''."""
    value = value.strip()
    if value in ("", NO_RESPONSE):
        return ""
    if len(value.encode("utf-8")) > MAX_FREE_TEXT:
        raise Refused(f"{label} is longer than {MAX_FREE_TEXT} bytes")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise Refused(f"{label} must be a single line of printable text")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def set_field(lines: list, key: str, rendered: str) -> list:
    """Replace the `key = ...` line, or append one, with the rendered value."""
    pattern = re.compile(rf"^{key}\s*=")
    new_line = f"{key} = {rendered}"
    out = []
    replaced = False
    for line in lines:
        if pattern.match(line):
            if not replaced:
                out.append(new_line)
                replaced = True
            continue
        out.append(line)
    if not replaced:
        out.append(new_line)
    return out


def build(body: str):
    parts = sections(body.replace("\r\n", "\n").replace("\r", "\n"))
    if "Signed registration" not in parts:
        raise Refused("the issue has no 'Signed registration' section; "
                      "open it from the registration form")
    lines = registration_lines(parts["Signed registration"])
    network = node_id = None
    for line in lines:
        m = NETWORK.match(line)
        if m:
            network = m.group(1)
        m = NODE_ID.match(line)
        if m:
            node_id = m.group(1)
    if network is None:
        raise Refused("no valid `network = \"...\"` line in the registration")
    if node_id is None:
        raise Refused("no valid `node_id = \"<64 hex>\"` line in the "
                      "registration")
    for key, label in (("operator", "Operator"), ("contact", "Contact")):
        rendered = free_text(parts.get(label, ""), label)
        if rendered:
            lines = set_field(lines, key, rendered)
    return network, node_id, "\n".join(lines) + "\n"


def main(argv: list) -> int:
    if len(argv) != 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as f:
        body = f.read()
    try:
        network, node_id, text = build(body)
    except Refused as e:
        print(e, file=sys.stderr)
        return 1
    directory = os.path.join(argv[2], network)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, node_id + ".toml")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    result = f"network={network}\nnode_id={node_id}\npath={path}\n"
    sys.stdout.write(result)
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as f:
            f.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
