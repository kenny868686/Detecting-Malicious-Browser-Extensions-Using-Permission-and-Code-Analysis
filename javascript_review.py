"""Structural review of UTF-8 JavaScript. No interpreter or network client."""

import re
from urllib.parse import urlsplit

from tree_sitter import Language, Parser
import tree_sitter_javascript

LANGUAGE = Language(tree_sitter_javascript.language())
MAX_NODES = 100_000
MAX_FINDINGS = 200
PAGE_VALUES = {"document.title", "document.URL", "location.href", "window.location.href"}


def walk(root):
    cursor = root.walk()
    while True:
        yield cursor.node
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return


def location(node):
    line, column = node.start_point
    return {"line": line + 1, "byte_column": column + 1,
            "start_byte": node.start_byte, "end_byte": node.end_byte}


def name(node):
    if node is None or node.end_byte - node.start_byte > 128:
        return None
    if node.type in ("identifier", "property_identifier"):
        return node.text.decode()
    if node.type == "member_expression":
        left = name(node.child_by_field_name("object"))
        right = name(node.child_by_field_name("property"))
        if left and right:
            return left + "." + right
    return None


def literal(node):
    if node.type == "string" and node.named_child_count == 1:
        fragment = node.named_child(0)
        if fragment.type == "string_fragment":
            return fragment.text.decode()
    return ""


def page_body(options):
    if options.type != "object":
        return None
    for pair in options.named_children:
        if pair.type == "pair":
            key = pair.child_by_field_name("key")
            if (name(key) or literal(key)) == "body":
                return name(pair.child_by_field_name("value"))
    return None


def check_call(node):
    target = name(node.child_by_field_name("function"))
    if target not in ("atob", "window.atob", "fetch", "window.fetch", "navigator.sendBeacon"):
        return None
    arguments = node.child_by_field_name("arguments")
    if arguments is None or arguments.type != "arguments":
        return None
    args = [arg for arg in arguments.named_children if arg.type != "comment"]
    if not args:
        return None
    value = literal(args[0])
    if target in ("atob", "window.atob"):
        if (len(value) >= 32 and len(value) % 4 == 0
                and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value)):
            return "J01", "Long encoded literal passed to a decoder. Check its intended use."
        return None
    if len(args) < 2 or not value.startswith(("https://", "http://")):
        return None
    try:
        if not urlsplit(value).hostname:
            return None
    except ValueError:
        return None
    body = name(args[1]) if target == "navigator.sendBeacon" else page_body(args[1])
    if body in PAGE_VALUES:
        return "J02", f"{body} passed to {target} with an absolute web URL. Review consent."
    return None


def failure(filename, reason, **position):
    return {"file": filename, "status": "failed", "reason": reason,
            "findings": [], **position}


def inspect_script(filename, data):
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return failure(filename, "Invalid UTF-8", start_byte=exc.start)
    root = Parser(LANGUAGE).parse(data).root_node
    findings = []
    for count, node in enumerate(walk(root), 1):
        if count > MAX_NODES:
            return failure(filename, "Syntax tree over node limit")
        if node.is_error or node.is_missing:
            problem = "Missing " + node.type if node.is_missing else "Syntax error"
            return failure(filename, problem, **location(node))
        if node.type != "call_expression" or root.has_error:
            continue
        match = check_call(node)
        if match:
            if len(findings) >= MAX_FINDINGS:
                return failure(filename, "Finding limit exceeded")
            rule, reason = match
            findings.append({"rule": rule, "reason": reason, **location(node),
                             "excerpt": data[node.start_byte:min(node.start_byte + 160,
                                                                  node.end_byte)].decode("utf-8", "ignore")})
    if root.has_error:
        return failure(filename, "Unresolved syntax error")
    return {"file": filename, "status": "parsed", "findings": findings}
