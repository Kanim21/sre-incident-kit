"""A small HCL (native syntax) parser for Terraform guardrails.

It tokenizes the file (strings, heredocs, comments, numbers, identifiers and
punctuation) and builds the block structure: ``resource "aws_db_instance" "main" { ... }``
becomes a :class:`Block` with labels and attributes, each attribute with its line number.

Literal values (strings with no interpolation, numbers, booleans, null, and lists and
objects of those) become Python values. Anything else (a reference such as
``var.prod``, a function call, a conditional, a template with ``${...}``) is kept as an
:class:`Expr` holding its source text, so a check can say "set from var.prod" instead of
guessing.

It does not evaluate Terraform, resolve modules or variables, or validate types.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


class HCLError(ValueError):
    """The file is not valid HCL. ``line`` is 1-based."""

    def __init__(self, message: str, line: int) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line


@dataclass(frozen=True)
class Expr:
    """A value that is not a literal; ``text`` is its source."""

    text: str

    def __str__(self) -> str:
        return self.text


@dataclass
class Attribute:
    name: str
    value: Any
    line: int


@dataclass
class Block:
    type: str
    labels: list[str]
    line: int
    attributes: dict[str, Attribute] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def get(self, name: str, default: Any = None) -> Any:
        a = self.attributes.get(name)
        return a.value if a else default

    def line_of(self, name: str) -> int:
        a = self.attributes.get(name)
        return a.line if a else self.line

    def children(self, type_: str) -> list[Block]:
        return [b for b in self.blocks if b.type == type_]


# --- tokenizer ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class Tok:
    kind: str  # ident | number | string | template | heredoc | punct | newline | eof
    value: str
    line: int
    raw: str = ""


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUMBER = re.compile(r"\d+(\.\d+)?([eE][+-]?\d+)?")
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")
_PUNCT3 = ("...",)
_PUNCT2 = ("==", "!=", "<=", ">=", "&&", "||", "=>")
_PUNCT1 = "{}[]()=,:.?!+-*/%<>"


def tokenize(text: str) -> list[Tok]:
    out: list[Tok] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            out.append(Tok("newline", "\n", line))
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise HCLError("unclosed /* comment", line)
            line += text.count("\n", i, end)
            i = end + 2
        elif c == '"':
            start_line = line
            j, buf, interp, depth = i + 1, [], False, 0
            while True:
                if j >= n:
                    raise HCLError("unclosed string", start_line)
                ch = text[j]
                if ch == "\n" and depth == 0:
                    raise HCLError("newline in a quoted string", start_line)
                if ch == "\\" and j + 1 < n:
                    esc = text[j + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(esc, "\\" + esc))
                    j += 2
                    continue
                if text.startswith("${", j) or text.startswith("%{", j):
                    if not text.startswith("$${", j - 1 if j else 0):
                        interp = True
                    depth += 1
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if ch == "}" and depth:
                    depth -= 1
                elif ch == '"' and depth == 0:
                    break
                if ch == "\n":
                    line += 1
                buf.append(ch)
                j += 1
            raw = text[i:j + 1]
            out.append(Tok("template" if interp else "string", "".join(buf), start_line, raw))
            i = j + 1
        elif m := _HEREDOC.match(text, i):
            start_line, marker, indent = line, m.group(2), m.group(1) == "-"
            j = m.end()
            line += 1
            body: list[str] = []
            while True:
                if j >= n:
                    raise HCLError(f"heredoc <<{marker} is never closed", start_line)
                k = text.find("\n", j)
                row = text[j:] if k < 0 else text[j:k]
                if row.strip() == marker:
                    j = n if k < 0 else k
                    break
                body.append(row)
                line += 1
                j = n if k < 0 else k + 1
            if indent:
                pad = min((len(r) - len(r.lstrip()) for r in body if r.strip()), default=0)
                body = [r[pad:] for r in body]
            value = "\n".join(body) + ("\n" if body else "")
            out.append(Tok("template" if "${" in value else "heredoc", value, start_line, text[i:j]))
            i = j
        elif m := _NUMBER.match(text, i):
            out.append(Tok("number", m.group(0), line))
            i = m.end()
        elif m := _IDENT.match(text, i):
            out.append(Tok("ident", m.group(0), line))
            i = m.end()
        else:
            for p in (*_PUNCT3, *_PUNCT2):
                if text.startswith(p, i):
                    out.append(Tok("punct", p, line))
                    i += len(p)
                    break
            else:
                if c in _PUNCT1:
                    out.append(Tok("punct", c, line))
                    i += 1
                else:
                    raise HCLError(f"unexpected character {c!r}", line)
    out.append(Tok("eof", "", line))
    return out


# --- parser ------------------------------------------------------------------------------------

_OPEN = {"{": "}", "[": "]", "(": ")"}


class _Parser:
    def __init__(self, toks: list[Tok], text: str) -> None:
        self.t, self.i, self.text = toks, 0, text

    def peek(self, k: int = 0) -> Tok:
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self) -> Tok:
        tok = self.peek()
        self.i += 1
        return tok

    def skip_newlines(self) -> None:
        while self.peek().kind == "newline":
            self.i += 1

    def body(self, closing: str | None) -> tuple[dict[str, Attribute], list[Block]]:
        attrs: dict[str, Attribute] = {}
        blocks: list[Block] = []
        while True:
            self.skip_newlines()
            tok = self.peek()
            if closing and tok.kind == "punct" and tok.value == closing:
                self.i += 1
                return attrs, blocks
            if tok.kind == "eof":
                if closing:
                    raise HCLError("block is never closed", tok.line)
                return attrs, blocks
            if tok.kind != "ident":
                raise HCLError(f"expected an attribute or block name, got {tok.value or tok.kind!r}", tok.line)
            name = self.next()
            nxt = self.peek()
            if nxt.kind == "punct" and nxt.value in ("=", ":"):
                self.i += 1
                start = self.i
                self.expression_end()
                value = _value(self.t[start:self.i], self.text)
                if name.value in attrs:
                    raise HCLError(f"attribute {name.value!r} is set twice", name.line)
                attrs[name.value] = Attribute(name.value, value, name.line)
                end = self.peek()
                if end.kind not in ("newline", "eof") and not (closing and end.value == closing):
                    raise HCLError(f"unexpected {end.value!r} after attribute {name.value}", end.line)
                continue
            labels: list[str] = []
            while self.peek().kind in ("string", "ident"):
                labels.append(self.next().value)
            brace = self.next()
            if brace.kind != "punct" or brace.value != "{":
                raise HCLError(f"expected '{{' after block {name.value}", brace.line)
            a, b = self.body("}")
            blocks.append(Block(name.value, labels, name.line, a, b))

    def expression_end(self) -> None:
        """Advance past one expression: up to a newline (or a closing bracket) at depth 0."""
        stack: list[str] = []
        start = self.peek()
        while True:
            tok = self.peek()
            if tok.kind == "eof":
                if stack:
                    raise HCLError("expression is never closed", start.line)
                return
            if tok.kind == "newline" and not stack:
                return
            if tok.kind == "punct":
                if tok.value in _OPEN:
                    stack.append(_OPEN[tok.value])
                elif tok.value in ("}", "]", ")"):
                    if not stack:
                        return
                    if stack.pop() != tok.value:
                        raise HCLError(f"mismatched {tok.value!r}", tok.line)
            self.i += 1


def _source(toks: list[Tok], text: str) -> str:
    parts = []
    for t in toks:
        if t.kind == "newline":
            continue
        parts.append(t.raw or (f'"{t.value}"' if t.kind == "string" else t.value))
    return " ".join(parts).replace(" . ", ".").replace("( ", "(").replace(" )", ")")


def _value(toks: list[Tok], text: str) -> Any:
    toks = [t for t in toks if t.kind != "newline"]
    if not toks:
        raise HCLError("attribute has no value", 1)
    v, rest = _literal(toks)
    if v is _NOT or rest:
        return Expr(_source(toks, text))
    return v


_NOT = object()


def _literal(toks: list[Tok]) -> tuple[Any, list[Tok]]:
    """Parse a literal from the front of ``toks``; ``_NOT`` if it isn't one."""
    t = toks[0]
    if t.kind in ("string", "heredoc"):
        return t.value, toks[1:]
    if t.kind == "number":
        return (float(t.value) if any(c in t.value for c in ".eE") else int(t.value)), toks[1:]
    if t.kind == "punct" and t.value == "-" and len(toks) > 1 and toks[1].kind == "number":
        v, rest = _literal(toks[1:])
        return -v, rest
    if t.kind == "ident" and t.value in ("true", "false", "null"):
        if len(toks) > 1 and toks[1].kind == "punct" and toks[1].value not in (",", "]", "}"):
            return _NOT, toks
        return {"true": True, "false": False, "null": None}[t.value], toks[1:]
    if t.kind == "punct" and t.value == "[":
        items, rest = [], toks[1:]
        while rest and not (rest[0].kind == "punct" and rest[0].value == "]"):
            if rest[0].kind == "ident" and rest[0].value == "for":
                return _NOT, toks
            v, rest = _literal(rest)
            if v is _NOT:
                return _NOT, toks
            items.append(v)
            if rest and rest[0].kind == "punct" and rest[0].value == ",":
                rest = rest[1:]
            elif not (rest and rest[0].kind == "punct" and rest[0].value == "]"):
                return _NOT, toks
        return items, rest[1:]
    if t.kind == "punct" and t.value == "{":
        obj, rest = {}, toks[1:]
        while rest and not (rest[0].kind == "punct" and rest[0].value == "}"):
            k = rest[0]
            if k.kind not in ("ident", "string") or k.value == "for" or len(rest) < 2 or \
                    rest[1].kind != "punct" or rest[1].value not in ("=", ":"):
                return _NOT, toks
            v, rest = _literal(rest[2:])
            if v is _NOT:
                return _NOT, toks
            obj[k.value] = v
            if rest and rest[0].kind == "punct" and rest[0].value == ",":
                rest = rest[1:]
        return obj, rest[1:]
    return _NOT, toks


def parse(text: str) -> Block:
    """Parse a whole file into a root block (type ``""``)."""
    toks = tokenize(text)
    attrs, blocks = _Parser(toks, text).body(None)
    return Block("", [], 1, attrs, blocks)


def flatten(block: Block, prefix: str = "") -> dict[str, tuple[Any, int]]:
    """Every attribute as ``path -> (value, line)``; nested blocks add ``type[label]`` segments.

    Repeated nested blocks of one type get an index: ``ingress[0].cidr_blocks``."""
    out: dict[str, tuple[Any, int]] = {}
    for name, a in block.attributes.items():
        out[f"{prefix}{name}"] = (a.value, a.line)
    counts: dict[str, int] = {}
    for b in block.blocks:
        key = b.type + "".join(f"[{lab}]" for lab in b.labels)
        n = counts.get(key, 0)
        counts[key] = n + 1
        seg = key if not n and sum(1 for x in block.blocks if x.type == b.type and x.labels == b.labels) == 1 \
            else f"{key}[{n}]"
        out.update(flatten(b, f"{prefix}{seg}."))
    return out
