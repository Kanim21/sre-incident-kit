"""A small PromQL parser used to validate rule expressions without Prometheus.

:func:`validate` returns ``None`` for an expression Prometheus would accept, or a short
reason for one it would reject: unbalanced brackets, bad label matchers or durations,
unknown functions, wrong argument counts or types (``rate(x)`` without a range), dangling
operators. It follows the Prometheus grammar (operator precedence, ``bool``, ``on`` /
``ignoring``, ``group_left`` / ``group_right``, ``by`` / ``without`` before or after the
arguments, subqueries, ``offset`` and ``@``). It is a check, not an evaluator; ``promtool``
is used as well when it is installed (see :mod:`sre_kit.prevention`).

:func:`job_matchers` lists the ``job`` label matchers an expression selects on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_DURATION = re.compile(r"^(\d+(ms|s|m|h|d|w|y))+$")
_NUMBER = re.compile(r"^(0x[0-9a-fA-F]+|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?|[iI]nf|[nN]a[nN])$")
_TOKEN = re.compile(r"""
    (?P<ws>\s+|\#[^\n]*)
  | (?P<string>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`]*`)
  | (?P<number>0x[0-9a-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?(?:ms|s|m|h|d|w|y)?(?:\d+(?:ms|s|m|h|d|w|y))*)
  | (?P<ident>(?:[a-zA-Z_]|:(?=[a-zA-Z_:]))[a-zA-Z0-9_:.]*)
  | (?P<op>==|!=|=~|!~|>=|<=|[-+*/%^<>=(){}\[\],:@])
""", re.VERBOSE)

AGGREGATIONS = {"sum", "avg", "count", "min", "max", "stddev", "stdvar", "group", "topk", "bottomk",
                "quantile", "count_values", "limitk", "limit_ratio"}
_AGG_PARAM = {"topk", "bottomk", "quantile", "count_values", "limitk", "limit_ratio"}
_RANGE = "matrix"
_V, _S, _STR = "vector", "scalar", "string"
#: name -> (argument types, number of optional trailing arguments, result type)
FUNCTIONS: dict[str, tuple[tuple[str, ...], int, str]] = {
    "abs": ((_V,), 0, _V), "absent": ((_V,), 0, _V), "absent_over_time": ((_RANGE,), 0, _V),
    "acos": ((_V,), 0, _V), "acosh": ((_V,), 0, _V), "asin": ((_V,), 0, _V), "asinh": ((_V,), 0, _V),
    "atan": ((_V,), 0, _V), "atanh": ((_V,), 0, _V), "avg_over_time": ((_RANGE,), 0, _V),
    "ceil": ((_V,), 0, _V), "changes": ((_RANGE,), 0, _V), "clamp": ((_V, _S, _S), 0, _V),
    "clamp_max": ((_V, _S), 0, _V), "clamp_min": ((_V, _S), 0, _V), "cos": ((_V,), 0, _V), "cosh": ((_V,), 0, _V),
    "count_over_time": ((_RANGE,), 0, _V), "days_in_month": ((_V,), 1, _V), "day_of_month": ((_V,), 1, _V),
    "day_of_week": ((_V,), 1, _V), "day_of_year": ((_V,), 1, _V), "deg": ((_V,), 0, _V), "delta": ((_RANGE,), 0, _V),
    "deriv": ((_RANGE,), 0, _V), "exp": ((_V,), 0, _V), "floor": ((_V,), 0, _V),
    "histogram_avg": ((_V,), 0, _V), "histogram_count": ((_V,), 0, _V), "histogram_sum": ((_V,), 0, _V),
    "histogram_stddev": ((_V,), 0, _V), "histogram_stdvar": ((_V,), 0, _V),
    "histogram_fraction": ((_S, _S, _V), 0, _V), "histogram_quantile": ((_S, _V), 0, _V),
    "double_exponential_smoothing": ((_RANGE, _S, _S), 0, _V), "holt_winters": ((_RANGE, _S, _S), 0, _V),
    "hour": ((_V,), 1, _V), "idelta": ((_RANGE,), 0, _V), "increase": ((_RANGE,), 0, _V),
    "irate": ((_RANGE,), 0, _V), "label_replace": ((_V, _STR, _STR, _STR, _STR), 0, _V),
    "label_join": ((_V, _STR, _STR, _STR), -1, _V), "last_over_time": ((_RANGE,), 0, _V),
    "ln": ((_V,), 0, _V), "log10": ((_V,), 0, _V), "log2": ((_V,), 0, _V),
    "mad_over_time": ((_RANGE,), 0, _V), "max_over_time": ((_RANGE,), 0, _V), "min_over_time": ((_RANGE,), 0, _V),
    "minute": ((_V,), 1, _V), "month": ((_V,), 1, _V), "pi": ((), 0, _S),
    "predict_linear": ((_RANGE, _S), 0, _V), "present_over_time": ((_RANGE,), 0, _V),
    "quantile_over_time": ((_S, _RANGE), 0, _V), "rad": ((_V,), 0, _V), "rate": ((_RANGE,), 0, _V),
    "resets": ((_RANGE,), 0, _V), "round": ((_V, _S), 1, _V), "scalar": ((_V,), 0, _S), "sgn": ((_V,), 0, _V),
    "sin": ((_V,), 0, _V), "sinh": ((_V,), 0, _V), "sort": ((_V,), 0, _V), "sort_desc": ((_V,), 0, _V),
    "sort_by_label": ((_V, _STR), -1, _V), "sort_by_label_desc": ((_V, _STR), -1, _V),
    "sqrt": ((_V,), 0, _V), "stddev_over_time": ((_RANGE,), 0, _V), "stdvar_over_time": ((_RANGE,), 0, _V),
    "sum_over_time": ((_RANGE,), 0, _V), "tan": ((_V,), 0, _V), "tanh": ((_V,), 0, _V), "time": ((), 0, _S),
    "timestamp": ((_V,), 0, _V), "vector": ((_S,), 0, _V), "year": ((_V,), 1, _V),
    "info": ((_V, _V), 1, _V),
}
_KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "bool", "offset", "and", "or", "unless",
             "atan2"}
#: binary operators by precedence, lowest first
_LEVELS = [{"or"}, {"and", "unless"}, {"==", "!=", ">", "<", ">=", "<="}, {"+", "-"}, {"*", "/", "%", "atan2"}]
_COMPARISON = {"==", "!=", ">", "<", ">=", "<="}
_SET = {"and", "or", "unless"}


class PromQLError(ValueError):
    pass


@dataclass(frozen=True)
class Tok:
    kind: str  # string | number | ident | op | eof
    text: str
    pos: int


def tokenize(expr: str) -> list[Tok]:
    out: list[Tok] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m:
            raise PromQLError(f"unexpected character {expr[pos]!r} at position {pos + 1}")
        kind = m.lastgroup or ""
        if kind != "ws":
            out.append(Tok(kind, m.group(), pos))
        pos = m.end()
    out.append(Tok("eof", "", len(expr)))
    return out


class _Parser:
    def __init__(self, expr: str) -> None:
        self.toks = tokenize(expr)
        self.i = 0

    @property
    def tok(self) -> Tok:
        return self.toks[self.i]

    def peek(self, n: int = 1) -> Tok:
        return self.toks[min(self.i + n, len(self.toks) - 1)]

    def take(self) -> Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def is_op(self, *texts: str) -> bool:
        return self.tok.kind == "op" and self.tok.text in texts

    def expect(self, text: str) -> Tok:
        if not self.is_op(text):
            got = self.tok.text or "end of expression"
            raise PromQLError(f"expected '{text}' but found '{got}' at position {self.tok.pos + 1}")
        return self.take()

    def bin_op(self, level: int) -> str | None:
        t = self.tok
        ops = _LEVELS[level]
        if t.kind == "op" and t.text in ops:
            return t.text
        if t.kind == "ident" and t.text.lower() in ops:
            return t.text.lower()
        return None

    # expr := level0
    def expr(self, level: int = 0) -> str:
        if level == len(_LEVELS):
            return self.power()
        left = self.expr(level + 1)
        while (op := self.bin_op(level)) is not None:
            self.take()
            is_bool = False
            if self.tok.kind == "ident" and self.tok.text == "bool":
                if op not in _COMPARISON:
                    raise PromQLError(f"'bool' only goes with a comparison, not '{op}'")
                is_bool = True
                self.take()
            self.matching(op)
            if self.tok.kind == "eof" or self.is_op(")", "]", "}", ","):
                raise PromQLError(f"operator '{op}' has nothing on its right")
            right = self.expr(level + 1)
            left = self.combine(op, left, right, is_bool)
        return left

    def power(self) -> str:
        left = self.unary()
        if self.is_op("^"):
            self.take()
            self.matching("^")
            if self.tok.kind == "eof" or self.is_op(")", "]", "}", ","):
                raise PromQLError("operator '^' has nothing on its right")
            right = self.power()  # right-associative
            left = self.combine("^", left, right, False)
        return left

    def matching(self, op: str) -> None:
        t = self.tok
        if t.kind == "ident" and t.text in ("on", "ignoring"):
            self.take()
            self.label_list()
            if self.tok.kind == "ident" and self.tok.text in ("group_left", "group_right"):
                if op in _SET:
                    raise PromQLError(f"{self.tok.text} can't be used with '{op}'")
                self.take()
                if self.is_op("("):
                    self.label_list()

    def combine(self, op: str, left: str, right: str, is_bool: bool) -> str:
        for side in (left, right):
            if side in (_RANGE, _STR):
                raise PromQLError(f"operator '{op}' can't use a {'range vector' if side == _RANGE else 'string'}")
        if op in _SET and (left != _V or right != _V):
            raise PromQLError(f"'{op}' needs instant vectors on both sides")
        if op in _COMPARISON and left == _S and right == _S and not is_bool:
            raise PromQLError("comparisons between scalars need 'bool'")
        return _V if _V in (left, right) else _S

    def unary(self) -> str:
        if self.is_op("+", "-"):
            self.take()
            t = self.unary()
            if t in (_RANGE, _STR):
                raise PromQLError("unary minus needs a number or an instant vector")
            return t
        return self.postfix()

    def postfix(self) -> str:
        start = self.tok
        t, is_selector = self.primary()
        while True:
            if self.is_op("["):
                self.take()
                self.duration("range")
                if self.is_op(":"):
                    self.take()
                    if not self.is_op("]"):
                        self.duration("subquery step")
                    self.expect("]")
                    if t != _V:
                        raise PromQLError("a subquery needs an instant vector")
                    t, is_selector = _RANGE, False
                    continue
                self.expect("]")
                if not is_selector:
                    raise PromQLError(f"a range like [5m] only goes after a metric selector "
                                      f"(near position {start.pos + 1}); use a subquery [5m:1m] for an expression")
                t, is_selector = _RANGE, False
            elif self.tok.kind == "ident" and self.tok.text == "offset":
                self.take()
                if self.is_op("-", "+"):
                    self.take()
                self.duration("offset")
            elif self.is_op("@"):
                self.take()
                if self.tok.kind == "ident" and self.tok.text in ("start", "end"):
                    self.take()
                    self.expect("(")
                    self.expect(")")
                else:
                    if self.is_op("-", "+"):
                        self.take()
                    if self.tok.kind != "number":
                        raise PromQLError("'@' needs a timestamp, start() or end()")
                    self.take()
            else:
                return t

    def duration(self, what: str) -> None:
        t = self.tok
        if t.kind == "number" and (_DURATION.match(t.text) or re.fullmatch(r"\d+(\.\d+)?", t.text)):
            self.take()
            return
        raise PromQLError(f"bad {what} duration '{t.text or 'end of expression'}' (use e.g. 5m, 1h30m)")

    def primary(self) -> tuple[str, bool]:
        t = self.tok
        if t.kind == "number":
            if not _NUMBER.match(t.text):
                raise PromQLError(f"'{t.text}' is a duration, not a number, here")
            self.take()
            return _S, False
        if t.kind == "string":
            self.take()
            return _STR, False
        if self.is_op("("):
            self.take()
            if self.is_op(")"):
                raise PromQLError("empty parentheses")
            inner = self.expr()
            self.expect(")")
            return inner, False
        if self.is_op("{"):
            self.matchers(has_name=False)
            return _V, True
        if t.kind == "ident":
            name = t.text
            low = name.lower()
            if low in AGGREGATIONS and (self.peek().text == "(" or self.peek().text in ("by", "without")):
                return self.aggregation(low), False
            if self.peek().kind == "op" and self.peek().text == "(":
                return self.function(name), False
            if low in {"inf", "nan"}:
                self.take()
                return _S, False
            if name in _KEYWORDS:
                raise PromQLError(f"'{name}' is in the wrong place (position {t.pos + 1})")
            self.take()
            if self.is_op("{"):
                self.matchers(has_name=True)
            return _V, True
        if t.kind == "eof":
            raise PromQLError("expression ends too early")
        raise PromQLError(f"unexpected '{t.text}' at position {t.pos + 1}")

    def matchers(self, has_name: bool) -> None:
        self.expect("{")
        positive = has_name
        while not self.is_op("}"):
            t = self.tok
            if t.kind == "string":  # {"metric.name"} (Prometheus 3 quoted metric name)
                self.take()
                positive = True
            else:
                if t.kind not in ("ident", "string"):
                    raise PromQLError(f"expected a label name in {{...}} but found '{t.text or 'end'}'")
                self.take()
                if not self.is_op("=", "!=", "=~", "!~"):
                    raise PromQLError(f"label '{t.text}' needs =, !=, =~ or !~")
                op = self.take().text
                v = self.tok
                if v.kind != "string":
                    raise PromQLError(f"label '{t.text}' needs a quoted value")
                self.take()
                value = v.text[1:-1]
                if op in ("=~", "!~"):
                    try:
                        re.compile(value.replace("\\\\", "\\"))
                    except re.error as exc:
                        raise PromQLError(f"label '{t.text}' has a bad regular expression: {exc}") from None
                if (op == "=" and value != "") or (op == "=~" and _safe_re(value) and not re.fullmatch(value, "")):
                    positive = True
            if self.is_op(","):
                self.take()
            elif not self.is_op("}"):
                raise PromQLError(f"expected ',' or '}}' but found '{self.tok.text or 'end of expression'}'")
        self.take()
        if not positive:
            raise PromQLError("a selector needs a metric name or at least one matcher that can't match empty")

    def label_list(self) -> None:
        self.expect("(")
        while not self.is_op(")"):
            if self.tok.kind not in ("ident", "string"):
                raise PromQLError(f"expected a label name but found '{self.tok.text or 'end of expression'}'")
            self.take()
            if self.is_op(","):
                self.take()
            elif not self.is_op(")"):
                raise PromQLError(f"expected ',' or ')' but found '{self.tok.text or 'end of expression'}'")
        self.take()

    def args(self) -> list[str]:
        self.expect("(")
        out: list[str] = []
        while not self.is_op(")"):
            out.append(self.expr())
            if self.is_op(","):
                self.take()
                if self.is_op(")"):
                    raise PromQLError("trailing comma in arguments")
            elif not self.is_op(")"):
                raise PromQLError(f"expected ',' or ')' but found '{self.tok.text or 'end of expression'}'")
        self.take()
        return out

    def function(self, name: str) -> str:
        sig = FUNCTIONS.get(name)
        if sig is None:
            raise PromQLError(f"unknown function '{name}'")
        self.take()
        args = self.args()
        types, optional, result = sig
        lo = len(types) - (optional if optional > 0 else 0)
        hi = len(types) if optional >= 0 else 10_000
        if not lo <= len(args) <= hi:
            want = f"{lo}" if lo == hi else (f"{lo} to {hi}" if hi < 10_000 else f"at least {lo}")
            raise PromQLError(f"{name}() takes {want} argument(s), got {len(args)}")
        for i, got in enumerate(args):
            want = types[min(i, len(types) - 1)]
            if not _fits(want, got):
                raise PromQLError(f"{name}() argument {i + 1} must be {_NAMES[want]}, got {_NAMES[got]}")
        return result

    def aggregation(self, name: str) -> str:
        self.take()
        if self.tok.kind == "ident" and self.tok.text in ("by", "without"):
            self.take()
            self.label_list()
        grouped = self.toks[self.i - 1].text == ")"
        args = self.args()
        if self.tok.kind == "ident" and self.tok.text in ("by", "without"):
            if grouped:
                raise PromQLError(f"{name}() has 'by'/'without' twice")
            self.take()
            self.label_list()
        want = 2 if name in _AGG_PARAM else 1
        if len(args) != want:
            raise PromQLError(f"{name}() takes {want} argument(s), got {len(args)}")
        if args[-1] != _V:
            raise PromQLError(f"{name}() aggregates an instant vector, got {_NAMES[args[-1]]}")
        if want == 2 and args[0] != (_STR if name == "count_values" else _S):
            raise PromQLError(f"{name}() first argument must be {'a string' if name == 'count_values' else 'a number'}")
        return _V


_NAMES = {_V: "an instant vector", _S: "a number", _RANGE: "a range vector (like x[5m])", _STR: "a string"}


def _fits(want: str, got: str) -> bool:
    return want == got


def _safe_re(value: str) -> bool:
    try:
        re.compile(value)
        return True
    except re.error:
        return False


def parse(expr: str) -> str:
    """Parse ``expr``; return its type (vector, scalar, matrix, string) or raise :class:`PromQLError`."""
    if not expr.strip():
        raise PromQLError("empty expression")
    p = _Parser(expr)
    t = p.expr()
    if p.tok.kind != "eof":
        raise PromQLError(f"unexpected '{p.tok.text}' at position {p.tok.pos + 1}")
    return t


def validate(expr: str, *, rule: bool = True) -> str | None:
    """``None`` if Prometheus would accept ``expr`` as a rule expression, else the reason."""
    try:
        t = parse(expr)
    except PromQLError as exc:
        return str(exc)
    except RecursionError:
        return "expression is nested too deeply"
    if rule and t in (_RANGE, _STR):
        return f"a rule must return an instant vector or a number, not {_NAMES[t]}"
    return None


def job_matchers(expr: str) -> list[tuple[str, str]]:
    """``(op, value)`` for every ``job`` label matcher in ``expr`` (inside ``{...}``)."""
    try:
        toks = tokenize(expr)
    except PromQLError:
        return []
    out: list[tuple[str, str]] = []
    depth = 0
    for i, t in enumerate(toks):
        if t.kind == "op" and t.text == "{":
            depth += 1
        elif t.kind == "op" and t.text == "}":
            depth = max(0, depth - 1)
        elif depth and t.kind == "ident" and t.text == "job" and i + 2 < len(toks) and \
                toks[i + 1].kind == "op" and toks[i + 1].text in ("=", "=~") and toks[i + 2].kind == "string":
            out.append((toks[i + 1].text, toks[i + 2].text[1:-1]))
    return out
