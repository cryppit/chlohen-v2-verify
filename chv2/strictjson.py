"""Strict JSON in and canonical JSON out, as ChloHen-PQ Sign defines it (v2 draft §2, revision 2).

parse(text) reads one file as a whole and refuses, in this order of precedence:
  bad-json       not valid JSON (RFC 8259), top level not an object, NaN/Infinity, a byte-order mark,
                 a raw lone surrogate (not UTF-8), or containers nested more than 64 levels deep;
  non-canonical  valid JSON that two parsers could read differently: a duplicate key at any depth, a number not
                 written as 0 or [1-9][0-9]*, or an escaped lone surrogate.
Validity is decided first, over the whole file: a non-canonical feature is only reported if the file parses.

canon(value) writes canonical JSON (v1 §3): keys sorted by code point, no spaces, U+007F and above as lower-case
\\uXXXX (astral characters as surrogate pairs), the short escapes, other control characters as \\u00XX.

This is a hand-written parser, independent of json.loads (which accepts duplicate keys, 1.0, NaN and lone
surrogates silently).
"""
import re

MAX_DEPTH = 64
_WS = " \t\n\r"
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_CANON_INT = re.compile(r"0|[1-9][0-9]*")
_SHORT = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class ParseRefusal(ValueError):
    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


class _Bad(Exception):
    pass


class _Parser:
    def __init__(self, text):
        self.s, self.i, self.odd = text, 0, None  # odd: the first non-canonical feature seen

    def fail(self, why):
        raise _Bad("%s at offset %d" % (why, self.i))

    def note(self, why):
        if self.odd is None:
            self.odd = "%s at offset %d" % (why, self.i)

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in _WS:
            self.i += 1

    def value(self, depth):
        self.ws()
        if self.i >= len(self.s):
            self.fail("unexpected end")
        c = self.s[self.i]
        if c == "{":
            return self.obj(depth + 1)
        if c == "[":
            return self.arr(depth + 1)
        if c == '"':
            return self.string()
        if c == "-" or c.isdigit():
            return self.number()
        for word, v in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(word, self.i):
                self.i += len(word)
                return v
        self.fail("unexpected %r" % c)

    def obj(self, depth):
        if depth > MAX_DEPTH:
            self.fail("nested more than %d levels" % MAX_DEPTH)
        self.i += 1
        out = {}
        self.ws()
        if self.s[self.i:self.i + 1] == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            if self.s[self.i:self.i + 1] != '"':
                self.fail("expected a key")
            k = self.string()
            self.ws()
            if self.s[self.i:self.i + 1] != ":":
                self.fail("expected ':'")
            self.i += 1
            v = self.value(depth)
            if k in out:
                self.note("duplicate key %r" % k)
            out[k] = v
            self.ws()
            c = self.s[self.i:self.i + 1]
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                self.fail("expected ',' or '}'")

    def arr(self, depth):
        if depth > MAX_DEPTH:
            self.fail("nested more than %d levels" % MAX_DEPTH)
        self.i += 1
        out = []
        self.ws()
        if self.s[self.i:self.i + 1] == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value(depth))
            self.ws()
            c = self.s[self.i:self.i + 1]
            self.i += 1
            if c == "]":
                return out
            if c != ",":
                self.fail("expected ',' or ']'")

    def number(self):
        m = _NUMBER.match(self.s, self.i)
        if not m:
            self.fail("bad number")
        text = m.group(0)
        self.i = m.end()
        if _CANON_INT.fullmatch(text):
            return int(text)
        self.note("number %s is not a plain integer" % text)
        return 0  # never used: the file is refused as non-canonical once it is known to be valid JSON

    def string(self):
        self.i += 1
        units = []  # UTF-16 code units, so escaped surrogate pairs can be joined and lone ones found
        s = self.s
        while True:
            if self.i >= len(s):
                self.fail("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                break
            if c == "\\":
                e = s[self.i + 1:self.i + 2]
                if e in _SHORT:
                    units.append(ord(_SHORT[e]))
                    self.i += 2
                elif e == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", s[self.i + 2:self.i + 6]):
                    units.append(int(s[self.i + 2:self.i + 6], 16))
                    self.i += 6
                else:
                    self.fail("bad escape")
                continue
            o = ord(c)
            if o < 0x20:
                self.fail("raw control character in a string")
            if 0xD800 <= o <= 0xDFFF:
                self.fail("raw lone surrogate (not UTF-8)")
            if o > 0xFFFF:
                o -= 0x10000
                units += [0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)]
            else:
                units.append(o)
            self.i += 1
        out, k = [], 0
        while k < len(units):
            u = units[k]
            if 0xD800 <= u <= 0xDBFF and k + 1 < len(units) and 0xDC00 <= units[k + 1] <= 0xDFFF:
                out.append(chr(0x10000 + ((u - 0xD800) << 10) + (units[k + 1] - 0xDC00)))
                k += 2
                continue
            if 0xD800 <= u <= 0xDFFF:
                self.note("lone surrogate")
            out.append(chr(u))
            k += 1
        return "".join(out)


def parse(text):
    """Parse one whole file strictly (§2). Returns the value, or raises ParseRefusal(bad-json | non-canonical)."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise ParseRefusal("bad-json", "not UTF-8") from None
    if text.startswith("﻿"):
        raise ParseRefusal("bad-json", "byte-order mark")
    p = _Parser(text)
    try:
        v = p.value(0)
        p.ws()
        if p.i != len(text):
            p.fail("text after the value")
    except _Bad as e:
        raise ParseRefusal("bad-json", str(e)) from None
    except IndexError:
        raise ParseRefusal("bad-json", "unexpected end") from None
    if not isinstance(v, dict):
        raise ParseRefusal("bad-json", "the top level is not an object")
    if p.odd:
        raise ParseRefusal("non-canonical", p.odd)
    return v


def _str(s, out):
    out.append('"')
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
        elif o < 0x20 or 0x7F <= o <= 0xFFFF:
            out.append("\\u%04x" % o)
        elif o > 0xFFFF:
            o -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)))
        else:
            out.append(ch)
    out.append('"')


def _write(v, out):
    if v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif v is None:
        out.append("null")
    elif isinstance(v, int):
        if v < 0:
            raise ValueError("canonical JSON has no negative numbers")
        out.append(str(v))
    elif isinstance(v, str):
        _str(v, out)
    elif isinstance(v, list):
        out.append("[")
        for k, x in enumerate(v):
            if k:
                out.append(",")
            _write(x, out)
        out.append("]")
    elif isinstance(v, dict):
        out.append("{")
        for k, key in enumerate(sorted(v)):  # Python str order is code point order
            if not isinstance(key, str):
                raise ValueError("object keys must be strings")
            if k:
                out.append(",")
            _str(key, out)
            out.append(":")
            _write(v[key], out)
        out.append("}")
    else:
        raise ValueError("not expressible in canonical JSON: %s" % type(v).__name__)


def canon(v) -> bytes:
    """Canonical bytes of a parsed JSON value."""
    out = []
    _write(v, out)
    return "".join(out).encode("ascii")
